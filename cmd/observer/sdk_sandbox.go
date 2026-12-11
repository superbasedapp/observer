//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/sdkapptoken"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdk_sandbox.go is the node half of the SDK sandbox facility (component
// apps.sandbox, docs/sdk-sandbox.md, ledger rows SDKSBX-1 to SDKSBX-7): an
// AI app holding an app token a person minted creates short-lived boxes on
// a hosted sandbox row, writes files, runs whole commands or code with the
// output streamed back, reads files, extends and deletes its boxes, through
// /api/sdk/sandbox/* (sdk_sandbox_routes.go). It was ported from Rahul
// Raj's SandHold fork and made backend-neutral.
//
// What holds:
//
//   - the backend is the first selected sandbox row that holds app boxes
//     (sandboxbackend.Capability.AppBoxes), or the one
//     [terminal.sandbox.apps].backend names; the connection is that row's
//     own hosted connection (hostedVendorRegs), so no backend is named here;
//   - nothing calls a sandbox node until an app with a minted token asks,
//     and the facility is off unless a [components] block selects it;
//   - app tokens are minted by a person only (the CLI or the dashboard,
//     never an AI agent's process: guard R-165), stored as a hash only,
//     scoped to one app, revocable; a revoke deletes the app's boxes;
//   - the app's files and code leave this machine only after a person
//     agreed for that app and that node (the consent the mint records);
//   - the row's key never reaches the app: answers carry box ids and
//     output, redacted with the credential's secrets;
//   - the isolation floor is the strongest of the app's min_isolation,
//     [terminal.sandbox] min_isolation and the org floor in force, and the
//     org floors are judged on the row as for a terminal (FloorDrop);
//   - a box lives [terminal.sandbox.apps] timeout_seconds (15 minutes) and
//     is extended on the app's request up to max_lifetime_seconds from its
//     create (a day); the per-app quota and the hosted daily box-minute cap
//     (when set) bound every create and extension;
//   - every box has a hosted teardown record whose helper is this daemon,
//     so a box the daemon lost shows in the hosted leftovers list and is
//     swept at the first app request after the next start.

// sdkSandboxComponent is the component id.
const sdkSandboxComponent = "apps.sandbox"

// sdkSandboxOrg is the execution ledger org of a node-local run.
const sdkSandboxOrg = "local"

// sdkSandboxRecorder builds the run recorder (contract XL-1): Begin grants a
// run's limits, never above what the app asked, and Finish books what was
// measured. The private build replaces it with the execution ledger
// (sdk_sandbox_execledger.go); the default grants what was asked and books
// nothing, and the box-minutes still book in the hosted spend ledger.
var sdkSandboxRecorder = func(string) sandboxexec.Recorder { return sandboxexec.NopRecorder{} }

// sdkConsentVersion is the version of the consent text a person agrees to
// (sdkConsentText); a record of another version is no consent.
const sdkConsentVersion = 1

// sdkRunsKept bounds the run list kept in the app store.
const sdkRunsKept = 200

func init() {
	componentOptInRules = append(componentOptInRules, func(snap componentstate.Snapshot, id string) (bool, bool) {
		if id != sdkSandboxComponent {
			return false, false
		}
		return true, sdkSandboxSelected(snap)
	})
	appsSubcommands = append(appsSubcommands, newAppsSandboxCmd)
}

// sdkSandboxSelected: the component is opt-in like the sandbox drivers (a
// [components] block must select it) and needs the sandbox module.
func sdkSandboxSelected(snap componentstate.Snapshot) bool {
	return snap.BlockSelects(sdkSandboxComponent) && sandboxModuleActive(snap) && snap.ModuleActive(sdkSandboxComponent)
}

// sdkSandboxLoad loads the config at cfgPath for the daemon and reports
// whether the facility is on (a variable so tests set it). The
// [terminal.sandbox] block is the effective one a terminal launch reads
// (effectiveSandboxConfig): the organization's signed managed body, while
// in force, composed onto the local block, so a body that drops a backend
// from backends, empties the list (which also turns enabled off) or sets
// egress, egress_allow_cidrs or the rest binds app boxes as it binds
// terminals.
var sdkSandboxLoad = func(cfgPath string) (config.Config, bool) {
	return sdkLoadComposed(cfgPath, func(cfg config.Config, _ map[string]any) config.TerminalSandboxConfig {
		return effectiveSandboxConfig(cfg)
	})
}

// sdkSandboxCmdLoad is sdkSandboxLoad for `observer apps sandbox`, a
// process with no managed overlay of its own: it composes the managed body
// the daemon stored, as a CLI terminal launch does (cliEffectiveSandbox),
// so the node a person consents to is the one the daemon would use (a
// variable so tests set it).
var sdkSandboxCmdLoad = func(cfgPath string) (config.Config, bool) {
	return sdkLoadComposed(cfgPath, func(cfg config.Config, pins map[string]any) config.TerminalSandboxConfig {
		return cliEffectiveSandboxConfig(context.Background(), cfg, pins)
	})
}

// sdkLoadComposed loads the config with its governance pins, replaces the
// [terminal.sandbox] block with compose's, and reports whether the
// facility is on.
func sdkLoadComposed(cfgPath string, compose func(config.Config, map[string]any) config.TerminalSandboxConfig) (config.Config, bool) {
	cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return config.Config{}, false
	}
	cfg.Terminal.Sandbox = compose(cfg, gov.PinsInForce)
	return cfg, sdkSandboxSelected(componentSnapshotForConfig(cfg))
}

// sdkSwitchedOff refuses a new box, or an extension, while
// [terminal.sandbox].enabled is false in the effective block: app boxes
// follow the switch sandboxed terminals follow (a launch is refused in
// terminal_sandbox_cli.go, a re-adoption in hostedAdoptCheck). Boxes already
// open run to their deadline and can still be used and deleted.
func sdkSwitchedOff(cfg config.Config) *sdksandbox.Refusal {
	if cfg.Terminal.Sandbox.Enabled {
		return nil
	}
	return sdksandbox.SwitchedOff()
}

// ---- the app store ---------------------------------------------------------

// sdkConsent is a person's agreement that an app's files and code leave
// this machine for one node of one backend.
type sdkConsent struct {
	Version  int       `json:"version"`
	Backend  string    `json:"backend"`
	Endpoint string    `json:"endpoint"`
	At       time.Time `json:"at"`
	By       string    `json:"by"`
}

// sdkAppRecord is one app as stored: its token record with the token's
// hash (never the token), its consent and when it was last used.
type sdkAppRecord struct {
	sdkapptoken.App
	// TokenHash shadows the App field, which is never serialised, so the
	// hash is kept only in this owner-only file.
	TokenHash  string      `json:"token_hash"`
	Consent    *sdkConsent `json:"consent,omitempty"`
	LastUsedAt time.Time   `json:"last_used_at,omitzero"`
}

// sdkRunRecord is one box in the run list (open while EndedAt is zero).
type sdkRunRecord struct {
	RunLabel    string    `json:"run_label"`
	App         string    `json:"app"`
	AppName     string    `json:"app_name"`
	Backend     string    `json:"backend"`
	Endpoint    string    `json:"endpoint"`
	BoxID       string    `json:"box_id,omitempty"`
	Profile     string    `json:"profile,omitempty"`
	Isolation   string    `json:"isolation,omitempty"`
	Network     string    `json:"network,omitempty"`
	RunID       string    `json:"run_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Deadline    time.Time `json:"deadline,omitzero"`
	MaxDeadline time.Time `json:"max_deadline,omitzero"`
	EndedAt     time.Time `json:"ended_at,omitzero"`
	EndReason   string    `json:"end_reason,omitempty"`
	Minutes     int       `json:"minutes"`
	// Days are the run's minutes by the UTC day they were booked on (a
	// create on its day, each extension on its own).
	Days        map[string]int `json:"days,omitempty"`
	Execs       int            `json:"execs"`
	LastOutcome string         `json:"last_outcome,omitempty"`
}

// The run end reasons.
const (
	sdkEndStopped = "stopped"
	sdkEndExpired = "expired"
	sdkEndRevoked = "revoked"
	sdkEndOneShot = "one_shot"
	sdkEndLost    = "lost"
	sdkEndFailed  = "create_failed"
	sdkEndGone    = "gone"
	// sdkEndNetwork: the box could reach more hosts than its host list at
	// an extension, so the client ended it.
	sdkEndNetwork = "network_wider"
)

// sdkAppsFile is the stored shape.
type sdkAppsFile struct {
	Version int            `json:"version"`
	Apps    []sdkAppRecord `json:"apps"`
	Runs    []sdkRunRecord `json:"runs"`
	// Minutes are the box-minutes booked per app per UTC day.
	Minutes map[string]map[string]int `json:"minutes,omitempty"`
}

// sdkAppsPath is the owner-only app store, beside the hosted state it
// shares a lock with.
func sdkAppsPath(observerDir string) string {
	return filepath.Join(hostedStateDir(observerDir), "sdk-apps.json")
}

// sdkLoadApps reads the app store (an absent file is empty). The caller
// holds hostedWithState.
func sdkLoadApps(observerDir string) (sdkAppsFile, error) {
	var f sdkAppsFile
	b, err := hostedReadOwned(sdkAppsPath(observerDir))
	if errors.Is(err, fs.ErrNotExist) {
		return sdkAppsFile{Version: 1}, nil
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, fmt.Errorf("the SDK app store does not parse (%w); fix or remove %s", err, sdkAppsPath(observerDir))
	}
	return f, nil
}

// sdkReadApps reads the app store under the hosted state lock.
func sdkReadApps(observerDir string) (sdkAppsFile, error) {
	var f sdkAppsFile
	err := hostedWithState(observerDir, false, func() error {
		var err error
		f, err = sdkLoadApps(observerDir)
		return err
	})
	return f, err
}

// sdkUpdateApps reads, changes and writes the app store under the hosted
// state's cross-process lock (the CLI mints while the daemon books).
func sdkUpdateApps(observerDir string, change func(f *sdkAppsFile) error) error {
	return hostedWithState(observerDir, true, func() error {
		f, err := sdkLoadApps(observerDir)
		if err != nil {
			return err
		}
		if err := change(&f); err != nil {
			return err
		}
		f.Version = 1
		if len(f.Runs) > sdkRunsKept {
			f.Runs = sdkTrimRuns(f.Runs, sdkRunsKept)
		}
		return hostedWriteOwned(sdkAppsPath(observerDir), f)
	})
}

// sdkTrimRuns keeps every open run and the newest ended ones, up to keep.
func sdkTrimRuns(runs []sdkRunRecord, keep int) []sdkRunRecord {
	ended := 0
	for _, r := range runs {
		if !r.EndedAt.IsZero() {
			ended++
		}
	}
	drop := len(runs) - keep
	out := runs[:0]
	for _, r := range runs {
		if drop > 0 && !r.EndedAt.IsZero() && ended > 0 {
			drop--
			ended--
			continue
		}
		out = append(out, r)
	}
	return out
}

// tokens returns the token records of the store, hashes included.
func (f sdkAppsFile) tokens() []sdkapptoken.App {
	out := make([]sdkapptoken.App, 0, len(f.Apps))
	for _, a := range f.Apps {
		t := a.App
		t.TokenHash = a.TokenHash
		out = append(out, t)
	}
	return out
}

// find returns app id's record (nil when none).
func (f *sdkAppsFile) find(id string) *sdkAppRecord {
	for i := range f.Apps {
		if f.Apps[i].ID == id {
			return &f.Apps[i]
		}
	}
	return nil
}

// run returns the run record of label (nil when none).
func (f *sdkAppsFile) run(label string) *sdkRunRecord {
	for i := range f.Runs {
		if f.Runs[i].RunLabel == label {
			return &f.Runs[i]
		}
	}
	return nil
}

// minutesOn is an app's box-minutes booked on day.
func (f sdkAppsFile) minutesOn(appID, day string) int { return f.Minutes[appID][day] }

// book adds an app's box-minutes on day, keeping a week.
func (f *sdkAppsFile) book(appID string, now time.Time, minutes int) {
	if f.Minutes == nil {
		f.Minutes = map[string]map[string]int{}
	}
	if f.Minutes[appID] == nil {
		f.Minutes[appID] = map[string]int{}
	}
	f.Minutes[appID][sandboxremote.DayOf(now)] += minutes
	cut := sandboxremote.DayOf(now.AddDate(0, 0, -7))
	for d := range f.Minutes[appID] {
		if d < cut {
			delete(f.Minutes[appID], d)
		}
	}
}

// bookRun books minutes of run r on at's day, for the app and the run.
func (f *sdkAppsFile) bookRun(r *sdkRunRecord, at time.Time, minutes int) {
	f.book(r.App, at, minutes)
	if r.Days == nil {
		r.Days = map[string]int{}
	}
	r.Days[sandboxremote.DayOf(at)] += minutes
	r.Minutes += minutes
}

// refundRun returns minutes of run r to the days they were booked on,
// newest first (a run from before Days returns them to its create's day).
func (f *sdkAppsFile) refundRun(r *sdkRunRecord, minutes int) {
	days := make([]string, 0, len(r.Days))
	for d := range r.Days {
		days = append(days, d)
	}
	slices.Sort(days)
	slices.Reverse(days)
	if len(days) == 0 {
		days = []string{sandboxremote.DayOf(r.CreatedAt)}
	}
	for _, d := range days {
		if minutes <= 0 {
			break
		}
		take := minutes
		if r.Days != nil {
			take = min(minutes, r.Days[d])
			r.Days[d] -= take
		}
		if m := f.Minutes[r.App]; m != nil {
			m[d] = max(0, m[d]-take)
		}
		minutes -= take
		r.Minutes -= take
	}
}

// errNoApp refuses an app id this machine does not hold.
var errNoApp = sdksandbox.Refuse(404, sdksandbox.CodeNotFound, "There is no such app on this machine.")

// sdkMint mints an app token for a person (by is cli or dashboard) and
// records the consent for target when it is known. The token is returned
// once; only its hash is kept.
func sdkMint(observerDir string, req sdkapptoken.MintRequest, target *sdkTarget, now time.Time) (string, sdkapptoken.App, error) {
	var tok string
	var app sdkapptoken.App
	err := sdkUpdateApps(observerDir, func(f *sdkAppsFile) error {
		t, a, err := sdkapptoken.Mint(rand.Reader, req, f.tokens(), now)
		if err != nil {
			return err
		}
		rec := sdkAppRecord{App: a, TokenHash: a.TokenHash}
		rec.App.TokenHash = ""
		if target != nil {
			rec.Consent = target.consent(now, req.By)
		}
		f.Apps = append(f.Apps, rec)
		tok, app = t, a
		return nil
	})
	app.TokenHash = ""
	return tok, app, err
}

// sdkRevoke revokes an app's token; its open boxes are the caller's to
// delete (the daemon does at once, the CLI's next daemon request does).
func sdkRevoke(observerDir, id string, now time.Time) error {
	return sdkUpdateApps(observerDir, func(f *sdkAppsFile) error {
		a := f.find(id)
		if a == nil {
			return errNoApp
		}
		next, err := sdkapptoken.Transition(a.Status, sdkapptoken.EventRevoke)
		if err != nil {
			return sdksandbox.Refuse(409, "bad_state", "%s", sdksandbox.Sentence(err.Error()))
		}
		a.Status, a.RevokedAt = next, now.UTC()
		return nil
	})
}

// sdkRecordConsent records a person's consent for an app on target.
func sdkRecordConsent(observerDir, id string, target sdkTarget, by string, now time.Time) error {
	return sdkUpdateApps(observerDir, func(f *sdkAppsFile) error {
		a := f.find(id)
		if a == nil {
			return errNoApp
		}
		if a.Status != sdkapptoken.StatusActive {
			return sdksandbox.Refuse(409, "bad_state", "The app %q is revoked; mint a new token instead.", a.Name)
		}
		a.Consent = target.consent(now, by)
		return nil
	})
}

// ---- the backend --------------------------------------------------------------

// sdkTarget is where an app's boxes are built: the backend row and its
// node, resolved from local facts only (no keychain, no network).
type sdkTarget struct {
	Backend  string
	Endpoint string
	Name     string
	// Region is the region the endpoint resolved to, judged against the
	// org's allowed_regions floor as a terminal launch's is.
	Region string
}

// consent is the consent record of a person's agreement on t.
func (t sdkTarget) consent(now time.Time, by string) *sdkConsent {
	return &sdkConsent{Version: sdkConsentVersion, Backend: t.Backend, Endpoint: t.Endpoint, At: now.UTC(), By: by}
}

// consented reports whether c is a person's agreement on t.
func (t sdkTarget) consented(c *sdkConsent) bool {
	return c != nil && c.Version == sdkConsentVersion && c.Backend == t.Backend && c.Endpoint == t.Endpoint
}

// sdkConsentText is what a person agrees to when minting (or consenting)
// for app name on t.
func sdkConsentText(name string, t sdkTarget) string {
	return fmt.Sprintf("The app %q may create sandbox boxes on %s (%s). The files and code it sends, and what its commands write, leave this machine for that node; the node's key stays on this machine. A box lives up to its lifetime and is deleted at the end.", name, t.Name, t.Endpoint)
}

// sdkBackendRows are the sandbox rows as the backend pick sees them: the
// rows [terminal.sandbox].backends lists, in its order, then the rest.
func sdkBackendRows(cfg config.Config) []sdksandbox.BackendRow {
	snap := componentSnapshotForConfig(cfg)
	var order []string
	for _, id := range cfg.Terminal.Sandbox.Backends {
		if _, known := sandboxbackend.Get(id); known && !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	for _, id := range sandboxbackend.IDs() {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	var rows []sdksandbox.BackendRow
	for _, id := range order {
		c, _ := sandboxbackend.Get(id)
		reg, hosted := hostedVendorRegs[id]
		rows = append(rows, sdksandbox.BackendRow{
			ID: id, AppBoxes: c.AppBoxes && c.Offered(),
			Listed:   slices.Contains(cfg.Terminal.Sandbox.Backends, id),
			Selected: hosted && sandboxDriverSelected(snap, reg.component),
		})
	}
	return rows
}

// sdkBackendChoice is one backend the dashboard's App sandbox limits group
// offers for [terminal.sandbox.apps].backend: a row that can hold app
// boxes (the registry's AppBoxes capability), so the picker never names a
// backend itself. Selected says its driver component is active in this
// build; the group greys out a row that is not, with the reason.
type sdkBackendChoice struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Selected bool   `json:"selected"`
}

// sdkBackendChoices are the rows that can hold app boxes, in registry
// order (an empty list when none can).
func sdkBackendChoices(cfg config.Config) []sdkBackendChoice {
	byID := map[string]sdksandbox.BackendRow{}
	for _, r := range sdkBackendRows(cfg) {
		byID[r.ID] = r
	}
	out := []sdkBackendChoice{}
	for _, id := range sandboxbackend.IDs() {
		r := byID[id]
		if !r.AppBoxes {
			continue
		}
		c, _ := sandboxbackend.Get(id)
		out = append(out, sdkBackendChoice{ID: id, Label: c.Label, Selected: r.Selected})
	}
	return out
}

// sdkResolve is sdkResolveTarget (a variable so tests set the node).
var sdkResolve = sdkResolveTarget

// sdkResolveTarget picks the backend and resolves its node from local
// facts. A refusal is no_backend.
func sdkResolveTarget(cfg config.Config) (sdkTarget, *sdksandbox.Refusal) {
	id, ref := sdksandbox.PickBackend(cfg.Terminal.Sandbox.Apps.Backend, sdkBackendRows(cfg))
	if ref != nil {
		return sdkTarget{}, ref
	}
	v, ok := sandboxremote.VendorFor(id)
	if !ok {
		return sdkTarget{}, sdksandbox.Refuse(503, sdksandbox.CodeNoBackend, "The sandbox backend %q has no hosted connection in this build.", id)
	}
	pc := hostedVendorConfig(cfg.Terminal.Sandbox.Hosted, id)
	region, endpoint, ok := hostedResolve(v, pc)
	if !ok {
		return sdkTarget{}, sdksandbox.Refuse(503, sdksandbox.CodeNoBackend, "%s", sdksandbox.Sentence(hostedResolveRefusal(v, pc)))
	}
	return sdkTarget{Backend: id, Endpoint: endpoint, Name: v.Name, Region: region}, nil
}

// sdkConn is the connection a call goes over.
type sdkConn struct {
	sdkTarget
	vendor  sandboxremote.Vendor
	client  sandboxremote.Client
	secrets []string
}

// redact removes the connection's secrets from a message.
func (c sdkConn) redact(msg string) string { return sandboxremote.Redact(msg, c.secrets) }

// sdkConnect builds the wire client of t from the row's own registration
// and credential (the keychain read happens here, never a network call).
func sdkConnect(observerDir string, t sdkTarget) (sdkConn, error) {
	v, _ := sandboxremote.VendorFor(t.Backend)
	reg, ok := hostedVendorRegs[t.Backend]
	if !ok {
		return sdkConn{}, fmt.Errorf("the sandbox backend %q is not in this build", t.Backend)
	}
	cred, err := hostedResolveCredential(observerDir, v)
	if err != nil {
		return sdkConn{}, err
	}
	if err := sandboxremote.CheckBinding(cred, v, t.Endpoint); err != nil {
		return sdkConn{}, err
	}
	c, err := reg.newClient(cred, t.Endpoint)
	if err != nil {
		return sdkConn{}, errors.New(sandboxremote.Redact(err.Error(), cred.Secrets()))
	}
	return sdkConn{sdkTarget: t, vendor: v, client: c, secrets: cred.Secrets()}, nil
}

// ---- the facility ---------------------------------------------------------------

// The facility's bounds (variables so tests shorten them).
var (
	// sdkCreateWait bounds a create, which runs on a context of its own so
	// an app that gives up never leaves a box nobody deletes (the SDKs wait
	// longer than this).
	sdkCreateWait = 5 * time.Minute
	// sdkDeleteWait bounds a delete made off a request (a reap, a revoke, a
	// lost create, a sweep).
	sdkDeleteWait = 2 * time.Minute
)

// sdkBox is one open box as the daemon tracks it. The facility hands out
// copies; only the map entry under s.mu is ever changed.
type sdkBox struct {
	ID, App, AppName, RunLabel, RunID string
	Profile, Network, Isolation       string
	Backend, Endpoint                 string
	Created, Deadline, MaxDeadline    time.Time
	// Tier is the network tier the box was asked at; AllowHosts, when
	// AllowHostsSet, the host list it was made with, which each extension
	// reads the box's live network against (sandboxremote.NetworkRechecker)
	// and judges against the row's list in force (sdkExtendRules). For a
	// box from a profile it is the list the create asked the node for after
	// the profile's fit (BoxInfo.AskedHosts: the profile's hosts, narrowed
	// by the row's list), not the row's list, as a terminal's keep-alive
	// rechecks against the create's list.
	Tier          vocab.Tier
	AllowHosts    []string
	AllowHostsSet bool
	// StrictNetwork is whether the box was asked for strict network, and
	// Class the isolation class it was made at: the class asked of a node
	// that offers several, the row's own class on a single-isolation row,
	// "" when the node placed the box itself. Each extension judges them
	// against the row's policy in force (sdkExtendRules).
	StrictNetwork bool
	Class         vocab.IsoClass
	// ProfileNote is what the row's host list left out of the box's
	// profile network, in plain words ("" when nothing was): the box's
	// answer carries it.
	ProfileNote string
}

// sdkCreating is a create in flight: counted against its app's boxes at
// once, cancelled by a revoke.
type sdkCreating struct {
	app     string
	cancel  context.CancelFunc
	revoked bool
}

// sdkSandbox is the daemon's facility.
type sdkSandbox struct {
	cfgPath     string
	observerDir string
	caller      hostedCaller
	now         func() time.Time
	random      io.Reader
	pid         int
	// instance names this daemon's start in the box records it writes, so
	// the leftovers list counts them live while it runs (sdkInstanceLive).
	instance string
	// load reads the config and whether the facility is on; connect opens
	// a connection; floors reads the org floors in force. Tests replace
	// them.
	load    func() (config.Config, bool)
	connect func(t sdkTarget) (sdkConn, error)
	floors  func() sandboxselect.Floors
	// recorder books every run (sdkSandboxRecorder).
	recorder sandboxexec.Recorder

	mu    sync.Mutex
	boxes map[string]*sdkBox
	runs  map[string][]time.Time
	// creating are the creates in flight, by run label.
	creating map[string]*sdkCreating
	// ending are the run labels whose box is being deleted off a request.
	ending map[string]bool
	seq    uint64
	// extendMu runs one extension at a time (each books from the box's
	// deadline as it stands).
	extendMu sync.Mutex
	// sweepMu runs one sweep at a time.
	sweepMu sync.Mutex
	// stopping is set by the graceful stop (s.mu held): no new box, and a
	// create that returns after it deletes its box.
	stopping bool
	// stopOnce runs the graceful stop once.
	stopOnce sync.Once
	// stopCtx ends the moment the graceful stop begins (stopCancel, the
	// stop's first step): a sweep running then stops at its next record
	// and its node calls are cancelled, and a beat is no longer written.
	stopCtx    context.Context
	stopCancel context.CancelFunc
	// bg counts the deletes and sweeps running in the background.
	bg sync.WaitGroup
}

// background runs fn off the request, counted in bg.
func (s *sdkSandbox) background(fn func()) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		fn()
	}()
}

// newSDKSandbox builds the facility over the observer directory.
func newSDKSandbox(cfgPath, observerDir string, caller hostedCaller) *sdkSandbox {
	s := &sdkSandbox{
		cfgPath: cfgPath, observerDir: observerDir, caller: caller, now: time.Now, random: rand.Reader, pid: os.Getpid(),
		boxes: map[string]*sdkBox{}, runs: map[string][]time.Time{}, creating: map[string]*sdkCreating{}, ending: map[string]bool{},
		floors: sandboxOrgFloors,
	}
	s.instance = s.randomHex(8)
	s.stopCtx, s.stopCancel = context.WithCancel(context.Background())
	s.load = func() (config.Config, bool) { return sdkSandboxLoad(cfgPath) }
	s.connect = func(t sdkTarget) (sdkConn, error) { return sdkConnect(observerDir, t) }
	s.recorder = sdkSandboxRecorder(observerDir)
	return s
}

// randomHex is n random bytes in hex.
func (s *sdkSandbox) randomHex(n int) string {
	b := make([]byte, n)
	_, _ = io.ReadFull(s.random, b)
	return hex.EncodeToString(b)
}

// unavailable is the refusal of a connection that could not be opened.
func unavailable(err error) *sdksandbox.Refusal {
	return sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "%s", sdksandbox.Sentence(err.Error()))
}

// asRefusal turns an error from a store change into a refusal.
func asRefusal(err error) *sdksandbox.Refusal {
	var ref *sdksandbox.Refusal
	if errors.As(err, &ref) {
		return ref
	}
	return unavailable(err)
}

// sdkStoppingRefusal refuses a create while the daemon stops.
var sdkStoppingRefusal = sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "The Observer daemon is stopping, so no box is made; try again once it runs.")

// errAppRevoked refuses a call of an app revoked while it ran.
var errAppRevoked = sdksandbox.Refuse(403, sdkapptoken.CodeAppRevoked, "This app's token was revoked, so its boxes are deleted.")

// sdkLimits are the facility's settings in force.
type sdkLimits struct {
	life  sdksandbox.Lifetime
	quota sdksandbox.Quota
	// daily is the hosted daily box-minute cap on the backend (0: none set).
	daily int
}

// limits reads the lifetime, the per-app quota and the hosted caps. The
// kept-alive lifetime of the row app boxes go to lowers the app's step and
// whole life (sdkRowLifetime: on the SandHold row its timeout_seconds and
// max_lifetime_seconds, which the organization's hosted_sandhold body
// lowers), and the hosted max_run_minutes (when set or pinned) lowers the
// box's whole life, as for a kept-alive terminal box (hostedKeptAliveCaps).
func sdkLimitsFor(cfg config.Config) sdkLimits {
	a := cfg.Terminal.Sandbox.Apps
	step := time.Duration(a.EffectiveTimeoutSeconds()) * time.Second
	maxLife := time.Duration(a.EffectiveMaxLifetimeSeconds()) * time.Second
	if rowStep, rowLife := sdkRowLifetime(cfg); rowStep > 0 {
		step, maxLife = min(step, rowStep), min(maxLife, rowLife)
	}
	caps := hostedKeptAliveCaps(cfg.Terminal.Sandbox.Hosted, 0, step, maxLife)
	boxes, runs, minutes := a.EffectiveLimits()
	return sdkLimits{
		life:  sdksandbox.Lifetime{Step: caps.Step, Max: caps.MaxLife}.Fill(),
		quota: sdksandbox.Quota{BoxesAtOnce: boxes, RunsPerMinute: runs, BoxMinutesPerDay: minutes},
		daily: caps.DailyBoxMinutes,
	}
}

// sdkRowLifetime is the kept-alive step and whole life of the row app boxes
// go to, read as a terminal launch on that row reads them
// (hostedVendorReg.lifetime through hostedDriver.keepAlive, from the
// effective [terminal.sandbox] block, 0 in the row's keys read as its
// default): zero when no row resolves or the row keeps none.
func sdkRowLifetime(cfg config.Config) (step, maxLife time.Duration) {
	t, ref := sdkResolve(cfg)
	if ref != nil {
		return 0, 0
	}
	reg, ok := hostedVendorRegs[t.Backend]
	if !ok {
		return 0, 0
	}
	v, _ := sandboxremote.VendorFor(t.Backend)
	d := &hostedDriver{cfg: cfg.Terminal.Sandbox.Hosted, vendor: v, r: &sandboxRuntime{cfg: cfg.Terminal.Sandbox}, reg: reg, now: time.Now}
	return d.keepAlive()
}

// sdkApp is an authorized request: the app, the config and the target.
type sdkApp struct {
	rec    sdkAppRecord
	cfg    config.Config
	limits sdkLimits
}

// authorize checks the facility, the backend and the bearer token, and
// ends the boxes of apps revoked since.
func (s *sdkSandbox) authorize(token string) (sdkApp, *sdksandbox.Refusal) {
	cfg, on := s.load()
	if !on {
		return sdkApp{}, sdksandbox.Off()
	}
	f, err := sdkReadApps(s.observerDir)
	if err != nil {
		return sdkApp{}, unavailable(err)
	}
	s.dropRevoked(f)
	app, ref := sdkapptoken.Check(f.tokens(), token, sdkapptoken.ScopeSandbox)
	if ref != nil {
		return sdkApp{}, sdksandbox.Refuse(ref.Status, ref.Code, "%s", ref.Message)
	}
	rec := *f.find(app.ID)
	return sdkApp{rec: rec, cfg: cfg, limits: sdkLimitsFor(cfg)}, nil
}

// target resolves the backend and checks the app's consent on it.
func (s *sdkSandbox) target(a sdkApp) (sdkTarget, *sdksandbox.Refusal) {
	t, ref := sdkResolve(a.cfg)
	if ref != nil {
		return t, ref
	}
	if !t.consented(a.rec.Consent) {
		return t, sdksandbox.Refuse(409, sdksandbox.CodeConsentRequired,
			"The files and code of %q would leave this machine for a node the person has not agreed to. A person agrees again with `observer apps sandbox token consent %s`.", a.rec.Name, a.rec.ID)
	}
	return t, nil
}

// tracksLocked reports whether the daemon is handling run label: a create
// in flight, an open box, or a delete off a request (s.mu held).
func (s *sdkSandbox) tracksLocked(label string) bool {
	if s.creating[label] != nil || s.ending[label] {
		return true
	}
	for _, b := range s.boxes {
		if b.RunLabel == label {
			return true
		}
	}
	return false
}

// reap ends the tracked boxes past their deadline: each is deleted, the
// delete confirmed by the node, before its bookkeeping ends. A delete that
// fails leaves the record to the sweep, which tries again.
func (s *sdkSandbox) reap() {
	now := s.now()
	var gone []sdkBox
	s.mu.Lock()
	for id, b := range s.boxes {
		if !b.Deadline.IsZero() && !now.Before(b.Deadline) {
			delete(s.boxes, id)
			s.ending[b.RunLabel] = true
			gone = append(gone, *b)
		}
	}
	s.mu.Unlock()
	for _, b := range gone {
		s.background(func() { s.endBox(b, b.Deadline, sdkEndExpired) })
	}
}

// endBox deletes a box off a request and, once the node confirms, settles
// it at end. Called with b's label in s.ending.
func (s *sdkSandbox) endBox(b sdkBox, end time.Time, reason string) {
	s.endBoxWithin(b, end, reason, sdkDeleteWait)
}

// endBoxWithin is endBox with the delete bounded by wait; with no time
// (wait not above 0) the node is not called and the box keeps its record.
func (s *sdkSandbox) endBoxWithin(b sdkBox, end time.Time, reason string, wait time.Duration) {
	defer func() {
		s.mu.Lock()
		delete(s.ending, b.RunLabel)
		s.mu.Unlock()
	}()
	if wait <= 0 {
		return
	}
	conn, err := s.connect(sdkTarget{Backend: b.Backend, Endpoint: b.Endpoint})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if err := hostedDeleteConfirmed(ctx, conn.client, b.ID); err != nil {
		return
	}
	s.settle(b, end, reason)
}

// usage is an app's usage now.
func (s *sdkSandbox) usage(appID string) (sdksandbox.Usage, error) {
	s.reap()
	f, err := sdkReadApps(s.observerDir)
	if err != nil {
		return sdksandbox.Usage{}, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	u := sdksandbox.Usage{BoxMinutesToday: f.minutesOn(appID, sandboxremote.DayOf(now)), OpenBoxes: s.openLocked(appID)}
	u.RunsLastMinute, s.runs[appID] = sdksandbox.RunsInLastMinute(s.runs[appID], now)
	return u, nil
}

// isolation decides the class asked of the node. The row must offer the
// network tier and, on the internet tier, no host allow-list may be set
// that the row cannot ask of its node (a row whose policy asks for the
// list, sdkAppliesHostList, takes this machine's own list; an
// organization-pinned list still refuses); the org floors are judged on
// the row as for a terminal, with the app's consent recorded and no
// capture (an app box carries no agent traffic through this machine); then
// the strongest of the app's, the machine's, the org's minimum and the
// row's policy floor (pol, the SandHold row's hosted_sandhold.min_isolation)
// is asked of a node that offers several isolations, or checked against a
// single-isolation row's class.
func (s *sdkSandbox) isolation(a sdkApp, t sdkTarget, in sdksandbox.Created, tier vocab.Tier, pol hostedBoxPolicy) (vocab.IsoClass, *sdksandbox.Refusal) {
	row, _ := sandboxbackend.Get(t.Backend)
	if !row.OffersTier(tier) {
		return "", sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "The sandbox backend has no %s network for a box.", tier)
	}
	if key := hostedEgressHostsKey(a.cfg.Terminal.Sandbox, sdkAppliesHostList(t.Backend)); key != "" && tier == vocab.TierInternet {
		return "", sdksandbox.Refuse(403, sdksandbox.CodeIsolationRefused, "%s Ask for network none, or a profile without the internet.", sdksandbox.Sentence(key+" is set, and a box on the internet reaches every host, so it cannot keep to a host list"))
	}
	floors := s.floors()
	beta := true
	if v, ok := row.VerificationOn(sandboxHostKind()); ok {
		beta = v.Kind.IsBeta()
	}
	sel := sandboxselect.Input{
		Request: sandboxselect.Request{Backend: row.ID, Tier: tier, Custody: vocab.CustodyHostBound, Region: t.Region, AcceptReducedCapture: true},
		Host:    sandboxHostKind(),
		Floors:  floors,
		// The person's consent for this app and node is checked on its own
		// (target); here only the org's floors decide.
		Probes: map[string]sandboxselect.Probe{row.ID: {ConsentRecorded: true}},
		// An app box runs the app's own code: nothing it does passes this
		// machine's proxy, and no credential is put in its reach.
		Tool: sandboxselect.Tool{Mapped: true},
	}
	if d, dropped := sandboxselect.FloorDrop(row, sel, beta); dropped {
		return "", sdksandbox.Refuse(403, sdksandbox.CodeIsolationRefused, "Your organization's sandbox settings do not allow this box (%s).", sdksandbox.Sentence(sandboxDropReason(d)))
	}
	machine := vocab.IsoClass(strings.TrimSpace(a.cfg.Terminal.Sandbox.MinIsolation))
	rowFloor := vocab.IsoClass(strings.TrimSpace(pol.MinIsolation))
	floor := sdksandbox.Floor(in.MinIsolation, machine, floors.OrgMinClass, rowFloor)
	// Where the floor came from, when the row's policy set it.
	from := ""
	if rowFloor != "" && rowFloor == floor && pol.FloorFrom != "" {
		from = pol.FloorFrom + " is " + string(rowFloor) + ", and "
	}
	if !t.vendorSeveral() {
		if floor != "" && row.Iso.Class.Rank() < floor.Rank() {
			return "", sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "%s", sdksandbox.Sentence(fmt.Sprintf("%sthe sandbox backend gives %s isolation, below the %s asked for", from, row.Iso.Class, floor)))
		}
		return "", nil
	}
	var tiers []sandboxselect.NodeTier
	if reg := hostedVendorRegs[t.Backend]; reg.tiers != nil {
		tiers = reg.tiers(&sandboxRuntime{observerDir: s.observerDir})
	}
	got, err := hostedIsolationFor(hostedIsolationAsk{asked: string(floor), floor: string(machine), several: true, tiers: tiers})
	if err != nil {
		return "", sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "%s", sdksandbox.Sentence(from+err.Error()))
	}
	return vocab.IsoClass(got), nil
}

// sdkAppliesHostList reports whether backend's boxes are made with the host
// list asked of the node: its wire client applies one
// (Vendor.HostAllowList) and its row's policy puts the list on the box
// (hostedVendorReg.boxPolicy, the SandHold row). Such a row takes this
// machine's own [terminal.sandbox].egress_allow_hosts on the internet tier,
// as a terminal launch does (hostedEgressHostsKey).
func sdkAppliesHostList(backend string) bool {
	v, _ := sandboxremote.VendorFor(backend)
	return v.HostAllowList && hostedVendorRegs[backend].boxPolicy != nil
}

// boxPolicy is the row's network and isolation policy for one box on tier
// (hostedVendorReg.boxPolicy; the zero policy on a row with none), decided
// as for a terminal launch from the effective [terminal.sandbox] block and
// this machine's local facts (no keychain, no network): on the SandHold row
// the organization's connection rules (its own connection required, or a
// node that changed), the host list narrowed by the organization's, strict
// network and the organization's isolation floor. A refusal is
// isolation_refused with the row's own words.
func (s *sdkSandbox) boxPolicy(a sdkApp, t sdkTarget, tier vocab.Tier) (hostedBoxPolicy, *sdksandbox.Refusal) {
	reg, ok := hostedVendorRegs[t.Backend]
	if !ok || reg.boxPolicy == nil {
		return hostedBoxPolicy{}, nil
	}
	pol, err := reg.boxPolicy(&sandboxRuntime{observerDir: s.observerDir, cfg: a.cfg.Terminal.Sandbox}, tier)
	if err != nil {
		return hostedBoxPolicy{}, sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "%s", sdksandbox.Sentence(err.Error()))
	}
	return pol, nil
}

// sdkExtendFacts are what an extension's policy rules read: the box as it
// was made, the row's policy in force now, the backend's name, and the
// row's host coverage rule (hostedVendorReg.hostsOutside; nil covers no
// host).
type sdkExtendFacts struct {
	box     sdkBox
	pol     hostedBoxPolicy
	name    string
	outside func(hosts, allowed []string) []string
}

// sdkExtendRules refuse the extension of a box the row's policy in force
// now is narrower than, walked top-down; the first row that matches
// answers with its reason. A box's network and isolation are fixed at its
// create, so a box made with more than the policy now allows is not
// extended and ends at its deadline.
var sdkExtendRules = []struct {
	name   string
	refuse func(f sdkExtendFacts) string
}{
	{"host list narrower than the box", func(f sdkExtendFacts) string {
		if f.box.Tier != vocab.TierInternet || !f.pol.AllowHostsSet {
			return ""
		}
		now := strings.Join(f.pol.AllowHosts, ", ")
		if !f.box.AllowHostsSet {
			return fmt.Sprintf("the %s host list in force now is %s, and this box was made with no host list, so it can reach every host", f.name, now)
		}
		hosts := f.box.AllowHosts
		if f.outside != nil {
			hosts = f.outside(f.box.AllowHosts, f.pol.AllowHosts)
		}
		if len(hosts) == 0 {
			return ""
		}
		return fmt.Sprintf("the %s host list in force now is %s, and does not cover %s, which this box was made to reach", f.name, now, strings.Join(hosts, ", "))
	}},
	{"strict network asked now", func(f sdkExtendFacts) string {
		if !f.pol.StrictNetwork || f.box.StrictNetwork {
			return ""
		}
		return fmt.Sprintf("strict network is now asked of %s boxes, and this box was made without it", f.name)
	}},
	{"isolation floor above the box", func(f sdkExtendFacts) string {
		floor := vocab.IsoClass(f.pol.MinIsolation)
		if floor == "" || floor.Rank() <= f.box.Class.Rank() {
			return ""
		}
		from := f.pol.FloorFrom
		if from == "" {
			from = "the isolation floor in force now"
		}
		if f.box.Class == "" {
			return fmt.Sprintf("%s is %s, and this box was made at the isolation the node chose, with no class asked", from, floor)
		}
		return fmt.Sprintf("%s is %s, above the %s isolation this box was made at", from, floor, f.box.Class)
	}},
}

// sdkExtendRefusal walks sdkExtendRules: the reason the extension is
// refused, "" for none.
func sdkExtendRefusal(f sdkExtendFacts) string {
	for _, r := range sdkExtendRules {
		if why := r.refuse(f); why != "" {
			return why
		}
	}
	return ""
}

// vendorSeveral reports whether the target's node offers several
// isolations (asked per box).
func (t sdkTarget) vendorSeveral() bool {
	v, _ := sandboxremote.VendorFor(t.Backend)
	return v.SeveralIsolations
}

// reserve books minutes for a run label on the hosted ledger (refused past
// the daily cap when one is set).
func (s *sdkSandbox) reserve(a sdkApp, t sdkTarget, label string, created time.Time, minutes int) *sdksandbox.Refusal {
	now := s.now()
	err := hostedUpdateLedger(s.observerDir, now, func(l *sandboxremote.Ledger) error {
		day := sandboxremote.DayOf(created)
		mine := l.Reserved(label)
		if used := l.Used(t.Backend, day) - mine; a.limits.daily > 0 && used+minutes > a.limits.daily {
			return sdksandbox.Refuse(429, sdksandbox.CodeQuotaExceeded, "This machine has used %d of its %d %s box-minutes today (daily_box_minutes). Boxes can be used again tomorrow (UTC).", used, a.limits.daily, t.Name)
		}
		l.Reserve(t.Backend, day, label, minutes)
		return nil
	})
	if err != nil {
		var ref *sdksandbox.Refusal
		if errors.As(err, &ref) {
			return ref
		}
		return sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "The spend ledger could not be written, so nothing was booked.")
	}
	return nil
}

// dropCreating ends a create's place among its app's boxes.
func (s *sdkSandbox) dropCreating(label string) {
	s.mu.Lock()
	delete(s.creating, label)
	s.mu.Unlock()
}

// bookCreate decides a create against the app's quota and books it, with
// the app's open boxes counted and the day's minutes read under one lock,
// so two creates at once cannot both take the last place or minute. The
// run is recorded and the create counted in flight before any call.
func (s *sdkSandbox) bookCreate(a sdkApp, t sdkTarget, in sdksandbox.Created, now time.Time, cancel context.CancelFunc) (string, time.Duration, *sdksandbox.Refusal) {
	var label string
	var ttl time.Duration
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return "", 0, sdkStoppingRefusal
	}
	err := sdkUpdateApps(s.observerDir, func(f *sdkAppsFile) error {
		r := f.find(a.rec.ID)
		if r == nil || r.Status != sdkapptoken.StatusActive {
			return errAppRevoked
		}
		u := sdksandbox.Usage{BoxMinutesToday: f.minutesOn(a.rec.ID, sandboxremote.DayOf(now)), OpenBoxes: s.openLocked(a.rec.ID)}
		var ref *sdksandbox.Refusal
		if ttl, ref = a.limits.quota.PlanBox(a.rec.Name, u, in.TTL); ref != nil {
			return ref
		}
		ttl = min(ttl, a.limits.life.Max)
		s.seq++
		label = sdksandbox.RunLabel(a.rec.ID, uint64(now.UnixNano())+s.seq) //nolint:gosec // G115: a label sequence, never negative
		r.LastUsedAt = now.UTC()
		f.Runs = append(f.Runs, sdkRunRecord{
			RunLabel: label, App: a.rec.ID, AppName: a.rec.Name, Backend: t.Backend, Endpoint: t.Endpoint,
			Profile: in.Profile, Network: in.Network, RunID: in.RunID, CreatedAt: now.UTC(),
			Deadline: now.Add(ttl).UTC(), MaxDeadline: now.Add(a.limits.life.Max).UTC(),
		})
		f.bookRun(&f.Runs[len(f.Runs)-1], now, sdksandbox.Minutes(ttl))
		return nil
	})
	if err != nil {
		var ref *sdksandbox.Refusal
		if errors.As(err, &ref) {
			return "", 0, ref
		}
		return "", 0, sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "The app store could not be written, so no box was created.")
	}
	s.creating[label] = &sdkCreating{app: a.rec.ID, cancel: cancel}
	return label, ttl, nil
}

// createBox makes a box for an app. The create runs on a context of its
// own, bounded by sdkCreateWait: an app that gives up mid-create never
// leaves a box behind. A box made after the app went, or after a revoke,
// is deleted at once; a create whose outcome is unknown is resolved in the
// background by the run's label.
func (s *sdkSandbox) createBox(ctx context.Context, a sdkApp, in sdksandbox.Created) (sdksandbox.Box, *sdksandbox.Refusal) {
	if ref := sdkSwitchedOff(a.cfg); ref != nil {
		return sdksandbox.Box{}, ref
	}
	if !a.rec.AllowsProfile(in.Profile) {
		return sdksandbox.Box{}, sdksandbox.ProfileRefusal(a.rec.Name, in.Profile)
	}
	t, ref := s.target(a)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	tier := sdksandbox.Tier(in.Profile, in.Network)
	// The row's policy for this box, as for a terminal launch on it (the
	// SandHold row: the organization's connection rules, host list, strict
	// network and isolation floor), before any call or booking.
	pol, ref := s.boxPolicy(a, t, tier)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	iso, ref := s.isolation(a, t, in, tier, pol)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	conn, err := s.connect(t)
	if err != nil {
		return sdksandbox.Box{}, unavailable(err)
	}
	s.reap()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sdkCreateWait)
	defer cancel()
	now := s.now()
	label, ttl, ref := s.bookCreate(a, t, in, now, cancel)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	// The hosted reservation and the teardown record come before the
	// create, so a killed daemon still counts the box and the sweep finds
	// it.
	if ref := s.reserve(a, t, label, now, sdksandbox.Minutes(ttl)); ref != nil {
		s.endRun(label, now, 0, sdkEndFailed)
		s.dropCreating(label)
		return sdksandbox.Box{}, ref
	}
	record := sandboxremote.NewIntent(label, t.Backend, t.Endpoint, "", label, now, ttl)
	// No helper pid: the daemon is no host helper, and a pid that outlives
	// the daemon could name another process a forced delete would signal.
	// The daemon start (sdkInstanceKey) says whether the box is held.
	record.Extra = map[string]string{sdkInstanceKey: s.instance, sdksandbox.LabelApp: a.rec.ID}
	err = s.beat()
	if err == nil {
		err = hostedSaveRecord(s.observerDir, record)
	}
	if err != nil {
		s.endRun(label, now, 0, sdkEndFailed)
		s.dropCreating(label)
		if errors.Is(err, errSDKStopping) {
			return sdksandbox.Box{}, sdkStoppingRefusal
		}
		return sdksandbox.Box{}, sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "The box record could not be written, so no box was created.")
	}
	spec := sandboxremote.BoxSpec{
		RunID: label, Labels: sdksandbox.Labels(sandboxremote.LabelKey, label, a.rec.ID, in.RunID),
		// A profile the app named is read before the create and gives the
		// box its derived network, narrowed by the row's host list.
		Template: in.Profile, FromProfile: in.Profile != "", TimeoutSeconds: int(ttl / time.Second), Tier: tier, Isolation: iso,
		DenyCIDRs:     hostedRangeDeny(conn.vendor, a.cfg.Terminal.Sandbox.Hosted, tier).CIDRs,
		StrictNetwork: pol.StrictNetwork,
	}
	// The host list applies on the internet tier only, as on a terminal's
	// plan (hostedPlanFile.setNetworkAndRoute): none asks no network, and
	// the node's network none is checked at create.
	if tier == vocab.TierInternet {
		spec.AllowHosts, spec.AllowHostsSet = slices.Clone(pol.AllowHosts), pol.AllowHostsSet
	}
	info, err := conn.client.Create(cctx, spec)
	if err != nil {
		if errors.Is(err, sandboxremote.ErrCreateUnknown) || cctx.Err() != nil {
			// The box may exist: find it by its label and delete it, off
			// the request; the create stays counted until that is done.
			_ = record.Apply(sandboxremote.EvCreateLost)
			_ = hostedSaveRecord(s.observerDir, record)
			// Read before the resolve starts: it drops the create entry.
			revoked := s.revokedCreate(label)
			s.background(func() { s.resolveLost(conn, record) })
			if revoked {
				return sdksandbox.Box{}, errAppRevoked
			}
			if s.isStopping() {
				return sdksandbox.Box{}, sdkStoppingRefusal
			}
			return sdksandbox.Box{}, sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "The node did not say whether the box was made; any box made for this request is being deleted.")
		}
		_ = record.Apply(sandboxremote.EvCreateFailed)
		_ = hostedRemoveRecord(s.observerDir, record)
		s.endRun(label, now, 0, sdkEndFailed)
		s.dropCreating(label)
		return sdksandbox.Box{}, createRefusal(err, conn)
	}
	_ = record.Apply(sandboxremote.EvCreateOK)
	_ = record.Apply(sandboxremote.EvStarted)
	record.VendorID = info.ID
	if !info.Deadline.IsZero() {
		record.Deadline = info.Deadline
	}
	_ = hostedSaveRecord(s.observerDir, record)
	// The class the box was made at: the one asked of a node that offers
	// several (the client refuses a box below it), else the row's own.
	class := iso
	if class == "" && !t.vendorSeveral() {
		row, _ := sandboxbackend.Get(t.Backend)
		class = row.Iso.Class
	}
	hosts, hostsSet := sdkBoxHosts(spec, info)
	b := &sdkBox{
		ID: info.ID, App: a.rec.ID, AppName: a.rec.Name, RunLabel: label, RunID: in.RunID, Profile: in.Profile,
		Network: sdksandbox.NetworkWord(info.Extra["network"], in.Network), Isolation: info.Extra["isolation"],
		Backend: t.Backend, Endpoint: t.Endpoint, Created: now, Deadline: record.Deadline, MaxDeadline: now.Add(a.limits.life.Max),
		Tier: tier, AllowHosts: hosts, AllowHostsSet: hostsSet,
		StrictNetwork: spec.StrictNetwork, Class: class, ProfileNote: info.ProfileNote,
	}
	s.markRun(label, func(r *sdkRunRecord) {
		r.BoxID, r.Network, r.Isolation, r.Deadline = b.ID, b.Network, b.Isolation, b.Deadline.UTC()
	})
	s.mu.Lock()
	revoked := s.creating[label] != nil && s.creating[label].revoked
	gone := ctx.Err() != nil || s.stopping
	if revoked || gone {
		s.ending[label] = true
	} else {
		s.boxes[info.ID] = b
	}
	delete(s.creating, label)
	s.mu.Unlock()
	if revoked || gone {
		reason := sdkEndStopped
		if revoked {
			reason = sdkEndRevoked
		}
		s.background(func() { s.endBox(*b, s.now(), reason) })
		if revoked {
			return sdksandbox.Box{}, errAppRevoked
		}
		if s.isStopping() {
			return sdksandbox.Box{}, sdkStoppingRefusal
		}
		return sdksandbox.Box{}, sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "The app went away before the box was made, so the box is deleted.")
	}
	return boxView(b), nil
}

// sdkBoxHosts is the host list a box was made with: the one the create
// asked the node for, when the client says it (a box from a profile: the
// profile's hosts narrowed by the row's list, set with no list in force
// too), else the row's list as sent. Each extension opens a new
// connection, so this list is handed to it to recheck the box against.
func sdkBoxHosts(spec sandboxremote.BoxSpec, info sandboxremote.BoxInfo) ([]string, bool) {
	if info.AskedHostsSet {
		return slices.Clone(info.AskedHosts), true
	}
	return spec.AllowHosts, spec.AllowHostsSet
}

// revokedCreate reports whether a revoke cancelled create label.
func (s *sdkSandbox) revokedCreate(label string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.creating[label]
	return c != nil && c.revoked
}

// resolveLost finds a lost create's box by its run label and deletes it;
// none found ends the record. A list or delete that fails keeps the record
// (state create_lost) for the sweep to try again, and it shows in the
// hosted leftovers list meanwhile.
func (s *sdkSandbox) resolveLost(conn sdkConn, rec sandboxremote.Record) {
	defer s.dropCreating(rec.RunID)
	ctx, cancel := context.WithTimeout(context.Background(), sdkDeleteWait)
	defer cancel()
	s.clearRecord(ctx, conn, rec)
}

// clearRecord deletes the box of a record (by its vendor id, or every box
// under its label when none was recorded) and, once the node confirms,
// ends its run and removes the record. It reports whether it cleared it.
// Once ctx has ended (the stop began) it makes no further node call and
// keeps the record, whether or not the client would end its call with ctx.
func (s *sdkSandbox) clearRecord(ctx context.Context, conn sdkConn, rec sandboxremote.Record) bool {
	if ctx.Err() != nil {
		return false
	}
	ids := []string{rec.VendorID}
	if rec.VendorID == "" {
		list, err := conn.client.ListByLabel(ctx, sandboxremote.LabelKey, rec.RunID)
		if err != nil {
			return false
		}
		ids = ids[:0]
		for _, b := range list {
			ids = append(ids, b.ID)
		}
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return false
		}
		if err := hostedDeleteConfirmed(ctx, conn.client, id); err != nil {
			return false
		}
	}
	end := s.now()
	if !rec.Deadline.IsZero() && rec.Deadline.Before(end) {
		end = rec.Deadline
	}
	ran := end.Sub(rec.CreatedAt)
	if len(ids) == 0 || ran < 0 {
		ran = 0
	}
	s.endRun(rec.RunID, end, ran, sdkEndLost)
	rec.State = sandboxremote.StateGone
	return hostedRemoveRecord(s.observerDir, rec) == nil
}

// openLocked is an app's open boxes and creates in flight (s.mu held).
func (s *sdkSandbox) openLocked(appID string) int {
	n := 0
	for _, c := range s.creating {
		if c.app == appID {
			n++
		}
	}
	for _, b := range s.boxes {
		if b.App == appID {
			n++
		}
	}
	return n
}

// createRefusal maps a create error onto a refusal, redacted.
func createRefusal(err error, conn sdkConn) *sdksandbox.Refusal {
	msg := sdksandbox.Sentence(conn.redact(err.Error()))
	switch {
	case errors.Is(err, sandboxremote.ErrRefused):
		return sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "%s", msg)
	case errors.Is(err, sandboxremote.ErrTemplateUnavailable):
		return sdksandbox.Refuse(404, sdksandbox.CodeNotFound, "The backend has no such profile. %s", msg)
	case errors.Is(err, sandboxremote.ErrFull), errors.Is(err, sandboxremote.ErrRateLimited):
		return sdksandbox.Refuse(503, sdksandbox.CodeUnavailable, "%s", msg)
	}
	return sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "%s", msg)
}

// boxView is what the app sees of a box.
func boxView(b *sdkBox) sdksandbox.Box {
	v := sdksandbox.Box{ID: b.ID, Profile: b.Profile, Isolation: b.Isolation, Network: b.Network, RunID: b.RunID, Backend: b.Backend, ProfileNote: b.ProfileNote}
	if !b.Deadline.IsZero() {
		v.ExpiresAt = b.Deadline.UTC().Format(time.RFC3339)
	}
	if !b.MaxDeadline.IsZero() {
		v.MaxExpiresAt = b.MaxDeadline.UTC().Format(time.RFC3339)
	}
	return v
}

// markRun changes a run record in the store.
func (s *sdkSandbox) markRun(label string, change func(r *sdkRunRecord)) {
	_ = sdkUpdateApps(s.observerDir, func(f *sdkAppsFile) error {
		if r := f.run(label); r != nil {
			change(r)
		}
		return nil
	})
}

// endRun ends a run record: its minutes become what it ran, returned to
// the days they were booked on (newest first), and the hosted ledger is
// settled.
func (s *sdkSandbox) endRun(label string, end time.Time, ran time.Duration, reason string) {
	charged := sdksandbox.Minutes(ran)
	if ran <= 0 {
		charged = 0
	}
	_ = sdkUpdateApps(s.observerDir, func(f *sdkAppsFile) error {
		r := f.run(label)
		if r == nil || !r.EndedAt.IsZero() {
			return nil
		}
		if diff := r.Minutes - charged; diff > 0 {
			f.refundRun(r, diff)
		}
		r.EndedAt, r.EndReason = end.UTC(), reason
		return nil
	})
	s.settleLabel(label, ran)
}

// settleLabel settles a reservation in the hosted spend ledger.
func (s *sdkSandbox) settleLabel(label string, ran time.Duration) {
	_ = hostedUpdateLedger(s.observerDir, s.now(), func(l *sandboxremote.Ledger) error {
		l.Settle(label, max(ran, 0))
		return nil
	})
}

// settle ends a box's bookkeeping at end and removes its teardown record.
func (s *sdkSandbox) settle(b sdkBox, end time.Time, reason string) {
	if !b.Deadline.IsZero() && end.After(b.Deadline) {
		end = b.Deadline
	}
	s.endRun(b.RunLabel, end, end.Sub(b.Created), reason)
	if rec, err := hostedFindRecord(s.observerDir, b.RunLabel); err == nil {
		rec.State = sandboxremote.StateGone
		_ = hostedRemoveRecord(s.observerDir, rec)
	}
}

// box returns a copy of an app's open box (nil when the app has no such
// box).
func (s *sdkSandbox) box(appID, id string) *sdkBox {
	s.reap()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.boxes[id]
	if b == nil || b.App != appID {
		return nil
	}
	c := *b
	return &c
}

// errNoBox is the refusal of a box the app does not have.
var errNoBox = sdksandbox.Refuse(404, sdksandbox.CodeNotFound, "This app has no open box with that id.")

// errBoxGone is the refusal of a box the node no longer has.
var errBoxGone = sdksandbox.Refuse(404, sdksandbox.CodeNotFound, "The box is gone: it ended or was deleted on the node.")

// boxGone drops a box the node no longer has and settles it now.
func (s *sdkSandbox) boxGone(b *sdkBox) { s.boxEnded(b, sdkEndGone) }

// boxEnded drops a box that ended on the node and settles it now, its run
// ending for reason.
func (s *sdkSandbox) boxEnded(b *sdkBox, reason string) {
	s.mu.Lock()
	_, tracked := s.boxes[b.ID]
	delete(s.boxes, b.ID)
	s.mu.Unlock()
	if tracked {
		s.settle(*b, s.now(), reason)
	}
}

// boxConn is an app's open box and a connection to its node.
func (s *sdkSandbox) boxConn(a sdkApp, id string) (*sdkBox, sdkConn, *sdksandbox.Refusal) {
	b := s.box(a.rec.ID, id)
	if b == nil {
		return nil, sdkConn{}, errNoBox
	}
	conn, err := s.connect(sdkTarget{Backend: b.Backend, Endpoint: b.Endpoint})
	if err != nil {
		return nil, sdkConn{}, unavailable(err)
	}
	return b, conn, nil
}

// extendBox gives an app's box a new deadline, never past its whole life,
// with the minutes booked first on today's day. The settings in force now
// decide, as for a create: with the sandbox switch off, app boxes no
// longer going to this box's node (a managed body dropped its backend, or
// a person agreed to another node), the row's policy refusing the box now
// (the SandHold row: an org connection whose node changed since the create,
// one the organization now requires, or no host left in its list), or the
// policy now narrower than the box was made (sdkExtendRules: a host list,
// strict network or an isolation floor the box does not meet), the box is
// not extended and ends at its deadline: an app extends with no person
// present, so a box is never kept past what the policy allows now. A box
// made with a host list (for a box from a profile, the list its create
// asked for) has its live network read against that list before
// the extension (sandboxremote.NetworkRechecker, as a terminal's keep-alive
// does): a box that can reach more is ended.
func (s *sdkSandbox) extendBox(ctx context.Context, a sdkApp, id string, seconds int) (sdksandbox.Box, *sdksandbox.Refusal) {
	s.extendMu.Lock()
	defer s.extendMu.Unlock()
	b := s.box(a.rec.ID, id)
	if b == nil {
		return sdksandbox.Box{}, errNoBox
	}
	if ref := sdkSwitchedOff(a.cfg); ref != nil {
		return sdksandbox.Box{}, ref
	}
	t, ref := s.target(a)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	if t.Backend != b.Backend || t.Endpoint != b.Endpoint {
		return sdksandbox.Box{}, sdksandbox.Refuse(409, sdksandbox.CodeNoBackend, "App boxes now go to %s (%s), not this box's node, so this box is not extended; it ends at its deadline.", t.Name, t.Endpoint)
	}
	// The row's policy as it stands now, before the connection is opened:
	// the connection rules and the host list are read again, as the org
	// connection's bearer reads them on a terminal's keep-alive, and the box
	// as made is judged against it.
	pol, ref := s.boxPolicy(a, t, b.Tier)
	if ref != nil {
		return sdksandbox.Box{}, sdksandbox.Refuse(ref.Status, ref.Code, "%s This box is not extended; it ends at its deadline.", ref.Message)
	}
	if why := sdkExtendRefusal(sdkExtendFacts{box: *b, pol: pol, name: t.Name, outside: hostedVendorRegs[t.Backend].hostsOutside}); why != "" {
		return sdksandbox.Box{}, sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "%s This box is not extended; it ends at its deadline.", sdksandbox.Sentence(why))
	}
	conn, err := s.connect(sdkTarget{Backend: b.Backend, Endpoint: b.Endpoint})
	if err != nil {
		return sdksandbox.Box{}, unavailable(err)
	}
	ext, ok := conn.client.(sandboxremote.Extender)
	if !ok {
		return sdksandbox.Box{}, sdksandbox.Refuse(409, sdksandbox.CodeLifetimeCap, "The sandbox backend cannot extend a box. Create a new box.")
	}
	if nr, ok := ext.(sandboxremote.NetworkRechecker); ok && b.AllowHostsSet {
		// The connection is opened per call, so the list the box was made
		// with (the create's, after a profile's fit) is handed to this one
		// before its extension.
		nr.RecheckNetwork(id, b.AllowHosts)
	}
	now := s.now()
	plan, ref := a.limits.life.PlanExtend(b.Created, b.Deadline, now, seconds)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	if plan.AddMinutes == 0 {
		return boxView(b), nil
	}
	deadline, booked, extra, ref := s.bookExtend(a, b, plan, now)
	if ref != nil {
		return sdksandbox.Box{}, ref
	}
	if ref := s.reserve(a, conn.sdkTarget, b.RunLabel, b.Created, booked); ref != nil {
		s.unbook(b.RunLabel, extra)
		return sdksandbox.Box{}, ref
	}
	got, err := ext.Extend(ctx, id, max(1, int(deadline.Sub(s.now())/time.Second)))
	if err != nil {
		// The reservation and the app's day keep the old deadline's minutes.
		_ = s.reserve(a, conn.sdkTarget, b.RunLabel, b.Created, sandboxremote.RanMinutes(b.Deadline.Sub(b.Created)))
		s.unbook(b.RunLabel, extra)
		if errors.Is(err, sandboxremote.ErrNetworkWider) {
			// The client ended the box: it could reach more hosts than its
			// list.
			s.boxEnded(b, sdkEndNetwork)
			return sdksandbox.Box{}, sdksandbox.Refuse(409, sdksandbox.CodeIsolationRefused, "The box could reach more hosts than its host list, so it was ended: %s", sdksandbox.Sentence(conn.redact(err.Error())))
		}
		if errors.Is(err, sandboxremote.ErrNotFound) {
			s.boxGone(b)
			return sdksandbox.Box{}, errBoxGone
		}
		return sdksandbox.Box{}, sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "%s", sdksandbox.Sentence(conn.redact(err.Error())))
	}
	if got.IsZero() || got.After(b.MaxDeadline) {
		got = deadline
	}
	_ = hostedRaiseRecordDeadline(s.observerDir, b.RunLabel, id, got)
	s.markRun(b.RunLabel, func(r *sdkRunRecord) { r.Deadline = got.UTC() })
	s.mu.Lock()
	if cur := s.boxes[id]; cur != nil {
		cur.Deadline = got
	}
	s.mu.Unlock()
	b.Deadline = got
	return boxView(b), nil
}

// bookExtend decides an extension against the app's day and books its
// extra minutes on today, under the lock the creates book under. It
// returns the new deadline, the run's whole minutes and the extra booked.
func (s *sdkSandbox) bookExtend(a sdkApp, b *sdkBox, plan sdksandbox.Extension, now time.Time) (time.Time, int, int, *sdksandbox.Refusal) {
	var deadline time.Time
	var booked, extra int
	s.mu.Lock()
	defer s.mu.Unlock()
	err := sdkUpdateApps(s.observerDir, func(f *sdkAppsFile) error {
		u := sdksandbox.Usage{BoxMinutesToday: f.minutesOn(a.rec.ID, sandboxremote.DayOf(now))}
		add, ref := a.limits.quota.PlanExtendMinutes(a.rec.Name, u, plan.AddMinutes)
		if ref != nil {
			return ref
		}
		deadline = plan.Deadline
		if add < plan.AddMinutes {
			deadline = b.Deadline.Add(time.Duration(add) * time.Minute)
		}
		booked = sandboxremote.RanMinutes(deadline.Sub(b.Created))
		if r := f.run(b.RunLabel); r != nil {
			if extra = booked - r.Minutes; extra > 0 {
				f.bookRun(r, now, extra)
			} else {
				extra = 0
			}
		}
		return nil
	})
	if err != nil {
		return time.Time{}, 0, 0, asRefusal(err)
	}
	return deadline, booked, extra, nil
}

// unbook returns minutes an extension booked and did not get.
func (s *sdkSandbox) unbook(label string, minutes int) {
	if minutes <= 0 {
		return
	}
	_ = sdkUpdateApps(s.observerDir, func(f *sdkAppsFile) error {
		if r := f.run(label); r != nil {
			f.refundRun(r, minutes)
		}
		return nil
	})
}

// deleteBox deletes an app's box and settles it.
func (s *sdkSandbox) deleteBox(ctx context.Context, a sdkApp, id, reason string) *sdksandbox.Refusal {
	b, conn, ref := s.boxConn(a, id)
	if ref != nil {
		return ref
	}
	if err := hostedDeleteConfirmed(ctx, conn.client, id); err != nil {
		return sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "%s", sdksandbox.Sentence(conn.redact(err.Error())))
	}
	s.mu.Lock()
	delete(s.boxes, id)
	s.mu.Unlock()
	s.settle(*b, s.now(), reason)
	return nil
}

// dropRevoked ends the boxes and cancels the creates of apps whose token
// was revoked since (by the CLI, in another process), off the request.
func (s *sdkSandbox) dropRevoked(f sdkAppsFile) {
	active := func(app string) bool {
		a := f.find(app)
		return a != nil && a.Status == sdkapptoken.StatusActive
	}
	revoked := map[string]bool{}
	s.mu.Lock()
	for _, b := range s.boxes {
		if !active(b.App) {
			revoked[b.App] = true
		}
	}
	for _, c := range s.creating {
		if !active(c.app) {
			revoked[c.app] = true
		}
	}
	s.mu.Unlock()
	for id := range revoked {
		s.background(func() { s.deleteAppBoxes(id) })
	}
}

// deleteAppBoxes ends every box of an app (a revoke): its creates in
// flight are cancelled (their box, if made, is deleted when they return)
// and its open boxes deleted.
func (s *sdkSandbox) deleteAppBoxes(appID string) {
	s.mu.Lock()
	var gone []sdkBox
	for id, b := range s.boxes {
		if b.App == appID {
			delete(s.boxes, id)
			s.ending[b.RunLabel] = true
			gone = append(gone, *b)
		}
	}
	for _, c := range s.creating {
		if c.app == appID && !c.revoked {
			c.revoked = true
			c.cancel()
		}
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, b := range gone {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.endBox(b, s.now(), sdkEndRevoked)
		}()
	}
	wg.Wait()
}

// writeFiles writes files into an app's box.
func (s *sdkSandbox) writeFiles(ctx context.Context, a sdkApp, id string, files []sdksandbox.File) *sdksandbox.Refusal {
	b, conn, ref := s.boxConn(a, id)
	if ref != nil {
		return ref
	}
	up := make([]sandboxremote.UploadFile, 0, len(files))
	for _, f := range files {
		data := f.Data
		up = append(up, sandboxremote.UploadFile{Path: f.BoxPath, Mode: f.Mode, Size: int64(len(data)), Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		}})
	}
	if err := conn.client.WriteFiles(ctx, id, up); err != nil {
		if errors.Is(err, sandboxremote.ErrNotFound) {
			s.boxGone(b)
			return errBoxGone
		}
		return sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "%s", sdksandbox.Sentence(conn.redact(err.Error())))
	}
	return nil
}

// readFile reads a whole file out of an app's box, refusing one over
// limit bytes (too_large).
func (s *sdkSandbox) readFile(ctx context.Context, a sdkApp, id, boxPath string, limit int64) ([]byte, *sdksandbox.Refusal) {
	_, conn, ref := s.boxConn(a, id)
	if ref != nil {
		return nil, ref
	}
	b, err := conn.client.ReadFile(ctx, id, boxPath, limit)
	if err != nil {
		switch {
		case errors.Is(err, sandboxremote.ErrTooLarge):
			return nil, sdksandbox.Refuse(413, sdksandbox.CodeTooLarge, "The file is larger than %d bytes, the most one read returns. Split it in the box, or read a smaller file.", limit)
		case errors.Is(err, sandboxremote.ErrNotFound):
			return nil, sdksandbox.Refuse(404, sdksandbox.CodeNotFound, "There is no such file in the box.")
		}
		return nil, sdksandbox.Refuse(502, sdksandbox.CodeBackendError, "%s", sdksandbox.Sentence(conn.redact(err.Error())))
	}
	return b, nil
}

// run runs a command or code in an app's box. The wall time and output are
// held to the granted limits here; the box's own limits are the node's.
// The runs-per-minute limit is checked and counted under one lock.
func (s *sdkSandbox) run(ctx context.Context, a sdkApp, id string, ex sdksandbox.Exec, stream func(string, []byte)) (sdksandbox.ExecResult, *sdksandbox.Refusal) {
	b, conn, ref := s.boxConn(a, id)
	if ref != nil {
		return sdksandbox.ExecResult{}, ref
	}
	now := s.now()
	s.mu.Lock()
	n, kept := sdksandbox.RunsInLastMinute(s.runs[a.rec.ID], now)
	if ref := a.limits.quota.CheckRun(a.rec.Name, sdksandbox.Usage{RunsLastMinute: n}); ref != nil {
		s.runs[a.rec.ID] = kept
		s.mu.Unlock()
		return sdksandbox.ExecResult{}, ref
	}
	s.runs[a.rec.ID] = append(kept, now)
	s.mu.Unlock()
	execID := s.execID()
	ex, ref = s.beginRun(ctx, execID, b.Backend, ex)
	if ref != nil {
		// Nothing ran: the run's slot in the runs-per-minute count is
		// given back.
		s.unspendRun(a.rec.ID, now)
		return sdksandbox.ExecResult{}, ref
	}
	res, err := sdkExec(ctx, conn, id, execID, ex, stream)
	if errors.Is(err, sandboxremote.ErrNotFound) {
		s.finishRun(ctx, execID, nil, sdkOutcomeError)
		s.boxGone(b)
		return sdksandbox.ExecResult{}, errBoxGone
	}
	s.finishRun(ctx, execID, res.Used, res.Outcome)
	res.ExecID = execID
	s.markRun(b.RunLabel, func(r *sdkRunRecord) { r.Execs++; r.LastOutcome = res.Outcome })
	return res, nil
}

// unspendRun takes back one run counted at at for app (a run the ledger
// refused, which never ran).
func (s *sdkSandbox) unspendRun(app string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	runs := s.runs[app]
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i].Equal(at) {
			s.runs[app] = append(runs[:i:i], runs[i+1:]...)
			return
		}
	}
}

// sdkLedgerRefusalStatus is the HTTP status of a ledger refusal, by its
// code: the refusals the execution contract names are permanent (the run's
// limits, or a backend the ledger does not book), so a retry cannot pass
// and they are no 429. A code this node does not know may be a rate or a
// cap, so it stays 429.
var sdkLedgerRefusalStatus = map[string]int{
	sandboxexec.RefusalLimitInvalid:   400,
	sandboxexec.RefusalBackendUnknown: 409,
}

// sdkLedgerStatus is the status a ledger refusal is answered with.
func sdkLedgerStatus(refusal string) int {
	if st, ok := sdkLedgerRefusalStatus[refusal]; ok {
		return st
	}
	return 429
}

// execID is a fresh execution id.
func (s *sdkSandbox) execID() string { return "sdkx_" + s.randomHex(12) }

// sdkLedgerWait bounds the booking of a run's end.
const sdkLedgerWait = 30 * time.Second

// sdkLedgerKeys are the limits a run asks the recorder for: the two the
// box executor holds a run to (sdkExec).
var sdkLedgerKeys = []string{sdksandbox.LimitWallMS, sdksandbox.LimitOutputBytes}

// beginRun books a run before it runs (contract XL-1) and holds it to the
// limits granted, which are never above what the app asked: a recorder that
// fails or refuses runs nothing (fail closed).
func (s *sdkSandbox) beginRun(ctx context.Context, execID, backend string, ex sdksandbox.Exec) (sdksandbox.Exec, *sdksandbox.Refusal) {
	if s.recorder == nil {
		return ex, nil
	}
	want := map[string]int64{}
	for _, k := range sdkLedgerKeys {
		if v, ok := ex.Limits[k]; ok {
			want[k] = v
		}
	}
	granted, refusal, err := s.recorder.Begin(ctx, sdkSandboxOrg, execID, "", backend, want)
	switch {
	case err != nil:
		return ex, &sdksandbox.Refusal{Status: 503, Code: sdksandbox.CodeExecRefused, Message: "The execution ledger could not record the run, so nothing ran."}
	case refusal != "":
		return ex, &sdksandbox.Refusal{Status: sdkLedgerStatus(refusal), Code: sdksandbox.CodeExecRefused, Message: fmt.Sprintf("The execution ledger refused the run (%s), so nothing ran.", refusal)}
	}
	limits := maps.Clone(ex.Limits)
	for _, k := range sdkLedgerKeys {
		if g, ok := granted[k]; ok && g > 0 && g < limits[k] {
			limits[k] = g
		}
	}
	ex.Limits = limits
	return ex, nil
}

// finishRun books what a run used. A failure to book does not change the
// run's answer: the run has happened, and the ledger's sweep marks a run it
// never heard the end of as lost.
func (s *sdkSandbox) finishRun(ctx context.Context, execID string, used map[string]int64, outcome string) {
	if s.recorder == nil {
		return
	}
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sdkLedgerWait)
	defer cancel()
	_ = s.recorder.Finish(fctx, sdkSandboxOrg, execID, used, outcome)
}

// runCode is the one-shot run: a box, the files, the code, the delete.
func (s *sdkSandbox) runCode(ctx context.Context, a sdkApp, in sdksandbox.Created, files []sdksandbox.File, ex sdksandbox.Exec) (sdksandbox.ExecResult, *sdksandbox.Refusal) {
	box, ref := s.createBox(ctx, a, in)
	if ref != nil {
		return sdksandbox.ExecResult{}, ref
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sdkDeleteWait)
		defer cancel()
		_ = s.deleteBox(dctx, a, box.ID, sdkEndOneShot)
	}()
	if len(files) > 0 {
		if ref := s.writeFiles(ctx, a, box.ID, files); ref != nil {
			return sdksandbox.ExecResult{}, ref
		}
	}
	return s.run(ctx, a, box.ID, ex, nil)
}

// ---- the run itself --------------------------------------------------------------

// The run outcomes.
const (
	sdkOutcomeOK      = "ok"
	sdkOutcomeError   = "error"
	sdkOutcomeTimeout = "timeout"
	sdkOutcomeKilled  = "killed"
)

// sdkNoExit is the exit code of a run whose exit status was never read.
const sdkNoExit = -1

// cappedOut collects one stream up to a cap shared by both streams and
// forwards each chunk kept, whole characters only (a character split
// across two writes is sent with the second).
type cappedOut struct {
	mu        *sync.Mutex
	name      string
	buf       bytes.Buffer
	limit     int64
	total     *int64
	truncated bool
	stream    func(string, []byte)
	// pending is the start of a character the last write split.
	pending []byte
	// redact removes the connection's secrets from what is sent on.
	redact func(string) string
}

// sdkRuneCut is the length of p's longest prefix that ends on a whole
// character (a split one at the end is cut; bytes that are not UTF-8 at
// all are kept).
func sdkRuneCut(p []byte) int {
	for i := len(p) - 1; i >= 0 && i >= len(p)-utf8.UTFMax; i-- {
		if utf8.RuneStart(p[i]) {
			if utf8.FullRune(p[i:]) {
				return len(p)
			}
			return i
		}
	}
	return len(p)
}

func (c *cappedOut) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	keep := p
	if left := max(c.limit-*c.total, 0); int64(len(keep)) > left {
		keep, c.truncated = keep[:sdkRuneCut(keep[:left])], true
	}
	*c.total += int64(len(keep))
	c.buf.Write(keep)
	if c.stream != nil && len(keep) > 0 {
		data := append(slices.Clip(c.pending), keep...)
		cut := sdkRuneCut(data)
		c.pending = append([]byte(nil), data[cut:]...)
		if cut > 0 {
			c.stream(c.name, []byte(c.redact(string(data[:cut]))))
		}
	}
	return len(p), nil
}

// flush sends what a split character left (at the end of the run).
func (c *cappedOut) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream != nil && len(c.pending) > 0 {
		c.stream(c.name, []byte(c.redact(string(c.pending))))
		c.pending = nil
	}
}

// sdkExec runs one whole command in a box: code is written to its own file
// for this execution in the workspace and run with its interpreter;
// output is capped at the granted output_bytes and the run is asked to
// stop at the granted wall_ms. The exit code is -1 unless an exit status
// was read. The error is the node's ErrNotFound (the box is gone), else
// nil: every other failure is in the result.
func sdkExec(ctx context.Context, conn sdkConn, box, execID string, ex sdksandbox.Exec, stream func(string, []byte)) (sdksandbox.ExecResult, error) {
	wall, limit := ex.Limits[sdksandbox.LimitWallMS], ex.Limits[sdksandbox.LimitOutputBytes]
	granted := map[string]int64{sdksandbox.LimitWallMS: wall, sdksandbox.LimitOutputBytes: limit}
	failed := func(err error) (sdksandbox.ExecResult, error) {
		if errors.Is(err, sandboxremote.ErrNotFound) {
			return sdksandbox.ExecResult{}, err
		}
		return sdksandbox.ExecResult{ExitCode: sdkNoExit, Outcome: sdkOutcomeError, Detail: sdksandbox.Sentence(conn.redact(err.Error())), Granted: granted}, nil
	}
	argv := ex.Argv
	if len(argv) == 0 {
		rt, ref := sdksandbox.RuntimeFor(ex.Runtime)
		if ref != nil {
			return sdksandbox.ExecResult{ExitCode: sdkNoExit, Outcome: sdkOutcomeError, Detail: ref.Message, Granted: granted}, nil
		}
		p := rt.CodePath(execID)
		code := ex.Code
		if err := conn.client.WriteFiles(ctx, box, []sandboxremote.UploadFile{{Path: p, Mode: 0o644, Size: int64(len(code)), Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(code)), nil
		}}}); err != nil {
			return failed(err)
		}
		argv = append(slices.Clone(rt.Argv), p)
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(wall)*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var total int64
	stdout := &cappedOut{mu: &mu, name: sdksandbox.EventStdout, limit: limit, total: &total, stream: stream, redact: conn.redact}
	stderr := &cappedOut{mu: &mu, name: sdksandbox.EventStderr, limit: limit, total: &total, stream: stream, redact: conn.redact}
	start := time.Now()
	used := func() map[string]int64 {
		mu.Lock()
		defer mu.Unlock()
		return map[string]int64{sdksandbox.LimitWallMS: time.Since(start).Milliseconds(), sdksandbox.LimitOutputBytes: total}
	}
	timedOut := fmt.Sprintf("The run went past its %d ms wall-time limit, so it was asked to stop.", wall)
	proc, err := conn.client.Exec(rctx, box, sandboxremote.ExecSpec{Argv: argv, Env: ex.Env, Cwd: sdksandbox.Workspace, Stderr: stderr})
	if err != nil {
		if rctx.Err() != nil && ctx.Err() == nil {
			return sdksandbox.ExecResult{ExitCode: sdkNoExit, Outcome: sdkOutcomeTimeout, Detail: timedOut, Granted: granted, Used: used()}, nil
		}
		res, nerr := failed(err)
		res.Used = used()
		return res, nerr
	}
	defer func() { _ = proc.Close() }()
	_, copyErr := io.Copy(stdout, proc)
	code, waitErr := proc.Wait(rctx)
	res := sdksandbox.ExecResult{ExitCode: sdkNoExit, Granted: granted}
	if waitErr == nil {
		res.ExitCode = code
	}
	switch {
	case rctx.Err() != nil && ctx.Err() == nil:
		_ = proc.Kill(context.WithoutCancel(ctx))
		res.Outcome, res.Detail = sdkOutcomeTimeout, timedOut
	case ctx.Err() != nil:
		_ = proc.Kill(context.WithoutCancel(ctx))
		res.Outcome, res.Detail = sdkOutcomeKilled, "The caller went away, so the run was stopped."
	case waitErr != nil:
		if errors.Is(waitErr, sandboxremote.ErrNotFound) {
			return sdksandbox.ExecResult{}, waitErr
		}
		res.Outcome, res.Detail = sdkOutcomeError, sdksandbox.Sentence(conn.redact(waitErr.Error()))
	case copyErr != nil:
		res.Outcome, res.Detail = sdkOutcomeError, sdksandbox.Sentence(conn.redact(copyErr.Error()))
	case code != 0:
		res.Outcome = sdkOutcomeError
	default:
		res.Outcome = sdkOutcomeOK
	}
	stdout.flush()
	stderr.flush()
	mu.Lock()
	// The output is the app's own, but never carries the node's key (a
	// streamed secret split across two chunks is the one gap).
	res.Stdout, res.Stderr = conn.redact(stdout.buf.String()), conn.redact(stderr.buf.String())
	res.StdoutTruncated, res.StderrTruncated = stdout.truncated, stderr.truncated
	mu.Unlock()
	res.Used = used()
	return res, nil
}
