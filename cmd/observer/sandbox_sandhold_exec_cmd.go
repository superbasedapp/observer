//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/policyfam/terminalsisolation"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/termcore"
)

// sandbox_sandhold_exec_cmd.go is `observer sandbox key|run|shell` (ported
// from the fork's sandbox_cmd.go, 7c848786e0 and its follow-ups): one-off
// work on the SandHold node this machine is connected to, over the row's
// own credential (sandholdHostedCredential: SANDHOLD_API_KEY with
// SANDHOLD_URL, else the saved sign-in, else the org connection's
// short-lived tokens).
//
// run and shell make a fresh box under the rules a sandboxed terminal's box
// keeps, so a CLI box is never a way around them:
//   - the SandHold component must be selected, and the organization's
//     floors must allow a hosted SandHold box exactly as they would for a
//     sandboxed terminal on the SandHold row (sandholdCLIRules, then
//     sandholdCLIFloorRefusal: sandboxselect.FloorDrop and the egress
//     host pin);
//   - the organization's SandHold policy (sandholdPolicyFor: the org
//     connection when it is required, the published node, its host list as
//     a ceiling and its isolation floor);
//   - the node's answer is read back (sandhold.Box.Create refuses, and
//     deletes, a box that got a more open network or less isolation than
//     asked);
//   - the row's lifetime: a box is created with timeout_seconds (15 minutes
//     by default), extended while the command runs, up to
//     max_lifetime_seconds and never past 24 hours, lowered by a
//     max_run_minutes the person or the organization set; each extension is
//     booked on the hosted spend ledger, so a daily_box_minutes cap counts
//     it (one ledger, one bill: the node charges the account, the ledger
//     only counts).
//
// key mints a SandHold API key and prints it once; minting a credential is
// the person's call: guard R-165 asks before an agent runs it, in both
// guard modes (ledger SANDHOLD-CLI-5).

func init() {
	sandboxSubcommands = append(sandboxSubcommands, newSandboxKeyCmd, newSandboxRunCmd, newSandboxShellCmd)
}

// sandholdCLIMaxLife is the longest a CLI box lives (the SandHold rule: a
// box is extended while its run is active, up to a 24 hour cap).
const sandholdCLIMaxLife = 24 * time.Hour

// sandholdCLIDeleteWait bounds the delete at the end of a run.
const sandholdCLIDeleteWait = 30 * time.Second

// sandholdCLIExtendRetryFirst and sandholdCLIExtendRetryMax are the backoff
// between tries of an extension that may pass (the terminal row's values,
// which live in a Linux-only file).
const (
	sandholdCLIExtendRetryFirst = 5 * time.Second
	sandholdCLIExtendRetryMax   = time.Minute
)

// sandholdClassWords names an isolation class as the node's tier.
func sandholdClassWords(c vocab.IsoClass) string {
	if t, ok := sandhold.TierForClass(c); ok {
		return sandhold.TierTitle(t)
	}
	return string(c)
}

// ---- observer sandbox key ----------------------------------------------------

// sandholdKeyMinTTL is the shortest key a mint asks for.
const sandholdKeyMinTTL = time.Minute

// sandholdKeyNameMax bounds the key's label.
const sandholdKeyNameMax = 128

func newSandboxKeyCmd() *cobra.Command {
	var (
		cfgPath, name string
		ttl           time.Duration
	)
	cmd := &cobra.Command{
		Use:   "key",
		Short: "Mint a SandHold API key for an SDK or CI; it is printed once",
		Long: "Mint a SandHold API key on the connected node for an SDK or a CI job (SANDHOLD_API_KEY).\n" +
			"The key is printed once on stdout; its id and expiry go to stderr. Minting a key is the\n" +
			"person's call: guard asks before an agent runs it. An organization that requires the org\n" +
			"connection for SandHold mints no keys on this machine.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
			if err != nil {
				return fmt.Errorf("sandbox key: load config: %w", err)
			}
			// What the organization publishes for SandHold comes from its
			// managed sandbox document (Published is never read from the
			// file), as `sandbox status` and `connect --org` read it.
			pub := cliEffectiveSandboxConfig(cmd.Context(), cfg, gov.PinsInForce).SandHold.Published
			return runSandholdKey(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), sandholdObserverDir(cfg), pub, name, ttl)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().StringVar(&name, "name", "", "a label for the key")
	cmd.Flags().DurationVar(&ttl, "ttl", 7*24*time.Hour, "key lifetime (the node may cap it)")
	return cmd
}

// sandholdMintedKey is the node's answer to POST /v1/keys.
type sandholdMintedKey struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// runSandholdKey is `observer sandbox key`.
func runSandholdKey(ctx context.Context, out, errOut io.Writer, observerDir string, pub config.TerminalSandboxSandHoldPublished, name string, ttl time.Duration) error {
	name, err := sandholdKeyCheck(pub, name, ttl)
	if err != nil {
		return fmt.Errorf("sandbox key: %w", err)
	}
	api, cred, err := sandholdAPIFor(observerDir)
	if err != nil {
		return fmt.Errorf("sandbox key: %w", err)
	}
	got, err := sandholdMintKey(ctx, api, name, ttl)
	if errors.Is(err, errSandholdNoKey) {
		return fmt.Errorf("sandbox key: %w", err)
	}
	if err != nil {
		return fmt.Errorf("sandbox key: %s", sandboxremote.Redact(err.Error(), cred.Secrets()))
	}
	if _, err := fmt.Fprintln(out, got.Key); err != nil {
		return err
	}
	expires := "at the node's limit"
	if !got.ExpiresAt.IsZero() {
		expires = got.ExpiresAt.UTC().Format(time.RFC3339)
	}
	_, _ = fmt.Fprintf(errOut, "key id %s, expires %s; store it now, it is not shown again\n", sandhold.PlainLine(got.ID), expires)
	return nil
}

// errSandholdOrgKeys refuses a key on a machine whose organization requires
// the org connection for SandHold.
var errSandholdOrgKeys = errors.New("your organization requires the org connection for SandHold, so this machine mints no SandHold keys")

// errSandholdNoKey is a node answer to a mint that carries no usable key.
var errSandholdNoKey = errors.New("the node's answer carried no usable key")

// sandholdKeyCheck is what `sandbox key` and its dashboard twin check before
// any node call: the organization's connection rule, the lifetime and the
// label. It answers the label, trimmed.
func sandholdKeyCheck(pub config.TerminalSandboxSandHoldPublished, name string, ttl time.Duration) (string, error) {
	if pub.Offered && pub.RequireOrgConnection {
		return "", errSandholdOrgKeys
	}
	if ttl < sandholdKeyMinTTL {
		return "", fmt.Errorf("--ttl must be at least %s", sandholdKeyMinTTL)
	}
	name = strings.TrimSpace(name)
	if len(name) > sandholdKeyNameMax || sandhold.PlainLine(name) != name {
		return "", fmt.Errorf("--name must be at most %d printable characters", sandholdKeyNameMax)
	}
	return name, nil
}

// sandholdMintKey asks the node for a key (POST /v1/keys), for `sandbox key`
// and its dashboard twin. A key is one printable token: an answer with
// anything else is errSandholdNoKey. A node error comes back as the node
// sent it; the caller redacts it.
func sandholdMintKey(ctx context.Context, api *sandhold.Client, name string, ttl time.Duration) (sandholdMintedKey, error) {
	var got sandholdMintedKey
	body := map[string]any{"name": name, "ttlSeconds": int64(ttl / time.Second)}
	if err := api.Do(ctx, http.MethodPost, "/v1/keys", body, &got); err != nil {
		return sandholdMintedKey{}, err
	}
	if got.Key == "" || strings.ContainsAny(got.Key, " \t") || sandhold.PlainLine(got.Key) != got.Key {
		return sandholdMintedKey{}, errSandholdNoKey
	}
	return got, nil
}

// ---- observer sandbox run / shell: the plan ---------------------------------

// sandholdBoxFlags are the create options run and shell share.
type sandholdBoxFlags struct {
	configPath string
	template   string
	isolation  string
	allow      []string
	open       bool
	timeout    time.Duration
	keep       bool
}

func (f *sandholdBoxFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.configPath, "config", "", "config file (default ~/.observer/config.toml)")
	cmd.Flags().StringVar(&f.template, "template", "", "a template the node holds (default: [terminal.sandbox.sandhold].template, else the node's default)")
	cmd.Flags().StringVar(&f.isolation, "isolation", "", "the isolation to require: a tier (shared, shielded, sealed, vault) or a level (container, user-kernel, microvm); default: the node places it, at the stronger of [terminal.sandbox].min_isolation and your organization's SandHold floor")
	cmd.Flags().StringSliceVar(&f.allow, "allow", nil, "hosts the box may reach (no network at all otherwise), within your organization's SandHold host list")
	cmd.Flags().BoolVar(&f.open, "open-network", false, "an open network instead of a host list (refused when your organization publishes a host list)")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 0, "the box's create lifetime, extended while the command runs (default: [terminal.sandbox.sandhold].timeout_seconds, 15m)")
	cmd.Flags().BoolVar(&f.keep, "keep", false, "keep the box after the command ends; it then stops by itself at its last granted time")
}

// sandholdCLIFacts are the facts one run or shell's box is planned from.
type sandholdCLIFacts struct {
	flags sandholdBoxFlags
	// sandbox is the effective [terminal.sandbox]: as loaded with the
	// organization's pins and their marks applied (config.LoadGovernance),
	// then the in-force managed sandbox document composed onto it
	// (cliReadSandboxManaged): the SandHold row and what the organization
	// publishes for it, the hosted limits and the egress host pin.
	sandbox config.TerminalSandboxConfig
	// backendsPinned: the organization pinned terminal.sandbox.backends
	// (the governance overlay applied that key).
	backendsPinned bool
	// managedBackends is the backend list the organization's managed
	// sandbox document sets, as it wrote it; backendsManaged is false when
	// the document sets none or a pin of the key won.
	managedBackends []string
	backendsManaged bool
	conn            *sandhold.Connection
	source          string
	// floors is the organization's terminals.isolation spec (ok false:
	// none in force).
	floors   terminalsisolation.PolicySpec
	floorsOK bool
	// selected: the SandHold component is selected on this machine.
	selected bool
}

// sandholdCLIPlan is one run or shell's box: the spec it is created with
// and its lifetime caps.
type sandholdCLIPlan struct {
	spec sandboxremote.BoxSpec
	caps hostedSpendCaps
	// floorFrom names a floor that raised the isolation ("" for none).
	floorFrom string
}

// sandholdCLIRules refuse a CLI box for what only a CLI box has, walked
// top-down before the organization's floors; the first row that matches
// answers. Everything else a sandboxed terminal's launch is judged by is
// judged the same way here (sandholdCLIFloorRefusal).
var sandholdCLIRules = []struct {
	name   string
	refuse func(f sandholdCLIFacts) string
}{
	{"component", func(f sandholdCLIFacts) string {
		if f.selected {
			return ""
		}
		return "SandHold is not selected on this machine (Settings > Components, " + sandholdComponent + ")"
	}},
	// The verb itself asks for a SandHold box, so this machine's own
	// [terminal.sandbox].backends list (which rows a terminal may choose)
	// does not decide; the organization's list does, as it does for a
	// terminal: a pin of it that left no backend or left SandHold out, or a
	// managed sandbox document whose list leaves SandHold out. The
	// document's list is read as written: the filter that keeps a body from
	// adding an explicit-only row this machine does not list
	// (filterManagedBackends) is about which rows a terminal may choose, and
	// this verb names its row.
	{"org backends list", func(f sandholdCLIFacts) string {
		if f.sandbox.PinnedNoBackend != "" {
			return "your organization's pin of " + f.sandbox.PinnedNoBackend + " allows none of the sandbox backends this machine is set to use"
		}
		if f.backendsPinned && !slices.Contains(f.sandbox.Backends, sandboxbackend.BackendSandHold) {
			return "your organization's pin of terminal.sandbox.backends does not include SandHold"
		}
		if f.backendsManaged && !slices.Contains(f.managedBackends, sandboxbackend.BackendSandHold) {
			if len(f.managedBackends) == 0 {
				return "your organization's sandbox policy (terminal.sandbox.backends) enables no sandbox backend"
			}
			return "your organization's sandbox policy (terminal.sandbox.backends) does not include SandHold"
		}
		return ""
	}},
	// No terminal captures a CLI box, so a floor that requires full capture
	// refuses it whatever the capture rules would compute for a terminal.
	{"full capture", func(f sandholdCLIFacts) string {
		if !f.floorsOK || !f.floors.RequireFullCapture {
			return ""
		}
		return "your organization requires every sandboxed run to be captured, and `observer sandbox run|shell` runs outside a captured terminal; start a sandboxed terminal instead"
	}},
}

// sandholdCLIFloorRefusal judges the box by the organization's floors
// exactly as a sandboxed terminal's launch on the SandHold row is judged
// (hostedDriver.floor): the selection table's floor rules
// (sandboxselect.FloorDrop: beta, the row's own isolation class, egress,
// allowed backends and allow_remote, regions, refusal audit, gateway modes,
// capture) and, on the internet tier, an organization's egress host pin.
// An org floor counts only the row's own class, never the class the node
// claims for a box. "" when nothing refuses.
func sandholdCLIFloorRefusal(f sandholdCLIFacts, tier vocab.Tier) string {
	row, ok := sandboxbackend.Get(sandboxbackend.BackendSandHold)
	if !ok {
		return "the SandHold row is not in this build"
	}
	floors := sandboxFloorsFromSpec(f.floors, f.floorsOK)
	// allow_remote: the verb asks for a hosted box by name, so only an
	// organization's allow_remote = false refuses it (a terminal reads the
	// local backends list here too, see sandholdCLIRules).
	floors.AllowRemote = !(f.floorsOK && f.floors.ForbidRemote)
	in := sandboxselect.Input{
		// A SandHold box names no region, and carries no model key: the
		// command is the person's, so no custody is asked of it.
		Request: sandboxselect.Request{Backend: row.ID, Tier: tier, AcceptReducedCapture: true, ProviderDirect: f.sandbox.EffectiveProviderDirect()},
		Host:    sandboxHostKind(), Floors: floors,
		// Consent is about a workspace leaving this machine; a CLI box gets
		// none, only the command typed, so only the floors decide here.
		Probes: map[string]sandboxselect.Probe{row.ID: {ConsentRecorded: true}},
		Tool:   sandboxselect.Tool{Mapped: true},
	}
	// A hosted row is beta for a floor, as the terminal judges it.
	if drop, dropped := sandboxselect.FloorDrop(row, in, true); dropped {
		label := "isolation floor"
		if k, ok := terminalsisolation.LookupFloorKey(isolationFloorVerdictKey[drop.Verdict]); ok {
			label = k.Label
		}
		return fmt.Sprintf("%s: your organization's sandbox setting %q rules out a SandHold box (%s)", drop.Verdict, label, sandboxDropReason(drop))
	}
	if key := hostedEgressHostsKey(f.sandbox, true); key != "" && tier == vocab.TierInternet {
		return fmt.Sprintf("%s: %s is set, so a SandHold box cannot have a network (its host list can grow after create, so only this machine's own list is taken); run without --allow or --open-network", sandboxselect.VerdictEgressUnsupported, key)
	}
	return ""
}

// sandholdCLITier is the network tier the flags ask for: no flag is no
// network at all; a host list or an open network is the internet tier.
func sandholdCLITier(f sandholdBoxFlags) (vocab.Tier, []string, error) {
	if f.open && len(f.allow) > 0 {
		return "", nil, errors.New("--allow and --open-network cannot be used together")
	}
	var hosts []string
	for _, h := range f.allow {
		h = strings.ToLower(strings.TrimSpace(h))
		if !sandhold.ValidHostEntry(h) {
			return "", nil, fmt.Errorf("--allow %q is not a host a SandHold allow list can carry", sandhold.PlainLine(h))
		}
		hosts = append(hosts, h)
	}
	if f.open || len(hosts) > 0 {
		return vocab.TierInternet, hosts, nil
	}
	return vocab.TierNone, nil, nil
}

// sandholdCLIClass is the isolation class --isolation asks for ("" lets the
// node place the box).
func sandholdCLIClass(word string) (vocab.IsoClass, error) {
	word = strings.ToLower(strings.TrimSpace(word))
	if word == "" || word == "auto" {
		return "", nil
	}
	if c, ok := sandhold.ClassForTier(word); ok {
		return c, nil
	}
	if c, ok := sandhold.ClassForLevel(word); ok {
		return c, nil
	}
	return "", fmt.Errorf("--isolation %q is not a SandHold tier (shared, shielded, sealed, vault) or level (container, user-kernel, microvm)", sandhold.PlainLine(word))
}

// planSandholdCLIBox decides one run or shell's box from local facts. Pure.
func planSandholdCLIBox(f sandholdCLIFacts) (sandholdCLIPlan, error) {
	tier, hosts, err := sandholdCLITier(f.flags)
	if err != nil {
		return sandholdCLIPlan{}, err
	}
	for _, rule := range sandholdCLIRules {
		if why := rule.refuse(f); why != "" {
			return sandholdCLIPlan{}, errors.New(why)
		}
	}
	if why := sandholdCLIFloorRefusal(f, tier); why != "" {
		return sandholdCLIPlan{}, errors.New(why)
	}
	row := f.sandbox.SandHold
	pub := row.Published
	orgList := pub.Offered && pub.NetworkAllowSet
	switch {
	case f.flags.open && orgList:
		return sandholdCLIPlan{}, errors.New("your organization limits SandHold boxes to its host list (hosted_sandhold.network_allow), so --open-network cannot be used; name the hosts with --allow")
	case len(hosts) > 0 && orgList:
		if extra := sandhold.ExtraHosts(hosts, pub.NetworkAllow); len(extra) > 0 {
			return sandholdCLIPlan{}, fmt.Errorf("not in your organization's SandHold host list: %s", strings.Join(extra, ", "))
		}
	}
	pol, err := sandholdPolicyFor(sandholdPolicyFacts{local: hosts, pub: pub, conn: f.conn, source: f.source, tier: tier})
	if err != nil {
		return sandholdCLIPlan{}, err
	}
	asked, err := sandholdCLIClass(f.flags.isolation)
	if err != nil {
		return sandholdCLIPlan{}, err
	}
	// This machine's own floor ([terminal.sandbox].min_isolation) and the
	// organization's SandHold floor (hosted_sandhold.min_isolation) are
	// asked of the node, as a terminal on this row asks them
	// (hostedDriver.floor, then hostedStrongerFloor): the node must offer
	// this machine a class at or above the machine's floor, the stronger
	// floor raises a class not asked, and a class asked below it is
	// refused. The terminals.isolation floor was judged above against the
	// row's own class only.
	local := vocab.IsoClass(f.sandbox.MinIsolation)
	if reg, ok := sandboxbackend.Get(sandboxbackend.BackendSandHold); ok && local != "" && reg.Iso.Class.Rank() < local.Rank() && !sandboxselect.NodeOffersClass(sandholdNodeTiers(f.conn), local) {
		return sandholdCLIPlan{}, fmt.Errorf("%s: the SandHold node offers this machine no isolation at or above [terminal.sandbox] min_isolation, %s (what it offers: observer sandbox status); lower min_isolation or connect to a node that offers it", sandboxselect.VerdictBelowRequestedClass, sandholdClassWords(local))
	}
	floor, from := hostedStrongerFloor(string(local), pol)
	if floor != "" && from == "" {
		from = "this machine's [terminal.sandbox] min_isolation"
	}
	class := asked
	if floor != "" && vocab.IsoClass(floor).Rank() > asked.Rank() {
		if asked != "" {
			return sandholdCLIPlan{}, fmt.Errorf("--isolation %s is below %s, %s", sandhold.PlainLine(f.flags.isolation), from, sandholdClassWords(vocab.IsoClass(floor)))
		}
		class = vocab.IsoClass(floor)
	} else {
		from = ""
	}
	step := time.Duration(row.EffectiveTimeoutSeconds()) * time.Second
	if f.flags.timeout != 0 {
		if f.flags.timeout < time.Minute || f.flags.timeout > sandholdCLIMaxLife {
			return sandholdCLIPlan{}, fmt.Errorf("--timeout must be 1m to %s", sandholdCLIMaxLife)
		}
		step = f.flags.timeout
	}
	maxLife := min(max(time.Duration(row.EffectiveMaxLifetimeSeconds())*time.Second, step), sandholdCLIMaxLife)
	caps := hostedKeptAliveCaps(f.sandbox.Hosted, 0, step, maxLife)
	template := strings.TrimSpace(f.flags.template)
	if template == "" {
		template = row.Template
	}
	return sandholdCLIPlan{
		spec: sandboxremote.BoxSpec{
			Template: template, TimeoutSeconds: max(int(caps.Step/time.Second), 1), Tier: tier, Isolation: class,
			AllowHosts: pol.AllowHosts, AllowHostsSet: pol.AllowHostsSet, StrictNetwork: pol.StrictNetwork,
		},
		caps: caps, floorFrom: from,
	}, nil
}

// ---- observer sandbox run / shell: the box -----------------------------------

// sandholdCLIBox is one run or shell's box while its command runs.
type sandholdCLIBox struct {
	b           *sandhold.Box
	cred        sandboxremote.Credential
	id          string
	created     time.Time
	deadline    time.Time
	runID       string
	observerDir string
	caps        hostedSpendCaps
	keep        bool
	errOut      io.Writer
	now         func() time.Time
	after       func(time.Duration) <-chan time.Time

	mu  sync.Mutex
	eol string // "\r\n" while the local terminal is raw

	stop context.CancelFunc
	done chan struct{}
}

// sandholdCLISeams are the I/O the box's start reads (tests set them).
var sandholdCLISeams = struct {
	newBox func(observerDir string) (*sandhold.Box, sandboxremote.Credential, error)
	now    func() time.Time
	after  func(time.Duration) <-chan time.Time
}{
	newBox: func(observerDir string) (*sandhold.Box, sandboxremote.Credential, error) {
		cred, err := sandholdHostedCredential(observerDir)
		if err != nil {
			return nil, sandboxremote.Credential{}, err
		}
		b, err := sandholdNewBox(cred, cred.Endpoint)
		return b, cred, err
	},
	now:   time.Now,
	after: time.After,
}

// say prints one line to stderr, in the terminal's current line ending.
func (s *sandholdCLIBox) say(format string, a ...any) {
	s.mu.Lock()
	eol := s.eol
	s.mu.Unlock()
	if eol == "" {
		eol = "\n"
	}
	_, _ = io.WriteString(s.errOut, sandhold.PlainLine(fmt.Sprintf(format, a...))+eol)
}

func (s *sandholdCLIBox) setEOL(eol string) {
	s.mu.Lock()
	s.eol = eol
	s.mu.Unlock()
}

// sandholdCLIInput is what one run or shell reads from this machine before
// its box is planned.
type sandholdCLIInput struct {
	observerDir string
	// sandbox is the effective [terminal.sandbox] (sandholdCLIFacts.sandbox).
	sandbox         config.TerminalSandboxConfig
	backendsPinned  bool
	managedBackends []string
	backendsManaged bool
	floors          terminalsisolation.PolicySpec
	floorsOK        bool
	selected        bool
}

// facts are the plan's facts for one box: this input with the flags and
// the connection.
func (in sandholdCLIInput) facts(flags sandholdBoxFlags, conn *sandhold.Connection, source string) sandholdCLIFacts {
	return sandholdCLIFacts{
		flags: flags, sandbox: in.sandbox, backendsPinned: in.backendsPinned,
		managedBackends: in.managedBackends, backendsManaged: in.backendsManaged,
		conn: conn, source: source,
		floors: in.floors, floorsOK: in.floorsOK, selected: in.selected,
	}
}

// sandholdBackendsPinKey is the governance key of the backends pin.
const sandholdBackendsPinKey = "terminal.sandbox.backends"

// loadSandholdCLIInput reads the config with the organization's pins
// applied (and which pins applied), composes the organization's in-force
// managed sandbox document onto it as every other sandbox verb does
// (cliReadSandboxManaged: what the organization publishes for SandHold, its
// lifetimes and its backends list), and reads the organization's isolation
// floors (fail closed: a floor that cannot be read refuses) and whether the
// SandHold component is selected.
func loadSandholdCLIInput(ctx context.Context, verb, cfgPath string) (sandholdCLIInput, error) {
	cfg, gov, err := config.LoadGovernance(config.LoadOptions{GlobalPath: cfgPath})
	if err != nil {
		return sandholdCLIInput{}, fmt.Errorf("sandbox %s: load config: %w", verb, err)
	}
	spec, ok, err := sandboxCachedIsolationSpec(ctx, cfg)
	if err != nil {
		return sandholdCLIInput{}, fmt.Errorf("sandbox %s: your organization's isolation floors could not be read: %w", verb, err)
	}
	managed := cliReadSandboxManaged(ctx, cfg, gov.PinsInForce)
	backends, backendsManaged := sandholdManagedBackends(managed)
	return sandholdCLIInput{
		observerDir: sandholdObserverDir(cfg), sandbox: managed.sandbox,
		backendsPinned:  slices.Contains(gov.Applied, sandholdBackendsPinKey),
		managedBackends: backends, backendsManaged: backendsManaged,
		floors: spec, floorsOK: ok,
		selected: sandboxDriverSelected(componentSnapshotForConfig(cfg), sandholdComponent),
	}, nil
}

// sandholdManagedBackends is the backend list the in-force managed sandbox
// document sets, as written, and whether it applies: a pinned key keeps its
// pinned value in composition, so then the pin decides, not the document.
func sandholdManagedBackends(r cliSandboxManagedRead) ([]string, bool) {
	if r.body == nil || r.body.Backends == nil {
		return nil, false
	}
	for _, k := range r.refused {
		if k.Key == sandholdBackendsPinKey && k.Reason == sandboxRefusedPinned {
			return nil, false
		}
	}
	return append([]string{}, (*r.body.Backends)...), true
}

// startSandholdCLIBox is one run or shell's box, from this machine's config.
func startSandholdCLIBox(ctx context.Context, verb string, flags sandholdBoxFlags, errOut io.Writer) (*sandholdCLIBox, error) {
	in, err := loadSandholdCLIInput(ctx, verb, flags.configPath)
	if err != nil {
		return nil, err
	}
	return openSandholdCLIBox(ctx, verb, flags, in, errOut)
}

// openSandholdCLIBox plans and creates one run or shell's box and books it
// on the hosted spend ledger. The caller starts its keep-alive and ends it.
func openSandholdCLIBox(ctx context.Context, verb string, flags sandholdBoxFlags, in sandholdCLIInput, errOut io.Writer) (*sandholdCLIBox, error) {
	dir := in.observerDir
	conn, _ := sandholdLoadConnection(dir)
	plan, err := planSandholdCLIBox(in.facts(flags, conn, sandholdHostedCredentialSource(dir)))
	if err != nil {
		return nil, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	b, cred, err := sandholdCLISeams.newBox(dir)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	token, err := termcore.NewToken(8)
	if err != nil {
		return nil, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	s := &sandholdCLIBox{
		b: b, cred: cred, runID: "cli-" + token, observerDir: dir, caps: plan.caps, keep: flags.keep,
		errOut: errOut, now: sandholdCLISeams.now, after: sandholdCLISeams.after,
	}
	if plan.floorFrom != "" {
		s.say("isolation raised to %s by %s", sandholdClassWords(plan.spec.Isolation), plan.floorFrom)
	}
	s.created = s.now()
	if err := s.book(s.created.Add(plan.caps.Step)); err != nil {
		return nil, fmt.Errorf("sandbox %s: %w", verb, err)
	}
	info, err := b.Create(ctx, plan.spec)
	if err != nil {
		s.settle(0)
		return nil, fmt.Errorf("sandbox %s: %s", verb, sandboxremote.Redact(err.Error(), cred.Secrets()))
	}
	s.id, s.deadline = info.ID, info.Deadline
	if s.deadline.IsZero() {
		s.deadline = s.created.Add(plan.caps.Step)
	}
	what := info.Described
	if what == "" {
		what = "on " + cred.Endpoint
	}
	s.say("sandbox %s ready (%s); %s", s.id, what, s.lifeWords())
	return s, nil
}

// lifeWords says how long the box lives.
func (s *sandholdCLIBox) lifeWords() string {
	end := "it is deleted when the command ends"
	if s.keep {
		end = "it is kept after the command ends and stops by itself at its last granted time"
	}
	return fmt.Sprintf("kept alive while the command runs, for at most %d minutes in all; %s", sandboxremote.RanMinutes(s.caps.MaxLife), end)
}

// book reserves the box's minutes up to target on the hosted spend ledger,
// refusing past a daily_box_minutes cap.
func (s *sandholdCLIBox) book(target time.Time) error {
	booked := sandboxremote.RanMinutes(target.Sub(s.created))
	return hostedUpdateLedger(s.observerDir, s.now(), func(l *sandboxremote.Ledger) error {
		day := sandboxremote.DayOf(s.created)
		mine := l.Reserved(s.runID)
		if used := l.Used(sandboxremote.VendorSandHold, day) - mine; s.caps.DailyBoxMinutes > 0 && used+booked > s.caps.DailyBoxMinutes {
			return fmt.Errorf("%s: %d of %d box-minutes used today on SandHold", sandboxremote.VerdictDailyCapReached, used+mine, s.caps.DailyBoxMinutes)
		}
		l.Reserve(sandboxremote.VendorSandHold, sandboxremote.DayOf(s.created), s.runID, booked)
		return nil
	})
}

// settle turns the box's reservation into the minutes it ran.
func (s *sandholdCLIBox) settle(ran time.Duration) {
	_ = hostedUpdateLedger(s.observerDir, s.now(), func(l *sandboxremote.Ledger) error {
		l.Settle(s.runID, ran)
		return nil
	})
}

// startKeepAlive extends the box while its command runs.
func (s *sandholdCLIBox) startKeepAlive(ctx context.Context) {
	kctx, cancel := context.WithCancel(ctx)
	s.stop, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
		s.keepAlive(kctx)
	}()
}

// keepAlive extends the box (one create step at a time) until ctx ends or
// the box reaches its whole life. A definite refusal is printed and ends the
// loop; an extension that may pass is retried with backoff until the box's
// last granted stop time (the terminal row's rules, hostedRun.keepAlive).
func (s *sandholdCLIBox) keepAlive(ctx context.Context) {
	k := sandboxremote.KeepAlive{Step: s.caps.Step, MaxLife: s.caps.MaxLife, Created: s.created}
	for {
		wait, ok := k.Wait(s.now(), s.deadline)
		if !ok {
			s.say("sandbox %s reached its longest life; it stops by itself at %s", s.id, s.deadline.UTC().Format(time.RFC3339))
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-s.after(wait):
		}
		if !s.extendOnce(ctx, k) {
			return
		}
	}
}

// extendOnce sends one extension; false ends the loop.
func (s *sandholdCLIBox) extendOnce(ctx context.Context, k sandboxremote.KeepAlive) bool {
	backoff := sandholdCLIExtendRetryFirst
	for {
		now := s.now()
		secs, ok := k.Extend(now)
		if !ok {
			return false
		}
		target := now.Add(time.Duration(secs) * time.Second)
		if err := s.book(target); err != nil {
			s.say("%s", sandboxremote.KeepAliveRefusal("SandHold", s.id, s.deadline, err))
			return false
		}
		expires, err := s.b.Extend(ctx, s.id, secs)
		if err == nil {
			if expires.IsZero() {
				expires = target
			}
			s.deadline = expires
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		msg := errors.New(sandboxremote.Redact(err.Error(), s.cred.Secrets()))
		if errors.Is(err, sandboxremote.ErrNetworkWider) {
			s.say("SandHold sandbox %s was ended: %v", s.id, msg)
			return false
		}
		if errors.Is(err, sandboxremote.ErrNotFound) || errors.Is(err, sandboxremote.ErrRefused) {
			s.say("%s", sandboxremote.KeepAliveRefusal("SandHold", s.id, s.deadline, msg))
			return false
		}
		if !s.now().Add(backoff).Before(s.deadline) {
			s.say("%s", sandboxremote.KeepAliveRefusal("SandHold", s.id, s.deadline, fmt.Errorf("no try passed before the box's stop time; the last: %w", msg)))
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-s.after(backoff):
		}
		backoff = min(backoff*2, sandholdCLIExtendRetryMax)
	}
}

// end stops the keep-alive and, unless --keep, deletes the box and settles
// its minutes. A kept box keeps its reservation up to its granted time.
func (s *sandholdCLIBox) end(ctx context.Context) {
	if s.stop != nil {
		s.stop()
		<-s.done
	}
	if s.keep {
		s.say("sandbox %s kept; it stops by itself at %s", s.id, s.deadline.UTC().Format(time.RFC3339))
		return
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandholdCLIDeleteWait)
	defer cancel()
	if err := s.b.Delete(dctx, s.id); err != nil && !errors.Is(err, sandboxremote.ErrNotFound) {
		s.say("sandbox %s could not be deleted (%s); it stops by itself at %s", s.id, sandboxremote.Redact(err.Error(), s.cred.Secrets()), s.deadline.UTC().Format(time.RFC3339))
		return
	}
	s.settle(s.now().Sub(s.created))
}

// ---- observer sandbox run ----------------------------------------------------

// sandholdSignalExit is the exit code of a run or shell a signal stopped
// (the shell's 128 + SIGINT).
const sandholdSignalExit = 130

// sandholdRunSignals end `sandbox run`'s command; the box is then deleted
// and its minutes settled (end runs on a context they do not cancel).
var sandholdRunSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}

func newSandboxRunCmd() *cobra.Command {
	var flags sandholdBoxFlags
	cmd := &cobra.Command{
		Use:   "run [flags] -- COMMAND [ARG...]",
		Short: "Run one command in a fresh SandHold box and exit with its exit code",
		Long: "Run one command in a fresh SandHold box and exit with its exit code. The flags go\n" +
			"before the command: everything from the command's first word on is the command's own.\n" +
			"Ctrl-C or SIGTERM stops the command, then the box is deleted (unless --keep).",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), sandholdRunSignals...)
			defer stop()
			s, err := startSandholdCLIBox(ctx, "run", flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			return sandholdRunIn(ctx, s, args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	flags.register(cmd)
	// A flag after the command is the command's (`sandbox run python3
	// x.py --open-network` opens no network), never this verb's.
	cmd.Flags().SetInterspersed(false)
	return cmd
}

// sandholdRunIn runs argv in s's box under its keep-alive, then ends the
// box. A ctx ended by a signal stops the command; the box is still deleted
// (unless --keep) and settled, and the exit is sandholdSignalExit.
func sandholdRunIn(ctx context.Context, s *sandholdCLIBox, argv []string, out, errOut io.Writer) error {
	s.startKeepAlive(ctx)
	code, err := sandholdRunOnce(ctx, s.b, s.id, argv, out, errOut)
	s.end(ctx)
	if ctx.Err() != nil {
		s.say("sandbox run: stopped by a signal")
		return exitErr(sandholdSignalExit)
	}
	if err != nil {
		return fmt.Errorf("sandbox run: %s", sandboxremote.Redact(err.Error(), s.cred.Secrets()))
	}
	if code != 0 {
		return exitErr(code)
	}
	return nil
}

// sandholdRunOnce runs argv to its end in box id, its output streamed, and
// returns its exit code. argv travels in the exec request's body.
func sandholdRunOnce(ctx context.Context, b *sandhold.Box, id string, argv []string, out, errOut io.Writer) (int, error) {
	p, err := b.Exec(ctx, id, sandboxremote.ExecSpec{Argv: argv, Stderr: errOut})
	if err != nil {
		return 0, err
	}
	defer func() { _ = p.Close() }()
	if _, err := io.Copy(out, p); err != nil {
		return 0, err
	}
	return p.Wait(ctx)
}

// ---- observer sandbox shell --------------------------------------------------

func newSandboxShellCmd() *cobra.Command {
	var (
		flags sandholdBoxFlags
		shell string
	)
	cmd := &cobra.Command{
		Use:   "shell",
		Short: "Open an interactive terminal in a fresh SandHold box (deleted on exit unless --keep)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			argv := strings.Fields(shell)
			if len(argv) == 0 {
				return errors.New("sandbox shell: --shell is empty")
			}
			// SIGTERM, SIGHUP (a closed terminal, on unix) and an interrupt
			// that reaches this process (input that is not a terminal) end
			// the session; the box is still deleted and settled.
			ctx, stop := signal.NotifyContext(cmd.Context(), sandholdShellSignals()...)
			defer stop()
			s, err := startSandholdCLIBox(ctx, "shell", flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			code, err := sandholdTerminal(ctx, s, argv, os.Stdin, cmd.OutOrStdout())
			s.end(ctx)
			if ctx.Err() != nil {
				s.say("sandbox shell: stopped by a signal")
				return exitErr(sandholdSignalExit)
			}
			if err != nil {
				return fmt.Errorf("sandbox shell: %s", sandboxremote.Redact(err.Error(), s.cred.Secrets()))
			}
			if code > 0 {
				return exitErr(code)
			}
			return nil
		},
	}
	flags.register(cmd)
	cmd.Flags().StringVar(&shell, "shell", "/bin/bash", "the program to run in the box's terminal")
	return cmd
}

// sandholdTerminal bridges the local terminal to the box's terminal: input
// in, output out (never a NUL, termNoNUL), resizes as they happen (where the
// platform has a resize signal, sandbox_winch_*.go). It returns the
// program's exit code (-1 when the session was cut before it ended).
func sandholdTerminal(ctx context.Context, s *sandholdCLIBox, argv []string, in *os.File, out io.Writer) (int, error) {
	spec := sandboxremote.ExecSpec{Argv: argv, PTY: true, Stdin: true}
	fd := int(in.Fd()) //nolint:gosec // a file descriptor fits an int
	tty := term.IsTerminal(fd)
	if tty {
		if w, h, err := term.GetSize(fd); err == nil {
			spec.Cols, spec.Rows = uint16(w), uint16(h) //nolint:gosec // terminal sizes fit
		}
	}
	p, err := s.b.Exec(ctx, s.id, spec)
	if err != nil {
		return 0, err
	}
	defer func() { _ = p.Close() }()
	// The session outlives the call that started it (a SandHold terminal
	// runs on its own context), so ctx ending (a signal) closes it: the
	// copy below then ends, and the caller deletes and settles the box.
	stopOnEnd := context.AfterFunc(ctx, func() { _ = p.Close() })
	defer stopOnEnd()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if tty {
		if old, err := term.MakeRaw(fd); err == nil {
			s.setEOL("\r\n")
			defer func() {
				_ = term.Restore(fd, old)
				s.setEOL("\n")
			}()
		}
		winch := make(chan os.Signal, 1)
		notifyTerminalResize(winch)
		defer signal.Stop(winch)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-winch:
					if w, h, err := term.GetSize(fd); err == nil {
						_ = p.Resize(ctx, uint16(h), uint16(w)) //nolint:gosec // terminal sizes fit
					}
				}
			}
		}()
	}
	// The keep-alive starts once the line ending is set, so its notes land
	// at the start of a line.
	s.startKeepAlive(ctx)
	go func() {
		// The end of input (a piped script) only stops sending: the session
		// ends when the program in the box exits.
		_, _ = io.Copy(p, in)
	}()
	if _, err := io.Copy(termNoNUL{w: out}, p); err != nil {
		return 0, err
	}
	code, err := p.Wait(ctx)
	if err != nil {
		return -1, nil //nolint:nilerr // a cut session is the end of a shell
	}
	return code, nil
}
