//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/componentsvc"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/hook"
	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
)

// sandbox_sandhold_use.go is "Use SandHold" (Rahul, 2026-11-29: from a
// fresh install to an agent in a SandHold box with clicks only): the one
// change that makes this machine's sandboxed terminals run on SandHold, and
// "Stop using SandHold", which puts back what it changed.
//
// Use SandHold changes exactly four settings, each shown before it is made
// (the dashboard's list and the CLI's lines are this file's plan):
//
//  1. the terminals.sandbox.sandhold component on: added to [components]
//     add (and taken off remove, where the person had put it, the key
//     left in its place as remove = [] when sandhold was all it held), after
//     componentsvc's own preview of that add says it may and would make it
//     run;
//  2. [terminal.sandbox] enabled = true (sandboxed launches on);
//  3. [terminal.sandbox] backends with sandhold first (the rest kept, in
//     their order), so New Terminal's Isolation picker starts on SandHold;
//  4. [terminal.sandbox] default_on = true ("Run in sandbox" starts
//     checked).
//
// It reads and writes the person's own file (config.toml without the
// organization's governance overlay): what the file says is what it
// changes and what Stop using SandHold puts back. The governed config is
// read only to refuse (an organization's backends setting that leaves
// SandHold out) and to show what applies once the organization's settings
// are laid over the file.
//
// The whole change is one key edit plan (the [components] lists and the
// three [terminal.sandbox] keys): rendered and proven in full before
// anything is written (config.RenderKeyEdits: the comment-keeping engine,
// never a re-serialized file, never a second definition of a table), then
// written in one step while the file still holds what was rendered from
// (config.WriteRenderedKeyEdits). A file it cannot change that way (a table
// it writes is an inline table or an array of tables) is refused before
// anything is written, with the reason. The running daemon picks the
// change up at once (applySandboxConfigLive): the sandbox runtime rebuilds
// its drivers from the file, so no restart is needed.
//
// Before it writes, Use SandHold records each key it changes as the file
// held it and as its write will leave it (set or not, the value, the key's
// own text: config.FileStateOf over the current and the rendered bytes),
// the [header] lines it adds (with their text) and whether it creates the
// file. Stop using SandHold puts back each key whose text is still as Use
// SandHold wrote it: a key that was not set is deleted (comment lines above
// it stay), a key that was set gets its own text back in its own place, a
// [header] line it added goes once its section holds nothing (sub-tables
// and arrays of tables below it stay) while the line still reads as it was
// written (a comment added on it keeps it), and a file it created goes
// once it is empty. With nothing changed in between, the file is the same,
// byte for byte. A key the person changed since (its value, or a comment
// added on its line) is left as it is and named. For the component, a list
// changed since gets only terminals.sandbox.sandhold taken out of add (or
// put back on remove); [components] is never rewritten from scratch. The
// undo is one write too: a step that cannot be made writes nothing.
//
// Use SandHold is a second writer of [components] beside componentsvc (the
// one owner of the selection), by design: it holds the same cross-process
// settings-file lock componentsvc holds, writes only the add / remove keys
// componentsvc's own preview of the add computes, and leaves every other
// change of the selection to Components. On a node whose organization
// manages its components, a component cannot be turned back off here
// (componentsvc refuses any removal there), so Use SandHold refuses to turn
// the component on and says to turn it on from Components (where it then
// stays on); with the component already on, it changes only the three keys,
// and Stop using SandHold puts back only those.
//
// Stop using SandHold says when the SDK's sandboxes for AI apps go off with
// the component (they run only on SandHold today).
//
// It never touches [terminal.launch]: allowing an agent, fresh launches and a
// project folder is New Terminal's first-launch consent (POST
// /api/terminal/first-launch), asked when the person picks the agent and the
// folder. It contacts nothing: connecting to a node stays the card's
// Connect.
//
// The record is ~/.observer/sandbox-hosted/sandhold/use.json (owner only,
// written through a synced temporary file, before the config is written).
// One lock (use.lock beside it, with the in-process config write lock
// inside it) covers reading the record, every write of the file and saving
// the record, for an apply and an undo alike.

// sandholdUseVersion is the record's format (4: each key's text before and
// as the write leaves it, the [header] lines added with their text, and the
// component lists changed; an earlier record is not read).
const sandholdUseVersion = 4

// The settings Use SandHold changes, by the name the person reads.
const (
	sandholdUseKeyComponent = "components: " + sandholdComponent
	sandholdUseKeyEnabled   = "terminal.sandbox.enabled"
	sandholdUseKeyBackends  = "terminal.sandbox.backends"
	sandholdUseKeyDefaultOn = "terminal.sandbox.default_on"
)

// The TOML keys Use SandHold writes, and the tables whose [header] line it
// may add, in the order it reads them.
var (
	sandholdUseKeyPaths = [][]string{
		{"components", "add"},
		{"components", "remove"},
		{"terminal", "sandbox", "enabled"},
		{"terminal", "sandbox", "backends"},
		{"terminal", "sandbox", "default_on"},
	}
	sandholdUseTablePaths = [][]string{{"components"}, {"terminal"}, {"terminal", "sandbox"}}
)

// Dotted names of the [components] keys.
const (
	sandholdUseAdd    = "components.add"
	sandholdUseRemove = "components.remove"
)

// sandholdUseChange is one setting a step changes, in words and as values.
type sandholdUseChange struct {
	// Setting names the key ("terminal.sandbox.enabled") or the component.
	Setting string `json:"setting"`
	// Label is what the change does, in plain words.
	Label string `json:"label"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// sandholdUseView is where Use SandHold stands: what it would change, or,
// once in use, what Stop using SandHold would put back.
type sandholdUseView struct {
	// InUse: sandboxed terminals run on SandHold by default here (the
	// component on, sandboxing on, sandhold first, Run in sandbox checked).
	InUse bool `json:"in_use"`
	// Changes is what Use SandHold would change (empty once in use), and
	// Fingerprint what the apply must name.
	Changes     []sandholdUseChange `json:"changes"`
	Fingerprint string              `json:"fingerprint,omitempty"`
	// CanUndo: Use SandHold made changes here that Stop using SandHold can
	// put back; Undo lists them, UndoFingerprint is what the undo names,
	// and Kept names the settings it leaves alone (changed again since, or
	// held by the organization), each with why in KeptWhy.
	CanUndo         bool                `json:"can_undo"`
	Undo            []sandholdUseChange `json:"undo"`
	UndoFingerprint string              `json:"undo_fingerprint,omitempty"`
	Kept            []string            `json:"kept,omitempty"`
	KeptWhy         map[string]string   `json:"kept_why,omitempty"`
	// Refused is why Use SandHold cannot run here ("" when it can).
	Refused string `json:"refused,omitempty"`
	// Effective says what applies once the organization's settings are laid
	// over the file, when that differs from what the file says.
	Effective string `json:"effective,omitempty"`
	// Note is one sentence after an apply or undo ("" when nothing to say).
	Note string `json:"note,omitempty"`
}

// sandholdUseKeyRecord is one key Use SandHold changed: as the file held it
// before, and as Use SandHold left it.
type sandholdUseKeyRecord struct {
	Key    string          `json:"key"`
	Before config.KeyState `json:"before"`
	After  config.KeyState `json:"after"`
}

// sandholdUseHeaderRecord is one [header] line Use SandHold added: the
// table, dotted, and the line's text as its write left it. The undo takes
// the header away only while the line still reads so: a comment the person
// added on it keeps it.
type sandholdUseHeaderRecord struct {
	Table string `json:"table"`
	Line  string `json:"line"`
}

// sandholdUseRecord is what Use SandHold changed.
type sandholdUseRecord struct {
	Version int       `json:"version"`
	At      time.Time `json:"at"`
	// FileAbsent: Use SandHold created config.toml; NoFinalNewline: the
	// file's last line had no line ending.
	FileAbsent     bool `json:"file_absent,omitempty"`
	NoFinalNewline bool `json:"no_final_newline,omitempty"`
	// HeadersAdded are the tables whose own [header] line Use SandHold
	// added, in sandholdUseTablePaths order, each with the line as written.
	HeadersAdded []sandholdUseHeaderRecord `json:"headers_added,omitempty"`
	// ComponentLists are the [components] keys that carried the component
	// change: components.add (sandhold put on it) and components.remove
	// (sandhold taken off it).
	ComponentLists []string `json:"component_lists,omitempty"`
	// Keys are the keys it changed, each as before and as the write left it.
	Keys []sandholdUseKeyRecord `json:"keys"`
	// AfterSum is the sha256 of the file as Use SandHold's write left it.
	AfterSum string `json:"after_sum,omitempty"`
}

// sandholdUseState is what the plan reads.
type sandholdUseState struct {
	// path is the resolved config.toml.
	path string
	// cfg is the person's file config (no governance overlay).
	cfg config.Config
	// pins are the organization's pins in force (nil when none).
	pins map[string]any
	// raw is each key and table of sandholdUse*Paths as the file holds it,
	// text the file's bytes (nil when there is no file) and sum their sha256
	// ("" when there is no file).
	raw  config.FileState
	text []byte
	sum  string
	gov  componentstate.Governed
	// selected: the component is selected; appBoxes: the SDK's sandboxes
	// for AI apps (apps.sandbox) are on. They run on a row that holds app
	// boxes, today only SandHold, so turning the component off stops them.
	selected bool
	appBoxes bool
}

// rawKey returns the file's state of the key with this dotted name.
func (st sandholdUseState) rawKey(name string) config.KeyState {
	for i, p := range sandholdUseKeyPaths {
		if strings.Join(p, ".") == name && i < len(st.raw.Keys) {
			return st.raw.Keys[i]
		}
	}
	return config.KeyState{}
}

// headerLine is the text of table's own [header] line as st holds it (""
// when it has none), table dotted.
func (st sandholdUseState) headerLine(table string) string {
	for i, p := range sandholdUseTablePaths {
		if strings.Join(p, ".") == table && i < len(st.raw.HeaderLines) {
			return st.raw.HeaderLines[i]
		}
	}
	return ""
}

// sandholdUseAppsComponent is the SDK's sandboxes for AI apps.
const sandholdUseAppsComponent = "apps.sandbox"

// sandholdUseLoad reads the person's config at configPath (the path the
// daemon or the CLI was given; "" is the default config) and the
// organization's pins in force.
func sandholdUseLoad(ctx context.Context, configPath string, io sandholdUseIO) (sandholdUseState, error) {
	path, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return sandholdUseState{}, err
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: path, GovernanceSidecar: config.NoGovernanceSidecar})
	if err != nil {
		return sandholdUseState{}, err
	}
	_, outcome, err := config.LoadGovernance(config.LoadOptions{GlobalPath: path})
	if err != nil {
		return sandholdUseState{}, err
	}
	raw, text, sum, err := sandholdUseReadFile(path)
	if err != nil {
		return sandholdUseState{}, err
	}
	gov := io.governed(ctx, cfg)
	snap := componentstate.ResolveGoverned(cfg.Components, nil, gov)
	// apps.sandbox's own opt-in rule (sdkSandboxSelected, in a file this
	// build may not have): a block must select it and the module be on.
	apps := snap.BlockSelects(sandholdUseAppsComponent) && sandboxModuleActive(snap) && snap.ModuleActive(sandholdUseAppsComponent)
	return sandholdUseState{
		path: path, cfg: cfg, pins: outcome.PinsInForce, raw: raw, text: text, sum: sum, gov: gov,
		selected: sandboxDriverSelected(snap, sandholdComponent), appBoxes: apps,
	}, nil
}

// sandholdUseReadFile reads the keys and [header] lines Use SandHold writes
// as the file at path holds them, the file's bytes (nil when there is no
// file) and their sha256.
func sandholdUseReadFile(path string) (config.FileState, []byte, string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own config path
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return config.FileState{}, nil, "", err
	}
	st, sum, err := sandholdUseFileState(b, exists)
	if err != nil {
		return config.FileState{}, nil, "", err
	}
	if !exists {
		b = nil
	}
	return st, b, sum, nil
}

// sandholdUseFileState reads the keys and [header] lines Use SandHold
// writes in a file's bytes, and their sha256 ("" when there is no file).
func sandholdUseFileState(b []byte, exists bool) (config.FileState, string, error) {
	st, err := config.FileStateOf(b, exists, sandholdUseKeyPaths, sandholdUseTablePaths)
	if err != nil {
		return config.FileState{}, "", err
	}
	sum := ""
	if exists {
		h := sha256.Sum256(b)
		sum = hex.EncodeToString(h[:])
	}
	return st, sum, nil
}

// sandholdUseBackends is the backends list with sandhold first and every
// other entry kept in its order.
func sandholdUseBackends(sb config.TerminalSandboxConfig) []string {
	out := []string{sandboxbackend.BackendSandHold}
	for _, b := range sandboxSetupListed(sb) {
		if b != sandboxbackend.BackendSandHold {
			out = append(out, b)
		}
	}
	return out
}

// sandholdUseList renders a backends list for the person.
func sandholdUseList(xs []string) string {
	if len(xs) == 0 {
		return "[]"
	}
	return "[" + strings.Join(xs, ", ") + "]"
}

// sandholdUseChanges is what Use SandHold would change under st, top down.
func sandholdUseChanges(st sandholdUseState) []sandholdUseChange {
	sb := st.cfg.Terminal.Sandbox
	var out []sandholdUseChange
	if !st.selected {
		out = append(out, sandholdUseChange{Setting: sandholdUseKeyComponent, Label: "Turn on SandHold sandboxes (the component)", From: "off", To: "on"})
	}
	if !sb.Enabled {
		out = append(out, sandholdUseChange{Setting: sandholdUseKeyEnabled, Label: "Turn on sandboxed launches", From: "false", To: "true"})
	}
	listed := sandboxSetupListed(sb)
	if want := sandholdUseBackends(sb); !slices.Equal(listed, want) {
		out = append(out, sandholdUseChange{Setting: sandholdUseKeyBackends, Label: "Put SandHold first in the sandbox backends, so New Terminal starts on it", From: sandholdUseList(listed), To: sandholdUseList(want)})
	}
	if !sb.DefaultOn {
		out = append(out, sandholdUseChange{Setting: sandholdUseKeyDefaultOn, Label: "Start New Terminal with Run in sandbox checked", From: "false", To: "true"})
	}
	return out
}

// sandholdUseCodeRefused is the routes' code for an apply this machine's
// components refuse.
const sandholdUseCodeRefused = "refused"

// sandholdUseRefusal is why Use SandHold cannot run under st (nil when it
// can), with the route's status and code.
func sandholdUseRefusal(ctx context.Context, st sandholdUseState, io sandholdUseIO) error {
	// The organization's backends setting, laid over the file as Use
	// SandHold would leave it, must keep SandHold.
	if _, eff := sandholdUseEffective(st); !slices.Contains(eff, sandboxbackend.BackendSandHold) {
		return setupErr(http.StatusForbidden, dashapi.SandboxSetupCodeNotAllowedByOrg, "Your organization's sandbox backends setting (terminal.sandbox.backends) leaves SandHold out on this machine, so New Terminal cannot start on it.")
	}
	if err := sandholdUseComponentRefusal(ctx, st, io); err != nil {
		return err
	}
	// The whole change must be one in-place edit of the file.
	if _, _, err := config.RenderKeyEdits(st.text, st.raw.Exists, sandholdUsePlan(st)); err != nil {
		return sandholdUseEditRefusal(err, "Use SandHold", "then use SandHold")
	}
	return nil
}

// sandholdUseComponentRefusal is why Use SandHold cannot turn the component
// on under st (nil when it can, or when it is on already).
func sandholdUseComponentRefusal(ctx context.Context, st sandholdUseState, io sandholdUseIO) error {
	if st.selected {
		return nil
	}
	// A [components] block that removes the Sandboxes and VMs module itself
	// is the person's explicit choice: adding a driver by name would turn
	// the whole module back on (D-MU3), so Use SandHold asks them to do that
	// in Components instead.
	if sandboxRootRemoved(componentstate.ResolveGoverned(st.cfg.Components, nil, st.gov)) {
		return setupErr(http.StatusConflict, sandholdUseCodeRefused, "The Sandboxes and VMs module is turned off in this machine's components (terminals.sandbox is on the remove list), and turning SandHold on would turn the whole module back on. Turn the module back on in Components first, then use SandHold.")
	}
	svc, err := io.components()
	if err != nil {
		return err
	}
	add, err := svc.Preview(ctx, componentsvc.Change{Add: []string{sandholdComponent}})
	if err != nil {
		return err
	}
	if len(add.ManagedRefused) > 0 {
		return setupErr(http.StatusForbidden, dashapi.SandboxSetupCodeNotAllowedByOrg, "Your organization sets this machine's components: %s", strings.Join(add.ManagedRefused, "; "))
	}
	// Use SandHold writes only the add / remove keys of that add: anything
	// else componentsvc would do (a refused id, a component going off, and
	// with it a teardown) stays Components' to do.
	if len(add.Refused) > 0 || len(add.Deactivated) > 0 {
		return setupErr(http.StatusConflict, sandholdUseCodeRefused, "Turning the SandHold component on here does more than add it (%s); turn it on in Components, where you see all of it.", strings.Join(append(append([]string(nil), add.Refused...), add.Deactivated...), "; "))
	}
	// Stop using SandHold must be able to turn it back off: an
	// organization that manages this machine's components refuses any
	// removal, so the component is turned on from Components instead, where
	// it then stays on.
	rem, err := svc.Preview(ctx, componentsvc.Change{Remove: []string{sandholdComponent}})
	if err != nil {
		return err
	}
	if len(rem.ManagedRefused) > 0 {
		return setupErr(http.StatusForbidden, dashapi.SandboxSetupCodeNotAllowedByOrg, "Your organization manages this machine's components (%s), so Stop using SandHold could not turn the SandHold component back off. Turn it on yourself in Components (it then stays on), and Use SandHold will change only the sandbox settings.", rem.ManagedBy)
	}
	// The component must run once added.
	if after := componentstate.ResolveGoverned(add.Proposed, nil, st.gov); !sandboxDriverSelected(after, sandholdComponent) {
		return setupErr(http.StatusConflict, sandholdUseCodeRefused, "Turning the SandHold component on would not make it run in this machine's components; look at it in Components.")
	}
	return nil
}

// sandholdUsePlan is Use SandHold's whole change to the file under st, as
// one key edit plan: sandhold put on [components] add and taken off remove
// (the keys componentsvc's preview of that add sets, each list in its own
// order, only where it changes), then the three [terminal.sandbox] keys.
func sandholdUsePlan(st sandholdUseState) config.KeyEditPlan {
	var plan config.KeyEditPlan
	if !st.selected {
		if add := sandholdUseStrings(st.rawKey(sandholdUseAdd)); !slices.Contains(add, sandholdComponent) {
			plan.Edits = append(plan.Edits, sandholdUseListEdit(sandholdUseKeyPaths[0], append(add, sandholdComponent), true))
		}
		if rem := sandholdUseStrings(st.rawKey(sandholdUseRemove)); slices.Contains(rem, sandholdComponent) {
			// The key stays, emptied to remove = [] where sandhold was its
			// only entry: deleting it would have the undo write it back at
			// the end of [components], below add and away from a comment
			// above it, instead of in its own place.
			rem = slices.DeleteFunc(rem, func(id string) bool { return id == sandholdComponent })
			plan.Edits = append(plan.Edits, sandholdUseListEdit(sandholdUseKeyPaths[1], rem, true))
		}
	}
	sb := st.cfg.Terminal.Sandbox
	if !sb.Enabled {
		plan.Edits = append(plan.Edits, config.KeyEdit{Path: sandholdUseKeyPaths[2], Present: true, Value: true})
	}
	if want := sandholdUseBackends(sb); !slices.Equal(sandboxSetupListed(sb), want) {
		v := make([]any, len(want))
		for i, b := range want {
			v[i] = b
		}
		plan.Edits = append(plan.Edits, config.KeyEdit{Path: sandholdUseKeyPaths[3], Present: true, Value: v})
	}
	if !sb.DefaultOn {
		plan.Edits = append(plan.Edits, config.KeyEdit{Path: sandholdUseKeyPaths[4], Present: true, Value: true})
	}
	return plan
}

// sandholdUseEditRefusal is the plain reason for a key edit plan the file
// cannot take in place (who is "Use SandHold" or "Stop using SandHold",
// then is how the sentence ends), a 409.
func sandholdUseEditRefusal(err error, who, then string) error {
	var ke *config.KeyEditError
	if errors.As(err, &ke) && len(ke.Within) > 0 {
		name := strings.Join(ke.Within, ".")
		spelled := "an inline table (" + ke.Within[len(ke.Within)-1] + " = { ... })"
		if ke.Form == config.KeyEditWithinArray {
			spelled = "an array of tables ([[" + name + "]])"
		}
		return setupErr(http.StatusConflict, sandholdUseCodeRefused, "%s changes config.toml one setting at a time and keeps everything else as you wrote it, but %s is written there as %s, which it could change only by rewriting the whole file. Write it as a [%s] section, or make these changes yourself, %s.", who, name, spelled, name, then)
	}
	return setupErr(http.StatusConflict, sandholdUseCodeRefused, "%s cannot make this change in config.toml without rewriting the whole file (%v). Make these changes yourself, %s.", who, err, then)
}

// sandholdUseEffective is the backends list Use SandHold would leave in the
// file, and the list that applies once the organization's pins are laid
// over it.
func sandholdUseEffective(st sandholdUseState) (file, eff []string) {
	next := st.cfg
	next.Terminal.Sandbox.Backends = sandholdUseBackends(st.cfg.Terminal.Sandbox)
	file = next.Terminal.Sandbox.Backends
	if len(st.pins) == 0 {
		return file, file
	}
	gov, _ := config.ApplyGovernancePinsTo(next, st.pins)
	return file, config.SandboxEffectiveBackends(&gov)
}

// sandholdUseFingerprint binds an apply or an undo to the list the person
// saw.
func sandholdUseFingerprint(kind string, changes []sandholdUseChange) string {
	if len(changes) == 0 {
		return ""
	}
	b, _ := json.Marshal(changes)
	h := sha256.Sum256(append([]byte(kind+"\n"), b...))
	return hex.EncodeToString(h[:])[:24]
}

// sandholdUseRecordPath is the record of what Use SandHold changed.
func sandholdUseRecordPath(observerDir string) string {
	return filepath.Join(sandholdDir(observerDir), "use.json")
}

// sandholdUseLoadRecord reads the record: nil and no error when there is
// none, or when it is of another version (it cannot be put back by this
// one).
func sandholdUseLoadRecord(observerDir string) (*sandholdUseRecord, error) {
	b, err := hostedReadOwned(sandholdUseRecordPath(observerDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r sandholdUseRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("read %s: %w", sandholdUseRecordPath(observerDir), err)
	}
	if r.Version != sandholdUseVersion {
		return nil, nil
	}
	return &r, nil
}

// sandholdUseSaveRecord writes the record through a synced owner-only
// temporary file and a rename (the caller holds sandholdUseLocked).
func sandholdUseSaveRecord(observerDir string, r sandholdUseRecord) error {
	r.Version = sandholdUseVersion
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	p := sandholdUseRecordPath(observerDir)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".use-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	_, werr := tmp.Write(b)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(name, p)
	}
	if werr != nil {
		_ = os.Remove(name)
		return werr
	}
	sandholdUseSyncDir(dir)
	return nil
}

// sandholdUseSyncDir makes a rename in dir durable where the OS allows it
// (a directory cannot be opened for sync on Windows).
func sandholdUseSyncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the record's own directory under ~/.observer
		_ = d.Sync()
		_ = d.Close()
	}
}

// sandholdUseDropRecord removes the record (the caller holds
// sandholdUseLocked).
func sandholdUseDropRecord(observerDir string) error {
	err := os.Remove(sandholdUseRecordPath(observerDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		sandholdUseSyncDir(sandholdDir(observerDir))
	}
	return err
}

// sandholdUseMu is the in-process half of sandholdUseLocked.
var sandholdUseMu sync.Mutex

// sandholdUseLocked runs fn holding the Use SandHold lock across processes
// (use.lock beside the record) and, inside it, the process's config write
// lock: reading the record, every write of config.toml and saving the
// record happen under one lock.
func sandholdUseLocked(observerDir string, fn func() error) error {
	sandholdUseMu.Lock()
	defer sandholdUseMu.Unlock()
	dir := sandholdDir(observerDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "use.lock"), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: the lock file under ~/.observer/sandbox-hosted the daemon builds
	if err != nil {
		return fmt.Errorf("open the Use SandHold lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := lockFileExclusive(f); err != nil {
		return fmt.Errorf("lock Use SandHold: %w", err)
	}
	defer func() { _ = unlockFile(f) }()
	mu := config.WriteLock()
	mu.Lock()
	defer mu.Unlock()
	return fn()
}

// sandholdUseWriteRendered writes what config.RenderKeyEdits rendered from
// st's bytes, holding the same cross-process settings-file lock componentsvc
// holds for [components]. A file that changed since st was read is not
// written (errSandholdUseStale).
func sandholdUseWriteRendered(st sandholdUseState, text []byte, remove bool) error {
	release, err := hook.LockSettingsFile(st.path)
	if err != nil {
		return err
	}
	defer release()
	_, err = config.WriteRenderedKeyEdits(st.path, st.text, st.raw.Exists, text, remove)
	if errors.Is(err, config.ErrKeyEditFileChanged) {
		return errSandholdUseStale
	}
	return err
}

// sandholdUndo is what Stop using SandHold would do.
type sandholdUndo struct {
	plan    config.KeyEditPlan
	changes []sandholdUseChange
	kept    []string
	keptWhy map[string]string
}

// The reasons a setting is left as it is.
const (
	sandholdKeptChanged = "you changed it again since Use SandHold"
	sandholdKeptByOrg   = "your organization manages this machine's components, so it stays on"
)

// sandholdUndoPlan is what Stop using SandHold would do under st with rec:
// one edit per key whose text is still as Use SandHold wrote it (its
// earlier text back), the component taken back off where a list carrying it
// changed since (sandhold alone taken out of add, or put back on remove),
// and the settings it leaves alone, with why. componentHeld: the
// organization manages this machine's components, so [components] is not
// touched.
func sandholdUndoPlan(st sandholdUseState, rec *sandholdUseRecord, componentHeld bool) sandholdUndo {
	u := sandholdUndo{keptWhy: map[string]string{}}
	if rec == nil {
		return u
	}
	keep := func(name, why string) {
		if _, dup := u.keptWhy[name]; !dup {
			u.kept = append(u.kept, name)
		}
		u.keptWhy[name] = why
	}
	lines := map[string]sandholdUseChange{}
	componentOff := false
	for _, k := range rec.Keys {
		cur := st.rawKey(k.Key)
		path := strings.Split(k.Key, ".")
		carries := slices.Contains(rec.ComponentLists, k.Key)
		switch {
		case carries && componentHeld:
			keep(sandholdUseKeyComponent, sandholdKeptByOrg)
			continue
		case cur.SameValue(k.Before):
			// Already back as it was (put back by hand, or the write that
			// would have changed it never ran).
			continue
		case cur.SameText(k.After):
			u.plan.Edits = append(u.plan.Edits, config.KeyEdit{Path: path, Present: k.Before.Present, Value: k.Before.Value, Raw: k.Before.Raw})
			componentOff = componentOff || carries
		case carries:
			// The list changed since: only sandhold goes back.
			list := sandholdUseStrings(cur)
			has := slices.Contains(list, sandholdComponent)
			switch {
			case k.Key == sandholdUseAdd && has:
				list = slices.DeleteFunc(list, func(id string) bool { return id == sandholdComponent })
				u.plan.Edits = append(u.plan.Edits, sandholdUseListEdit(path, list, k.Before.Present))
				componentOff = true
			case k.Key == sandholdUseRemove && !has:
				u.plan.Edits = append(u.plan.Edits, sandholdUseListEdit(path, append(list, sandholdComponent), true))
				componentOff = true
			}
			continue
		case k.Key == sandholdUseAdd || k.Key == sandholdUseRemove:
			// A list Use SandHold only reordered, changed since: theirs.
			continue
		default:
			keep(sandholdUseKeyName(k.Key), sandholdKeptChanged)
			continue
		}
		if c, ok := sandholdUndoLine(st, k); ok {
			lines[c.Setting] = c
		}
	}
	switch {
	case componentOff:
		lines[sandholdUseKeyComponent] = sandholdUndoComponentLine(st)
	case len(rec.ComponentLists) > 0 && !componentHeld && st.selected:
		// Nothing of Use SandHold's is left on the lists, and the component
		// is on another way the person chose since.
		keep(sandholdUseKeyComponent, sandholdKeptChanged)
	}
	for _, name := range []string{sandholdUseKeyComponent, sandholdUseKeyEnabled, sandholdUseKeyBackends, sandholdUseKeyDefaultOn} {
		if c, ok := lines[name]; ok {
			u.changes = append(u.changes, c)
		}
	}
	// A header Use SandHold added goes (once its section is empty) only
	// while its line reads as written: one the person put a comment on is
	// theirs now.
	for i := len(rec.HeadersAdded) - 1; i >= 0; i-- {
		if h := rec.HeadersAdded[i]; st.headerLine(h.Table) == h.Line {
			u.plan.DropHeaders = append(u.plan.DropHeaders, strings.Split(h.Table, "."))
		}
	}
	u.plan.RemoveIfEmpty = rec.FileAbsent
	// The missing final line ending comes back only when the file is as Use
	// SandHold left it: otherwise the last line may be the person's.
	u.plan.NoFinalNewline = rec.NoFinalNewline && st.sum != "" && st.sum == rec.AfterSum && len(u.kept) == 0
	if len(u.keptWhy) == 0 {
		u.keptWhy = nil
	}
	return u
}

// sandholdUndoComponentLine is the line the undo lists for the component.
func sandholdUndoComponentLine(st sandholdUseState) sandholdUseChange {
	c := sandholdUseChange{Setting: sandholdUseKeyComponent, Label: "Turn SandHold sandboxes (the component) back off", From: "on", To: "off"}
	if st.appBoxes {
		// The SDK's sandboxes for AI apps (apps.sandbox) run on a row that
		// holds app boxes, today only SandHold: with the component off they
		// have nowhere to run, so they go off too (the apps.sandbox
		// component itself stays as it is).
		c.Label += "; sandboxes for your AI apps, which run on SandHold, go off too"
	}
	return c
}

// sandholdUndoLine is the line the undo lists for a recorded sandbox key it
// puts back (false for a [components] list: the component has its own
// line).
func sandholdUndoLine(st sandholdUseState, k sandholdUseKeyRecord) (sandholdUseChange, bool) {
	switch k.Key {
	case sandholdUseKeyEnabled:
		return sandholdUseChange{Setting: sandholdUseKeyEnabled, Label: "Turn sandboxed launches back off", From: "true", To: sandholdUseBool(k.Before)}, true
	case sandholdUseKeyBackends:
		to := sandholdUseStrings(k.Before)
		if !k.Before.Present {
			to = sandboxSetupListed(config.TerminalSandboxConfig{Backend: st.cfg.Terminal.Sandbox.Backend})
		}
		return sandholdUseChange{Setting: sandholdUseKeyBackends, Label: "Put the sandbox backends back as they were", From: sandholdUseList(sandboxSetupListed(st.cfg.Terminal.Sandbox)), To: sandholdUseList(to)}, true
	case sandholdUseKeyDefaultOn:
		return sandholdUseChange{Setting: sandholdUseKeyDefaultOn, Label: "Start New Terminal with Run in sandbox unchecked again", From: "true", To: sandholdUseBool(k.Before)}, true
	}
	return sandholdUseChange{}, false
}

// sandholdUseKeyName is the person's name of a recorded key.
func sandholdUseKeyName(key string) string {
	switch key {
	case sandholdUseAdd, sandholdUseRemove:
		return sandholdUseKeyComponent
	}
	return key
}

// sandholdUseListEdit sets a [components] list, or deletes the key when the
// list is empty and the key was not set before.
func sandholdUseListEdit(path []string, list []string, keepKey bool) config.KeyEdit {
	if len(list) == 0 && !keepKey {
		return config.KeyEdit{Path: path}
	}
	v := make([]any, len(list))
	for i, s := range list {
		v[i] = s
	}
	return config.KeyEdit{Path: path, Present: true, Value: v}
}

// sandholdUseStrings is a key's string-list value.
func sandholdUseStrings(k config.KeyState) []string {
	if !k.Present {
		return nil
	}
	xs, _ := k.Value.([]any)
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// sandholdUseBool renders a bool key's value ("false" when not set: both
// keys default off).
func sandholdUseBool(k config.KeyState) string {
	if b, ok := k.Value.(bool); ok && k.Present {
		return fmt.Sprint(b)
	}
	return "false"
}

// sandholdUseComponentHeld reports whether this machine's components are
// managed by its organization, so Stop using SandHold cannot turn the
// component back off: componentsvc's own refusal of the removal.
func sandholdUseComponentHeld(ctx context.Context, io sandholdUseIO) (bool, error) {
	svc, err := io.components()
	if err != nil {
		return false, err
	}
	p, err := svc.Preview(ctx, componentsvc.Change{Remove: []string{sandholdComponent}})
	if err != nil {
		return false, err
	}
	return len(p.ManagedRefused) > 0, nil
}

// sandholdUsePlanView reads where Use SandHold stands (local facts only).
func sandholdUsePlanView(ctx context.Context, configPath, observerDir string, io sandholdUseIO) (sandholdUseView, error) {
	st, err := sandholdUseLoad(ctx, configPath, io)
	if err != nil {
		return sandholdUseView{}, err
	}
	rec, err := sandholdUseLoadRecord(observerDir)
	if err != nil {
		return sandholdUseView{}, err
	}
	return sandholdUseViewOf(ctx, st, rec, io)
}

// sandholdUseViewOf is the view under st and rec.
func sandholdUseViewOf(ctx context.Context, st sandholdUseState, rec *sandholdUseRecord, io sandholdUseIO) (sandholdUseView, error) {
	v := sandholdUseView{Changes: sandholdUseChanges(st), Undo: []sandholdUseChange{}}
	v.InUse = len(v.Changes) == 0
	v.Fingerprint = sandholdUseFingerprint("use", v.Changes)
	if !v.InUse {
		var se *sandboxSetupError
		if err := sandholdUseRefusal(ctx, st, io); errors.As(err, &se) {
			v.Refused = se.msg
		} else if err != nil {
			return sandholdUseView{}, err
		}
	}
	if file, eff := sandholdUseEffective(st); !slices.Equal(file, eff) && len(eff) > 0 {
		v.Effective = "Your organization's sandbox backends setting applies over this machine's: New Terminal offers " + sandholdUseList(eff) + "."
	}
	held := false
	if rec != nil && len(rec.ComponentLists) > 0 {
		var err error
		if held, err = sandholdUseComponentHeld(ctx, io); err != nil {
			return sandholdUseView{}, err
		}
	}
	u := sandholdUndoPlan(st, rec, held)
	if u.changes != nil {
		v.Undo = u.changes
	}
	if v.Changes == nil {
		v.Changes = []sandholdUseChange{}
	}
	v.CanUndo = len(v.Undo) > 0
	v.UndoFingerprint = sandholdUseFingerprint("undo", v.Undo)
	v.Kept, v.KeptWhy = u.kept, u.keptWhy
	return v, nil
}

// The refusals of an apply or an undo (the routes' codes).
var (
	errSandholdUseStale   = errors.New("the settings changed since this list was shown; look at it again")
	errSandholdUseNothing = errors.New("nothing to change")
)

// sandholdUseIO is what an apply or an undo reads and writes through (tests
// replace the governance, the component service and the live apply).
type sandholdUseIO struct {
	// governed reads the component governance of a loaded config.
	governed func(ctx context.Context, cfg config.Config) componentstate.Governed
	// components is componentsvc for the config: its previews of the add
	// and of the undo's removal hold the organization's refusals and the
	// selection the add makes.
	components func() (*componentsvc.Service, error)
	// applyLive makes the running daemon read [terminal.sandbox] again and
	// answers one of the sandboxLive* outcomes.
	applyLive func(ctx context.Context) string
}

// sandholdUseIOFor is the production IO for surface ("dashboard" in the
// daemon, "cli" otherwise).
func sandholdUseIOFor(configPath, surface string) sandholdUseIO {
	live := sandboxLiveApplyFor(surface, configPath)
	return sandholdUseIO{
		governed:   componentGovernanceFor,
		components: func() (*componentsvc.Service, error) { return newComponentsService(configPath, nil) },
		applyLive:  func(ctx context.Context) string { return live(ctx, sandboxbackend.BackendSandHold) },
	}
}

// sandholdUseApply makes the changes the person saw (fingerprint) in one
// write. The whole change is rendered and proven first; the record (each
// key as the file held it and as the write leaves it) is kept before the
// write, so a write cut off part way, or a crash after it, can still be
// undone.
func sandholdUseApply(ctx context.Context, configPath, observerDir, fingerprint string, io sandholdUseIO) (sandholdUseView, []sandholdUseChange, error) {
	var changes []sandholdUseChange
	err := sandholdUseLocked(observerDir, func() error {
		st, err := sandholdUseLoad(ctx, configPath, io)
		if err != nil {
			return err
		}
		changes = sandholdUseChanges(st)
		if len(changes) == 0 {
			return errSandholdUseNothing
		}
		if fingerprint != sandholdUseFingerprint("use", changes) {
			return errSandholdUseStale
		}
		if err := sandholdUseRefusal(ctx, st, io); err != nil {
			return err
		}
		next := st.cfg
		next.Terminal.Sandbox.Enabled = true
		next.Terminal.Sandbox.DefaultOn = true
		next.Terminal.Sandbox.Backends = sandholdUseBackends(st.cfg.Terminal.Sandbox)
		if err := config.Validate(next); err != nil {
			return err
		}
		plan := sandholdUsePlan(st)
		text, _, err := config.RenderKeyEdits(st.text, st.raw.Exists, plan)
		if err != nil {
			return sandholdUseEditRefusal(err, "Use SandHold", "then use SandHold")
		}
		prev, err := sandholdUseLoadRecord(observerDir)
		if err != nil {
			return err
		}
		rec, err := sandholdUseStartRecord(st, prev, plan, text)
		if err != nil {
			return err
		}
		if err := sandholdUseSaveRecord(observerDir, rec); err != nil {
			return fmt.Errorf("keep the record of what changes: %w", err)
		}
		return sandholdUseWriteRendered(st, text, false)
	})
	if errors.Is(err, errSandholdUseNothing) {
		v, verr := sandholdUsePlanView(ctx, configPath, observerDir, io)
		return v, nil, errors.Join(err, verr)
	}
	if err != nil {
		return sandholdUseView{}, nil, err
	}
	note := sandholdUseLiveNote(ctx, io)
	v, err := sandholdUsePlanView(ctx, configPath, observerDir, io)
	v.Note = note
	return v, changes, err
}

// sandholdUseStartRecord is the record an apply keeps before it writes:
// every key whose text the rendered write changes, as the file holds it now
// and as the write leaves it (text is the rendered file), the [header]
// lines and component lists the write adds, and the written file's sha256.
// A key of the earlier record whose text is still as that Use SandHold
// wrote it keeps its earlier state (with the file-level facts of that first
// Use); a key changed since is recorded afresh, and a record whose every key
// changed since is replaced.
func sandholdUseStartRecord(st sandholdUseState, prev *sandholdUseRecord, plan config.KeyEditPlan, text []byte) (sandholdUseRecord, error) {
	after, sum, err := sandholdUseFileState(text, true)
	if err != nil {
		return sandholdUseRecord{}, err
	}
	rec := sandholdUseRecord{Version: sandholdUseVersion, At: time.Now().UTC(), FileAbsent: !st.raw.Exists, NoFinalNewline: st.raw.NoFinalNewline, AfterSum: sum}
	still := map[string]sandholdUseKeyRecord{}
	if prev != nil {
		for _, k := range prev.Keys {
			if st.rawKey(k.Key).SameText(k.After) {
				still[k.Key] = k
			}
		}
	}
	headersKept := map[string]string{}
	if len(still) > 0 {
		rec.FileAbsent, rec.NoFinalNewline = prev.FileAbsent, prev.NoFinalNewline
		for _, h := range prev.HeadersAdded {
			headersKept[h.Table] = h.Line
		}
		for _, l := range prev.ComponentLists {
			if _, ok := still[l]; ok {
				rec.ComponentLists = append(rec.ComponentLists, l)
			}
		}
	}
	for _, e := range plan.Edits {
		if name := strings.Join(e.Path, "."); (name == sandholdUseAdd || name == sandholdUseRemove) && !slices.Contains(rec.ComponentLists, name) {
			rec.ComponentLists = append(rec.ComponentLists, name)
		}
	}
	for i, p := range sandholdUseKeyPaths {
		name := strings.Join(p, ".")
		before := st.raw.Keys[i]
		if k, ok := still[name]; ok {
			before = k.Before
		}
		if !before.SameText(after.Keys[i]) {
			rec.Keys = append(rec.Keys, sandholdUseKeyRecord{Key: name, Before: before, After: after.Keys[i]})
		}
	}
	for i, p := range sandholdUseTablePaths {
		name := strings.Join(p, ".")
		if !after.Headers[i] {
			continue
		}
		// A header this write adds is recorded as written; one an earlier
		// Use SandHold added keeps the line that one wrote (a comment added
		// since still keeps it at the undo).
		if !st.raw.Headers[i] {
			rec.HeadersAdded = append(rec.HeadersAdded, sandholdUseHeaderRecord{Table: name, Line: after.HeaderLines[i]})
		} else if line, ok := headersKept[name]; ok {
			rec.HeadersAdded = append(rec.HeadersAdded, sandholdUseHeaderRecord{Table: name, Line: line})
		}
	}
	return rec, nil
}

// sandholdUseUndo puts back what Use SandHold changed (the list the person
// saw: fingerprint) in one write and drops the record.
func sandholdUseUndo(ctx context.Context, configPath, observerDir, fingerprint string, io sandholdUseIO) (sandholdUseView, []sandholdUseChange, error) {
	var (
		changes []sandholdUseChange
		u       sandholdUndo
	)
	err := sandholdUseLocked(observerDir, func() error {
		st, err := sandholdUseLoad(ctx, configPath, io)
		if err != nil {
			return err
		}
		rec, err := sandholdUseLoadRecord(observerDir)
		if err != nil {
			return err
		}
		held := false
		if rec != nil && len(rec.ComponentLists) > 0 {
			if held, err = sandholdUseComponentHeld(ctx, io); err != nil {
				return err
			}
		}
		u = sandholdUndoPlan(st, rec, held)
		changes = u.changes
		if len(changes) == 0 {
			// Nothing left to put back (the person changed every key again,
			// or put it back by hand): the record has done its work.
			if rec != nil {
				_ = sandholdUseDropRecord(observerDir)
			}
			return errSandholdUseNothing
		}
		if fingerprint != sandholdUseFingerprint("undo", changes) {
			return errSandholdUseStale
		}
		text, remove, err := config.RenderKeyEdits(st.text, st.raw.Exists, u.plan)
		if err != nil {
			return sandholdUseEditRefusal(err, "Stop using SandHold", "then stop using SandHold")
		}
		if err := sandholdUseWriteRendered(st, text, remove); err != nil {
			return err
		}
		return sandholdUseDropRecord(observerDir)
	})
	if errors.Is(err, errSandholdUseNothing) {
		v, verr := sandholdUsePlanView(ctx, configPath, observerDir, io)
		return v, nil, errors.Join(err, verr)
	}
	if err != nil {
		return sandholdUseView{}, nil, err
	}
	note := sandholdUseLiveNote(ctx, io)
	v, err := sandholdUsePlanView(ctx, configPath, observerDir, io)
	v.Note = note
	// What this undo left alone, and why (the record is gone, so the view
	// no longer knows).
	v.Kept, v.KeptWhy = u.kept, u.keptWhy
	return v, changes, err
}

// sandholdUseLiveNote asks the running daemon to apply the change and says
// so only when it may need a restart.
func sandholdUseLiveNote(ctx context.Context, io sandholdUseIO) string {
	if io.applyLive == nil {
		return ""
	}
	return sandboxLiveApplyNotes[io.applyLive(ctx)]
}
