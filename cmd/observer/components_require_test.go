package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// components_require_test.go: the constraints a test of this package carries
// when it exercises a component (lane MP-GOV3, the MP-L1D remainder). The
// omit-tag CI job (scripts/omit-tag-check.sh) runs this package under every
// distro tag set; a stamped distro build (minimal, developer, managed) starts
// an unconfigured node from its distro's default set rather than from every
// compiled component, so a test that needs, say, the MCP server or the
// claude-code adapter active says so here and is skipped (with the reason)
// where the build leaves it inactive. A plain (full) build resolves every
// compiled component active with no [components] block, so none of these ever
// skips there: the full product's coverage is unchanged.

// defaultSnapshot is the component resolution of an unconfigured node in
// this binary (no [components] block, no governance).
func defaultSnapshot() componentstate.Snapshot {
	return componentstate.Resolve(config.ComponentsConfig{}, nil)
}

// defaultActive reports whether id is active on an unconfigured node.
func defaultActive(id string) bool { return defaultSnapshot().Active(id) }

// requireComponents skips t unless every id is active on an unconfigured
// node of this build (compiled in, and in the default set of a stamped
// distro).
func requireComponents(t *testing.T, ids ...string) {
	t.Helper()
	snap := defaultSnapshot()
	for _, id := range ids {
		if !snap.Active(id) {
			t.Skipf("needs component %s, which is not active by default in this build (distro %q)", id, components.BuildDistro())
		}
	}
}

// requireActiveAdapters is requireComponents for adapter rows by tool name.
func requireActiveAdapters(t *testing.T, tools ...string) {
	t.Helper()
	ids := make([]string, 0, len(tools))
	for _, tool := range tools {
		ids = append(ids, components.AdapterID(tool))
	}
	requireComponents(t, ids...)
}

// requireCompiled skips t unless every id is offered by this build (compiled
// in and, in a stamped distro, part of it), whether or not it is active by
// default: for tests that select or govern the component themselves.
func requireCompiled(t *testing.T, ids ...string) {
	t.Helper()
	offered := map[string]bool{}
	for _, id := range components.Compiled(components.BinaryNode) {
		offered[id] = true
	}
	for _, id := range ids {
		if !offered[id] {
			t.Skipf("needs component %s, which this build does not contain (distro %q)", id, components.BuildDistro())
		}
	}
}

// compiledOut reports whether an omit tag removed component id from this
// test binary (its omit file called components.MarkOmitted), itself or with
// its module root: a child (security.githooks) of an omitted root
// (security) is gone with it, its verbs under the root's compiled-out
// stand-in, though only the root's omit file marks anything. Tests use it
// to assert the build's "not in this build" answer instead of the full
// behaviour (D-535).
func compiledOut(id string) bool {
	omitted := components.Omitted()
	for cur := id; cur != ""; {
		if slices.Contains(omitted, cur) {
			return true
		}
		i := strings.LastIndexByte(cur, '.')
		if i < 0 {
			break
		}
		cur = cur[:i]
	}
	return false
}

// unstampedBuild reports a plain build (the full product), whose unconfigured
// node keeps the legacy "everything compiled is active" base.
func unstampedBuild() bool { return components.BuildDistro() == "" }

// requireUnstampedBuild skips a test that pins that legacy base, which a
// stamped distro build replaces by design with its distro's default set.
func requireUnstampedBuild(t *testing.T) {
	t.Helper()
	if !unstampedBuild() {
		t.Skipf("pins the plain build's legacy everything-active base; this build is stamped %q", components.BuildDistro())
	}
}

// requireSimulatedDistro skips a test that drives the chooser with a fake
// snapshot of other distros (componentstate.ResolveGoverned over
// components.InDistro(d)) when the test binary is stamped with a different
// one: a stamped build's own distro replaces the snapshot's base by design
// (componentstate.ResolveGoverned), so the simulated distro is not what
// the chooser sees. A plain build simulates every distro; a stamped build
// still runs the rows for its own distro.
func requireSimulatedDistro(t *testing.T, distros ...components.Distro) {
	t.Helper()
	stamp := components.BuildDistro()
	if stamp == "" {
		return
	}
	for _, d := range distros {
		if d != stamp {
			t.Skipf("simulates distro %q; this build is stamped %q, whose own distro is the base the chooser sees", d, stamp)
		}
	}
}

// requireFullCompiledBuild skips a test that pins the plain build's FULL
// base: an unstamped build with nothing omitted. An omit tag (or the public
// tree, where obs is compiled out) makes the build's own distro developer or
// custom, so a "full" expectation does not hold there by design (T-767).
func requireFullCompiledBuild(t *testing.T) {
	t.Helper()
	requireUnstampedBuild(t)
	if om := components.Omitted(); len(om) > 0 {
		t.Skipf("pins the plain full build; this build omits %v", om)
	}
}

// TestComponentRequirementsNeverSkipAFullBuild pins the promise above: in a
// plain build every compiled component is active by default, so no
// requireComponents call can skip there.
func TestComponentRequirementsNeverSkipAFullBuild(t *testing.T) {
	if !unstampedBuild() || len(components.Omitted()) > 0 {
		t.Skip("a stamped distro build, or a build with an omit tag, may leave a component inactive by design")
	}
	snap := defaultSnapshot()
	for _, id := range components.Compiled(components.BinaryNode) {
		if !snap.Active(id) {
			t.Errorf("%s is compiled but not active by default in a plain build", id)
		}
	}
}

// selectIfInactive adds ids to cfg's [components] block when an unconfigured
// node of this build leaves them inactive (a published edition starts from
// its own default set, which may not hold the module a test exercises), so
// the test still exercises the active module in every edition; in a build
// where they are active by default (the full build) cfg is left unchanged.
// An id this build does not offer cannot be selected and fails the test:
// such a test needs the component's omit tag instead.
func selectIfInactive(t *testing.T, cfg *config.Config, ids ...string) {
	t.Helper()
	offered := components.Compiled(components.BinaryNode)
	for _, id := range ids {
		if defaultActive(id) {
			continue
		}
		if !slices.Contains(offered, id) {
			t.Fatalf("component %s is not offered by this build (distro %q): the test needs its omit tag", id, components.BuildDistro())
		}
		if !slices.Contains(cfg.Components.Add, id) {
			cfg.Components.Add = append(cfg.Components.Add, id)
		}
	}
}

// selectionTOMLIfInactive is selectIfInactive for a test that writes its
// config file: the [components] lines that select ids where this edition
// leaves them inactive by default, or "" (the full build's file unchanged).
func selectionTOMLIfInactive(t *testing.T, ids ...string) string {
	t.Helper()
	var cfg config.Config
	selectIfInactive(t, &cfg, ids...)
	if len(cfg.Components.Add) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(cfg.Components.Add))
	for _, id := range cfg.Components.Add {
		quoted = append(quoted, `"`+id+`"`)
	}
	return "\n[components]\nadd = [" + strings.Join(quoted, ", ") + "]\n"
}

// securityInertByDefault reports a published edition whose unconfigured
// node leaves the security module inactive: the managed edition, inert until
// the organization's policy allows it (security pillar plan section 6.5).
// A test of what an install with no [components] block sees asserts that
// inert answer there; everywhere else (the full and developer builds) the
// module is active with no block, as such a test assumes.
func securityInertByDefault() bool { return !defaultActive("security") }

// buildOffers reports whether this build offers component id: compiled in
// and, in a stamped distro, part of it (what selectIfInactive can select).
func buildOffers(id string) bool {
	return slices.Contains(components.Compiled(components.BinaryNode), id)
}

// appendSelectionIfInactive appends to the config file at path the
// [components] lines that select ids where this edition leaves them inactive
// by default (selectionTOMLIfInactive); the full build's file is unchanged.
// The file must not already hold a [components] table.
func appendSelectionIfInactive(t *testing.T, path string, ids ...string) {
	t.Helper()
	sel := selectionTOMLIfInactive(t, ids...)
	if sel == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(sel); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// standInVerbs maps each top-level verb this build registers as a
// compiled-out stand-in (compiledOutVerb's annotationCompiledOut) to the
// component it stands in for.
var standInVerbs = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for _, c := range newRootCmd().Commands() {
		if id := c.Annotations[annotationCompiledOut]; id != "" {
			out[c.Name()] = id
		}
	}
	return out
})

// verbCompiledOut reports whether the top-level verb of a command line
// ("benchmark run", "cloud grade-commit") belongs to a component this build
// compiled out: its owner in the catalog's Verbs column is compiled out, or
// the verb is a compiled-out stand-in (`contract`, whose component's column
// lists only serve). Such a verb is the stand-in (compiledOutVerb: "not in
// this build", exit 3), so its subcommands, the routes they call and the
// parity rows that name them are absent by design (D-535).
func verbCompiledOut(line string) bool {
	words := strings.Fields(line)
	if len(words) == 0 {
		return false
	}
	if id, ok := verbComponents()[words[0]]; ok && compiledOut(id) {
		return true
	}
	_, standIn := standInVerbs()[words[0]]
	return standIn
}

// taggedRouteOwners are route prefixes a build-tagged file registers for a
// component whose catalog row has no Routes entry for them, so the
// dashboard's route gate never names their owner. Without the component the
// file is not compiled and the daemon answers its plain 404 (for the SDK
// routes by design: omitmark_apps_sandbox.go). TestDashboardWebCLIParity
// checks each row still covers a registered route where its component is in
// the build.
var taggedRouteOwners = map[string]string{
	"/api/sdk/sandbox":     "apps.sandbox", // sdk_sandbox_routes.go
	"/api/sdk/apps":        "apps.sandbox", // sdk_sandbox_routes.go
	"/api/codeintel/index": "codeintel",    // cliparity_routes_codeintel.go
	"/api/storage/archive": "archive",      // cliparity_routes_archive.go
	"/api/telemetry":       "telemetry",    // telemetry_dashboard*.go, telemetry_view_dashboard.go (no Routes column: not L2-gated, L-490)
}

// routeUnder reports whether a route pattern's path is prefix or lies under
// it on a path-segment boundary (the dashboard's routeComponent rule).
func routeUnder(pattern, prefix string) bool {
	path := pattern
	if _, rest, ok := strings.Cut(pattern, " "); ok {
		path = rest
	}
	p := strings.TrimSuffix(prefix, "/")
	return path == p || strings.HasPrefix(path, p+"/")
}

// routeCompiledOut reports whether a dashboard route pattern ("GET
// /api/obs/x") belongs to a component this build compiled out: the owner
// with the longest prefix in the catalog's Routes column or in
// taggedRouteOwners. Such a route is not registered by design.
func routeCompiledOut(pattern string) bool {
	owner, best := "", -1
	consider := func(prefix, id string) {
		if p := strings.TrimSuffix(prefix, "/"); routeUnder(pattern, p) && len(p) > best {
			owner, best = id, len(p)
		}
	}
	for _, c := range components.ForBinary(components.BinaryNode) {
		for _, prefix := range c.Routes {
			consider(prefix, c.ID)
		}
	}
	for prefix, id := range taggedRouteOwners {
		consider(prefix, id)
	}
	return owner != "" && compiledOut(owner)
}

// selectConfigArgs returns the --config arguments naming a file that
// selects ids where this edition leaves them inactive by default
// (selectionTOMLIfInactive), or nil where every id is active by default (the
// full build's line is unchanged).
func selectConfigArgs(t *testing.T, ids ...string) []string {
	t.Helper()
	sel := selectionTOMLIfInactive(t, ids...)
	if sel == "" {
		return nil
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(sel), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"--config", path}
}

// editionVerbArgs is how a test runs a verb line in this edition when the
// line's top-level verb belongs to a component (verbComponents, the gate's
// owner): unchanged where that component is active by default (always, in
// the full build); with --config naming a file that selects it where this
// edition offers it but leaves it inactive, as on a node that turned the
// module on; and omitted where this build does not offer it, so the verb
// only answers the gate's refusal (checkOmittedVerb).
func editionVerbArgs(t *testing.T, line []string) (args []string, omitted bool) {
	t.Helper()
	if len(line) == 0 {
		return line, false
	}
	id, ok := verbComponents()[line[0]]
	switch {
	case !ok || defaultActive(id):
		return line, false
	case !buildOffers(id):
		return line, true
	}
	return append(slices.Clip(line), selectConfigArgs(t, id)...), false
}

// verbExitCode is the exit code a verb's error carries: 0 for nil, the
// exitErr it wraps, else -1 (an error with no code).
func verbExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ec exitErr
	if errors.As(err, &ec) {
		return int(ec)
	}
	return -1
}

// checkOmittedVerb asserts the answer of a verb line whose component this
// build does not offer: the gate's refusal (exit 3) with nothing sent (D-535).
func checkOmittedVerb(t *testing.T, line []string, exit, sent int) {
	t.Helper()
	if exit != componentstate.RefusalExitCode || sent != 0 {
		t.Errorf("%v: exit %d, sent %d requests; this build does not offer the verb's component, so want its refusal (exit %d) and nothing sent", line, exit, sent, componentstate.RefusalExitCode)
	}
}

// requireInBuild skips unless every component is in this build and not
// blocked: active, or available and off (the developer edition's obs). A
// test that turns the component on itself needs no more (POLISH-F2 F2-1).
func requireInBuild(t *testing.T, ids ...string) {
	t.Helper()
	snap := defaultSnapshot()
	for _, id := range ids {
		d, ok := snap.Decision(id)
		if !ok || d.State == components.StateAbsent || d.State == components.StateBlocked {
			t.Skipf("needs component %s in this build (distro %q)", id, components.BuildDistro())
		}
	}
}
