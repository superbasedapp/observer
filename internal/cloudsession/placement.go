package cloudsession

import (
	"fmt"
	"strings"
)

// placement.go is the placement table (lane CCP-A, plan of record
// docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md §2 and
// §4): where the Rail S commands are delivered from. The commands, the
// flush, the envelope and the destinations are the same either way; the
// placement decides where observer is installed, what the
// self-modification guard baselines against, which destinations the
// placement may deliver to, and how the flush names its capture rail to the
// destination (the X-SBO-Capture-Rail header).
//
//   - repo: `observer cloud-session init` commits the hooks and a setup
//     script into the repository (the original Rail S).
//   - plugin: the superbased Claude Code plugin, delivered through the
//     account (synced, or forced through the org's server-managed settings),
//     whose hooks install the pinned observer into the plugin's own data
//     directory on first use.

// Placement is where a cloud session's capture commands come from.
type Placement string

// The placements.
const (
	// PlacementRepo: hooks committed into the repository (Rail S init).
	PlacementRepo Placement = "repo"
	// PlacementPlugin: hooks shipped by the superbased Claude Code plugin.
	PlacementPlugin Placement = "plugin"
)

// CaptureRailHeader is the request header a flush names its placement in
// (plan §4.5). It is additive: a destination that does not read it ignores
// it, and the value is one of the placement table's spellings.
const CaptureRailHeader = "X-SBO-Capture-Rail"

// PlacementSpec is one row of the placement table.
type PlacementSpec struct {
	Placement Placement
	// InstallDir is the fixed directory observer is installed into ("" when
	// InstallDirEnv names it instead).
	InstallDir string
	// InstallDirEnv names the variable whose value, plus InstallDirSuffix,
	// is the install directory (the plugin's data directory, which only the
	// vendor knows).
	InstallDirEnv    string
	InstallDirSuffix string
	// Baseline is where the self-modification guard reads the expected hook
	// block from (guard.go for the repository, plugin.go for the plugin).
	Baseline BaselineSource
	// RecordsBinaryDigest: the installer records the installed binary's
	// sha256 beside it and the guard compares the running binary with it.
	RecordsBinaryDigest bool
	// Delivery is the org cloud capture token's delivery this placement
	// names in the X-SBO-Capture-Delivery header on an org delivery (the
	// org server's vocabulary, internal/shiptoken Deliveries; "" sends no
	// header). The repository rail ships with a member's ship token, which
	// names no delivery.
	Delivery string
}

// DeliveryClaudePlugin is the delivery the superbased Claude Code plugin
// names (shiptoken.DeliveryClaudePlugin; a cmd test pins the two equal).
const DeliveryClaudePlugin = "claude_plugin"

// BaselinePluginManifest: the hook-block digest the release wrote into the
// plugin (PluginHooksDigestPath), compared with the plugin's hooks file as
// Claude Code loaded it. A plugin has no repository HEAD.
const BaselinePluginManifest BaselineSource = "plugin_manifest"

// placements is THE placement table.
var placements = []PlacementSpec{
	{Placement: PlacementRepo, InstallDir: DefaultInstallDir, Baseline: BaselineHead},
	{Placement: PlacementPlugin, InstallDirEnv: "CLAUDE_PLUGIN_DATA", InstallDirSuffix: "/bin", Baseline: BaselinePluginManifest, RecordsBinaryDigest: true, Delivery: DeliveryClaudePlugin},
}

// Placements returns every placement, in table order.
func Placements() []Placement {
	out := make([]Placement, len(placements))
	for i, p := range placements {
		out[i] = p.Placement
	}
	return out
}

// PlacementFor returns the placement table row for p; "" is the repository.
func PlacementFor(p Placement) (PlacementSpec, error) {
	if p == "" {
		p = PlacementRepo
	}
	for _, r := range placements {
		if r.Placement == p {
			return r, nil
		}
	}
	return PlacementSpec{}, fmt.Errorf("cloudsession: unknown capture rail %q (want one of %v)", p, Placements())
}

// InstallDirFor resolves the row's install directory with env. ok=false
// when the row reads a variable that is not set (the plugin outside Claude
// Code).
func (s PlacementSpec) InstallDirFor(env LookupEnv) (string, bool) {
	if s.InstallDirEnv == "" {
		return s.InstallDir, true
	}
	if env == nil {
		return "", false
	}
	v, ok := env(s.InstallDirEnv)
	v = strings.TrimRight(strings.TrimSpace(v), "/")
	if !ok || v == "" {
		return "", false
	}
	return v + s.InstallDirSuffix, true
}

// DestinationOffered reports whether a flush from placement p may deliver
// to kind (the destination table's placements column).
func DestinationOffered(p Placement, kind DestinationKind) bool {
	if p == "" {
		p = PlacementRepo
	}
	for _, r := range destinations {
		if r.kind != kind {
			continue
		}
		for _, q := range r.placements {
			if q == p {
				return true
			}
		}
	}
	return false
}
