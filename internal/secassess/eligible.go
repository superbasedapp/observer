package secassess

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The live network tier the confined kinds need.
const confinedTier = "proxy_only"

// loopbackBackends is the grounded table of sandbox backends that give a box
// a network namespace of its own with a private loopback, so a development
// server started inside the box is reachable only from inside it. A backend is
// listed only with the document that grounds it; every other row is refused
// for a kind whose confinement is the sandbox (plan section 4, rule E9). The
// registry has no "private loopback" column and adding one is a change to
// every backend row, so this is data here until a backend is live checked.
var loopbackBackends = []struct {
	ID     string
	Ground string
}{
	{ID: "bwrap", Ground: "docs/sandboxed-terminals.md, \"It is, by default, loopback isolation\" (security ledger SR27-SBX-1): a private network namespace, loopback only"},
}

// LoopbackBackendIDs returns the ids of the grounded backends, in table order.
func LoopbackBackendIDs() []string {
	out := make([]string, 0, len(loopbackBackends))
	for _, b := range loopbackBackends {
		out = append(out, b.ID)
	}
	return out
}

// loopbackGrounded says whether a backend id is in the grounded table.
func loopbackGrounded(id string) bool {
	for _, g := range loopbackBackends {
		if g.ID == id {
			return true
		}
	}
	return false
}

// backendWhyNotRows is THE table of reasons a backend cannot run an assessment
// that runs only in a sandbox, walked top-down, first match wins, one test row
// each. Structural reasons come first (a remote backend, a backend with no
// private loopback), so a ticked remote row is told it can never be used here,
// not that it is merely unavailable at the moment. live is the live network tier
// the assessment needs (the confined tier, or the internet tier when relaxed).
var backendWhyNotRows = []struct {
	ID   string
	when func(b BackendFact, rt RunTier) bool
	why  func(b BackendFact, rt RunTier) string
}{
	{
		"W1", func(b BackendFact, _ RunTier) bool { return !b.Local },
		func(BackendFact, RunTier) string {
			return "it runs on a remote provider, so it cannot reach your app on this machine or return the result files"
		},
	},
	{
		"W2", func(b BackendFact, _ RunTier) bool { return !loopbackGrounded(b.ID) },
		func(BackendFact, RunTier) string { return "it does not give the box a private loopback of its own" },
	},
	{
		"W3", func(b BackendFact, _ RunTier) bool { return !b.Available },
		func(b BackendFact, _ RunTier) string {
			if r := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(b.Reason), ".")); r != "" {
				return "it is not available (" + r + ")"
			}
			return "it is not available here"
		},
	},
	{
		"W4", func(b BackendFact, _ RunTier) bool { return b.Beta },
		func(BackendFact, RunTier) string {
			return "it is still in beta, and this assessment never runs on a beta backend"
		},
	},
	{
		"W5", func(b BackendFact, rt RunTier) bool { return !fullCaptureOn(b, rt) },
		func(_ BackendFact, rt RunTier) string {
			return "it does not capture the agent's work fully on the " + TierName(rt.backendTier()) + " network tier"
		},
	},
	{
		"W6", func(b BackendFact, rt RunTier) bool { return !slices.Contains(b.Tiers, rt.backendTier()) },
		func(_ BackendFact, rt RunTier) string {
			return "it does not offer the " + TierName(rt.backendTier()) + " network tier"
		},
	},
	{
		// A run that narrows the machine's tier for itself needs a backend that
		// can start one box on a tier of its own (F8).
		"W7", func(b BackendFact, rt RunTier) bool { return rt.Narrowed && !b.NarrowsTier },
		func(BackendFact, RunTier) string {
			return "it cannot start one run on a narrower network than the machine's setting"
		},
	},
}

// backendTier is the live network tier backends are judged on for a run: the
// internet tier when the person's tick relaxes it, the confined tier otherwise
// (a run that narrows itself is judged on the tier its box really gets).
func (t RunTier) backendTier() string {
	if t.Relaxed {
		return "internet"
	}
	return confinedTier
}

// fullCaptureOn says the backend captures the agent's work fully on the tier a
// run's box really gets. The probe's capture level is read on the machine's tier
// (FullCapture); a run that narrows itself reads it on the confined tier.
func fullCaptureOn(b BackendFact, rt RunTier) bool {
	if rt.Narrowed {
		return b.FullCaptureNarrowed
	}
	return b.FullCapture
}

// backendWhyNot is why a backend cannot run an assessment that runs only in a
// sandbox ("" when it can). backendEligible is exactly "no reason", so what the
// plan says and what the launch picks never differ.
func backendWhyNot(b BackendFact, rt RunTier) string {
	for _, r := range backendWhyNotRows {
		if r.when(b, rt) {
			return r.why(b, rt)
		}
	}
	return ""
}

// backendEligible says whether a backend is one an assessment that runs only in
// a sandbox can use on the tier its box really gets (the confined tier, the
// internet tier when it is relaxed, or the confined tier a run narrows itself
// to): grounded for an in-box loopback, available, local, not beta, capturing
// fully, and supporting that tier. Rule E9 and AutoBackendFor both read it, so what
// the plan names and what the launch picks never differ.
func backendEligible(b BackendFact, rt RunTier) bool {
	return backendWhyNot(b, rt) == ""
}

// backendName is how a refusal names a backend: its label, with the id after
// it when the id adds something, or the id when there is no label.
func backendName(b BackendFact) string {
	switch {
	case b.Label == "":
		return b.ID
	case strings.EqualFold(b.Label, b.ID):
		return b.Label
	}
	return b.Label + " (" + b.ID + ")"
}

// joinNames is "a", "a and b", "a, b and c".
func joinNames(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// backendReasonWords says, in short sentences, why the machine's backends do
// not count for an assessment that runs only in a sandbox: first each grounded
// backend (the ones it can use), then the backends the person has ticked that it
// cannot, grouped by reason. A refusal that only says "none is available" sends
// the person to a settings page with no hint which row to look at.
func backendReasonWords(f Facts, rt RunTier) string {
	var parts []string
	for _, g := range loopbackBackends {
		i := slices.IndexFunc(f.Backends, func(b BackendFact) bool { return b.ID == g.ID })
		if i < 0 {
			parts = append(parts, g.ID+" is not one of the backends this machine reports.")
			continue
		}
		if why := backendWhyNot(f.Backends[i], rt); why != "" {
			parts = append(parts, backendName(f.Backends[i])+" cannot be used: "+why+".")
		}
	}
	var order []string
	byWhy := map[string][]string{}
	for _, b := range f.Backends {
		if !b.Enabled || loopbackGrounded(b.ID) {
			continue
		}
		why := backendWhyNot(b, rt)
		if why == "" {
			continue
		}
		if _, ok := byWhy[why]; !ok {
			order = append(order, why)
		}
		byWhy[why] = append(byWhy[why], backendName(b))
	}
	for _, why := range order {
		names := byWhy[why]
		verb := "is"
		if len(names) > 1 {
			verb = "are"
		}
		parts = append(parts, joinNames(names)+" "+verb+" turned on, but cannot run this assessment: "+why+".")
	}
	return strings.Join(parts, " ")
}

// AutoBackendFor is the backend the launch route picks for a kind that runs only
// in a sandbox when the caller names none (Automatic): the first eligible one in
// the probe's order, "" when there is none, judged on the tier the box of a run
// of kind k really gets on this machine (RunTierOf): the confined tier, the
// internet tier when the person's tick relaxes it, or the confined tier a run
// narrows itself to. A plan that is refused before rule E9 has chosen reads it to
// say what the sandbox would be, so a refusal for another reason (a target that
// is not on loopback, say) never reads as "no sandbox is chosen".
func AutoBackendFor(k Kind, f Facts, r Request) string {
	return autoBackend(f, RunTierOf(k, f, r))
}

// autoBackend is the first backend eligible on the run's tier, in the probe's order.
func autoBackend(f Facts, rt RunTier) string {
	for _, b := range f.Backends {
		if backendEligible(b, rt) {
			return b.ID
		}
	}
	return ""
}

// BackendFact is one sandbox backend as the probe reported it, reduced to the
// facts the rules read.
type BackendFact struct {
	ID    string
	Label string
	// Available: the probe says a launch on this row would be built now.
	Available bool
	// Beta: verification is not live.
	Beta bool
	// Local: the row runs on this machine (not a hosted provider).
	Local bool
	// Enabled: the row is turned on in Terminals > Settings (the enabled
	// backends list). Read only to word a refusal: a turned-on row that cannot
	// run this assessment is named, with the reason.
	Enabled bool
	// Reason is the probe's reason an unavailable row is not available here, ""
	// when it is available. Read only to word a refusal.
	Reason string
	// Tiers are the network tiers the row supports.
	Tiers []string
	// FullCapture: the computed capture level on the live tier starts with
	// "full" (the hook path reaches the home daemon and the tier is enforced).
	FullCapture bool
	// MasksSecrets: the row can hide the workspace's secret files inside the box
	// on request (the probe's capability flag; decision D32). Read only by
	// MaskCapabilityOf, never by the eligibility rules.
	MasksSecrets bool
	// RecordsLoopback: the row can build the box inside the recorder's network
	// space (lane A3), the registry's capability flag. Read by RecordCapabilityOf,
	// never by the eligibility rules.
	RecordsLoopback bool
	// NarrowsTier: the row can start one run's box on proxy only while the
	// machine's setting stays internet (F8), the registry's capability flag
	// (sandboxbackend.Capability.CanNarrowTierPerRun).
	NarrowsTier bool
	// FullCaptureNarrowed: the computed capture level on the confined tier (the
	// tier a run that narrows itself gets) starts with "full". FullCapture is
	// read on the machine's own tier; a run that narrows itself reads this one.
	FullCaptureNarrowed bool
}

// Facts is what the dashboard knows when it asks "may this run": plain data
// read from the sandbox probe, the integration registry and the project.
type Facts struct {
	// ProjectOnDisk: the project's folder is a directory on this machine.
	ProjectOnDisk bool
	// SandboxProbed: the daemon has a sandbox probe at all.
	SandboxProbed bool
	// Tier is the live network tier ([terminal.sandbox].egress).
	Tier     string
	Backends []BackendFact
	// ToolSandboxable and ToolSandboxReason are the probe's per-tool answer.
	ToolSandboxable   bool
	ToolSandboxReason string
	// ToolProxyRouted: the tool has a live-verified proxy route.
	ToolProxyRouted bool
	// SourceLiveAvailable: the "live" workspace source is available.
	SourceLiveAvailable bool
	// ProxyPort is Observer's own proxy port (an in-box launcher listens on
	// it), 0 when unknown.
	ProxyPort int
	// GatewayPort is the in-box egress gateway's port when the live tier has
	// a gateway (sandbox.GatewayPort), 0 when it has none or it is unknown.
	GatewayPort int
	// TierRelaxOK says the consent route of the tier relaxation is self (the
	// caller ran ConsentRoute); TierRelax is what the rule re-checks it against
	// (plan section 13.9): the live tier must be internet with a narrowed host
	// list, whatever the caller decided.
	TierRelaxOK bool
	TierRelax   TierFacts
}

// Request is what the caller asks for.
type Request struct {
	Kind ID
	// Target is the typed target URL, ConfirmTarget the string the dialog
	// echoes back as the one the developer saw. With several addresses ConfirmTarget
	// is the ConfirmText of the whole list.
	Target        string
	ConfirmTarget string
	// TargetName is the name the person gave the primary address ("" takes the
	// default); More are the further addresses of a kind that takes several
	// (Kind.MultiTarget), in order. A request with no More is the single-address
	// request it always was.
	TargetName string
	More       []AddressInput
	// Sandbox is whether the caller asked for a sandboxed launch.
	Sandbox bool
	// Backend is the caller's backend choice ("" or "auto" is none).
	Backend string
	// WorkspaceSource is the caller's source ("" is live).
	WorkspaceSource string
	// Plan: the request is a read of the plan, not a launch; the confirmation
	// echo is not required yet.
	Plan bool
	// TierRelax is the developer's tick of the tier relaxation: the run may
	// start under the live internet tier (plan section 13.9).
	TierRelax bool
	// SubAgents is the developer's tick of "let the agent use its own sub-agents"
	// (Kind.SubAgents, lane A7 step 2): false is the default, every time.
	SubAgents bool
}

// Verdict is the answer of Eligible.
type Verdict struct {
	OK bool
	// Rule is the refusing rule's id ("E3"), Code its closed refusal code and
	// Reason the sentence the developer reads (what is wrong, what to do).
	Rule   string
	Code   string
	Reason string
	// Target is the normalized target for a kind that has one: the primary
	// address when there are several.
	Target Target
	// Targets is every address of the run with its name, the primary first
	// (one entry for a single-address run), for a kind that has a target.
	Targets []NamedTarget
	// What the server forces onto the launch.
	ForceSandbox bool
	ForceSource  string
	Backend      string
	// Tier is the network tier the run's box really gets, for a kind that runs
	// only in a sandbox: the machine's own tier, or proxy_only when the run
	// narrows itself (TierNarrowed). Every fact a launch reads "the tier of this
	// run" from is read from here, never from the machine's setting ("" is the
	// machine's default, internet; "" too for a kind with no required sandbox).
	Tier string
	// TierRelaxed says E8 accepted the live tier through the tier relaxation.
	TierRelaxed bool
	// TierNarrowed says the run's box starts on proxy only while the machine's
	// setting is internet and stays as it is (F8, RunTierOf row N4). The launch
	// carries NarrowProxyOnly to the sandbox, which can only narrow internet.
	TierNarrowed bool
}

// runTier is the tier row the verdict decided, read back for the rules after it.
func (v *Verdict) runTier() RunTier {
	return RunTier{Live: v.Tier, Relaxed: v.TierRelaxed, Narrowed: v.TierNarrowed}
}

// The refusal codes.
const (
	CodeNotLaunchable      = "not_agent_shaped"
	CodeProjectMissing     = "project_missing"
	CodeTargetRequired     = "target_required"
	CodeTargetUnconfirmed  = "target_unconfirmed"
	CodeTargetReservedPort = "target_reserved_port"
	// CodeTargetsSingleOnly: more than one address for a kind that tests one.
	CodeTargetsSingleOnly = "targets_single_only"
	// CodeTargetsTooMany: more than MaxTargets addresses.
	CodeTargetsTooMany = "targets_too_many"
	// CodeTargetsConflict: two addresses on one port or under one name, or
	// IPv4 and IPv6 mixed.
	CodeTargetsConflict = "targets_conflict"
	// CodeSubAgentsNotOffered: the sub-agents choice was made for a kind that
	// does not take it (only the penetration test has the switch).
	CodeSubAgentsNotOffered = "subagents_not_offered"
	// CodeSubAgentsNeedHelper: the sub-agents choice was made for a run whose
	// request helper is not in force, so there is no one budget, pace and log
	// for the sub-agents to share. The dashboard's ground says it (it knows the
	// helper), the way it says the endpoint-helper refusal.
	CodeSubAgentsNeedHelper = "subagents_need_helper"
	CodeSandboxRequired     = "sandbox_required"
	CodeSandboxUnavailable  = "sandbox_unavailable"
	CodeTierNotConfined     = "tier_not_confined"
	CodeToolNotProxyRouted  = "tool_not_proxy_routed"
	CodeBackendNotGrounded  = "backend_not_grounded"
	CodeSourceNotLive       = "source_not_live"
)

// rule is one row of the eligibility table. check returns the refusal reason,
// or "" when the row passes; it may fill v for later rows and the caller.
type rule struct {
	ID      string
	Code    string
	Applies func(Kind) bool
	check   func(k Kind, f Facts, r Request, v *Verdict) string
}

func always(Kind) bool           { return true }
func hasTarget(k Kind) bool      { return k.Target == TargetRequired }
func needsSandbox(k Kind) bool   { return k.Sandbox == SandboxRequired }
func launchableKind(k Kind) bool { return k.Launchable }

// rules is THE eligibility table, walked top to bottom; the first refusal
// wins. One test row per rule.
var rules = []rule{
	{ID: "E1", Code: CodeNotLaunchable, Applies: always, check: func(k Kind, _ Facts, _ Request, _ *Verdict) string {
		if k.Launchable {
			return ""
		}
		return k.Reason
	}},
	{ID: "E2", Code: CodeProjectMissing, Applies: launchableKind, check: func(_ Kind, f Facts, _ Request, _ *Verdict) string {
		if f.ProjectOnDisk {
			return ""
		}
		return "This project's folder is not on this machine, so an agent cannot work in it. Pick a project whose folder is here."
	}},
	{ID: "E3a", Code: CodeTargetsSingleOnly, Applies: hasTarget, check: func(k Kind, _ Facts, r Request, _ *Verdict) string {
		if len(r.More) == 0 || k.MultiTarget {
			return ""
		}
		return "This assessment tests one address. Give it one development server, or use the penetration test, which takes several addresses of one project."
	}},
	{ID: "E3b", Code: CodeTargetsTooMany, Applies: hasTarget, check: func(_ Kind, _ Facts, r Request, _ *Verdict) string {
		if 1+len(r.More) <= MaxTargets {
			return ""
		}
		return fmt.Sprintf("That is %d addresses; a pen test takes at most %d. %s", 1+len(r.More), MaxTargets, TooManyTargetsWords)
	}},
	{ID: "E3", Code: CodeTargetRequired, Applies: hasTarget, check: func(_ Kind, _ Facts, r Request, v *Verdict) string {
		several := len(r.More) > 0
		inputs := append([]AddressInput{{Name: r.TargetName, URL: r.Target}}, r.More...)
		for i, in := range inputs {
			t, why := checkOneTarget(in.URL, several, i+1, in.Name)
			if why != "" {
				return why
			}
			name := CleanTargetName(in.Name)
			if name == "" {
				name = DefaultTargetName(i + 1)
			}
			v.Targets = append(v.Targets, NamedTarget{Name: name, Target: t})
		}
		v.Target = v.Targets[0].Target
		return ""
	}},
	{ID: "E3c", Code: CodeTargetsConflict, Applies: hasTarget, check: func(_ Kind, _ Facts, _ Request, v *Verdict) string {
		if len(v.Targets) < 2 {
			return ""
		}
		ins := make([]AddressInput, len(v.Targets))
		for i, t := range v.Targets {
			ins[i] = AddressInput{Name: t.Name, URL: t.Target.String()}
		}
		if _, err := ParseTargets(ins); err != nil && errors.Is(err, ErrTargetsConflict) {
			return "The addresses cannot be tested together: " + strings.TrimPrefix(strings.TrimPrefix(err.Error(), ErrTargetsConflict.Error()), ": ") + ". Give each address its own port and its own name, all on localhost or 127.0.0.1 (or all on [::1])."
		}
		return ""
	}},
	{ID: "E3d", Code: CodeSubAgentsNotOffered, Applies: launchableKind, check: func(k Kind, _ Facts, r Request, _ *Verdict) string {
		if !r.SubAgents || k.SubAgents {
			return ""
		}
		return ReasonSubAgentsNotOffered
	}},
	{ID: "E4", Code: CodeTargetUnconfirmed, Applies: hasTarget, check: func(_ Kind, _ Facts, r Request, v *Verdict) string {
		want := ConfirmText(v.Targets)
		if r.Plan || strings.TrimSpace(r.ConfirmTarget) == want {
			return ""
		}
		if len(v.Targets) > 1 {
			return "The confirmation does not match the addresses (" + want + "). Confirm every address shown, by name."
		}
		return "The confirmation does not match the target (" + v.Target.String() + "). Confirm the exact target shown."
	}},
	{ID: "E5", Code: CodeTargetReservedPort, Applies: hasTarget, check: func(k Kind, f Facts, _ Request, v *Verdict) string {
		for _, nt := range v.Targets {
			// The address is named only when there are several, so the single-address
			// sentence stays what it always was.
			which := ""
			if len(v.Targets) > 1 {
				which = nt.Name + " is on port " + nt.Target.Port + ". "
			}
			// An Endpoint kind's target is an app lane, which Observer's proxy port serves
			// by design (LLMRTAgentCheck has judged the address); the port of the sandbox's
			// own gateway stays reserved for every kind.
			if f.ProxyPort != 0 && nt.Target.PortNumber() == f.ProxyPort && !k.Endpoint {
				return which + "Port " + nt.Target.Port + " is Observer's own proxy port, which the sandbox listens on. Pick the port your development server uses."
			}
			// No gateway listens in a box that narrows itself to proxy only.
			if f.GatewayPort != 0 && !v.TierNarrowed && nt.Target.PortNumber() == f.GatewayPort {
				return which + "Port " + nt.Target.Port + " is the port the sandbox's egress gateway listens on, inside the box. Pick the port your development server uses."
			}
		}
		return ""
	}},
	{ID: "E6", Code: CodeSandboxRequired, Applies: needsSandbox, check: func(_ Kind, _ Facts, r Request, _ *Verdict) string {
		if r.Sandbox {
			return ""
		}
		return "This assessment runs only in a sandbox. Turn on Run in sandbox; it is never run on the bare machine."
	}},
	{ID: "E7", Code: CodeSandboxUnavailable, Applies: needsSandbox, check: func(_ Kind, f Facts, _ Request, v *Verdict) string {
		if !f.SandboxProbed {
			return "This daemon has no sandbox support, and this assessment runs only in a sandbox."
		}
		available := false
		for _, b := range f.Backends {
			if b.Available {
				available = true
			}
		}
		if !available {
			// It needs a local backend with a private loopback; a remote one that
			// is turned on cannot stand in for it, and the person is told which.
			head := "No sandbox backend is available on this machine, and this assessment runs only in a sandbox on a local backend that gives the app its own loopback (today: " + strings.Join(LoopbackBackendIDs(), ", ") + ", on Linux or WSL2)."
			why := backendReasonWords(f, v.runTier())
			if why == "" {
				return head + " " + WhereSandbox + " shows why."
			}
			return head + " " + why + " " + WhereSandbox + " shows what each backend needs."
		}
		if !f.ToolSandboxable {
			reason := f.ToolSandboxReason
			if reason == "" {
				reason = "no grounded sandbox row for this tool"
			}
			return "This agent cannot be sandboxed: " + reason + ". Pick another agent."
		}
		return ""
	}},
	{ID: "E8", Code: CodeTierNotConfined, Applies: needsSandbox, check: func(_ Kind, f Facts, r Request, v *Verdict) string {
		// The tier of the run's box was decided before the walk (RunTierOf): the
		// machine's own when it is already confined, the person's tick (the tier
		// relaxation, plan section 13.9: the tick, the caller's own consent
		// decision AND the live facts must all hold, so a mistaken caller can never
		// widen anything but the internet tier with a host list), or proxy only
		// when this run narrows itself (F8). Anything else is refused here.
		if rt := v.runTier(); rt.Live == confinedTier || rt.Relaxed {
			return ""
		}
		tier := f.Tier
		if tier == "" {
			tier = "internet"
		}
		switch tier {
		case "none":
			return "The sandbox network is set to none, which leaves the agent no route to its model. Set " + LabelSandboxNetwork + " to proxy only in " + WhereSandbox + "."
		default:
			return "The sandbox network is set to " + TierName(tier) + ", which is not confined enough for this assessment." + notNarrowableWords(f, r, tier) +
				" Set " + LabelSandboxNetwork + " to proxy only in " + WhereSandbox + " so the model connection is the only route out."
		}
	}},
	{ID: "E8b", Code: CodeToolNotProxyRouted, Applies: needsSandbox, check: func(_ Kind, f Facts, _ Request, v *Verdict) string {
		// Under the relaxed internet tier an agent that is not proxy routed
		// reaches its model through the egress gateway.
		if f.ToolProxyRouted || v.TierRelaxed {
			return ""
		}
		return "This agent is not routed through Observer's proxy, so with the sandbox network limited to the model proxy it would start with no route to its model. Pick an agent Observer routes (the Adapters page lists them)."
	}},
	{ID: "E9", Code: CodeBackendNotGrounded, Applies: needsSandbox, check: func(_ Kind, f Facts, r Request, v *Verdict) string {
		choice := strings.TrimSpace(r.Backend)
		if choice == "auto" {
			choice = ""
		}
		for _, b := range f.Backends {
			if choice != "" && b.ID != choice {
				continue
			}
			if backendEligible(b, v.runTier()) {
				v.Backend = b.ID
				return ""
			}
		}
		if choice != "" {
			why := "it must be available, local, not beta, give the box its own loopback and capture fully on the live network tier"
			if i := slices.IndexFunc(f.Backends, func(b BackendFact) bool { return b.ID == choice }); i >= 0 {
				if w := backendWhyNot(f.Backends[i], v.runTier()); w != "" {
					why = w
				}
			}
			return "The sandbox backend " + choice + " is not one this assessment can use: " + why + ". Pick Automatic or " + strings.Join(LoopbackBackendIDs(), ", ") + "."
		}
		head := "No sandbox backend on this machine is grounded for an in-box loopback target (today: " + strings.Join(LoopbackBackendIDs(), ", ") + ", on Linux or WSL2, available and not beta)."
		if why := backendReasonWords(f, v.runTier()); why != "" {
			head += " " + why
		}
		return head + " Set one up under " + WhereSandbox + "."
	}},
	{ID: "E10", Code: CodeSourceNotLive, Applies: needsSandbox, check: func(_ Kind, f Facts, r Request, _ *Verdict) string {
		src := strings.TrimSpace(r.WorkspaceSource)
		if src != "" && src != "live" {
			return "A sandboxed assessment uses the live workspace: a clone gives Observer no way to read the result files the agent writes. Choose the live workspace."
		}
		if !f.SourceLiveAvailable {
			return "The live workspace source is not available on this machine, and the result files are read from it."
		}
		return ""
	}},
}

// checkOneTarget parses one typed address for rule E3 and returns the target or
// the sentence that refuses it. With several addresses the sentence names the
// address (its position and the name the person gave it); with one it is the
// sentence a single-address request always got.
func checkOneTarget(raw string, several bool, position int, rawName string) (Target, string) {
	label := ""
	if several {
		name := CleanTargetName(rawName)
		if name == "" {
			name = DefaultTargetName(position)
		}
		label = "Address " + strconv.Itoa(position) + " (" + name + "): "
	}
	if strings.TrimSpace(raw) == "" {
		if several {
			return Target{}, label + "Name the development server, for example http://localhost:3000/. It must be on this machine (localhost, 127.0.0.1 or [::1]) and have a port."
		}
		return Target{}, "Name the development server to test, for example http://localhost:3000/. It must be on this machine (localhost, 127.0.0.1 or [::1]) and have a port."
	}
	t, err := ParseTarget(raw)
	if err != nil {
		if errors.Is(err, ErrNotLoopback) {
			return Target{}, label + "The target must be localhost, 127.0.0.1 or [::1] with a port. Only your own app, on this machine, can be tested."
		}
		return Target{}, label + "The target is not usable: " + strings.TrimPrefix(err.Error(), "secassess: ") + "."
	}
	limit := MaxLaunchTargetBytes
	if several {
		limit = MaxSeveralTargetBytes
	}
	if len(t.String()) > limit {
		return Target{}, label + fmt.Sprintf("The target address is over %d characters. Type the development server's address with a short path, for example http://localhost:3000/.", limit)
	}
	return t, ""
}

// RefusalCodes lists the code of every row of the eligibility table, in the order
// the table walks them. The dashboard's table of fixes carries a row for each
// (family start), and a test fails when one is missing.
func RefusalCodes() []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Code)
	}
	return out
}

// Eligible walks the rule table for the kind and returns the first refusal,
// or the verdict a launch is built from. An unknown kind is refused as not
// agent-shaped.
func Eligible(id ID, f Facts, r Request) Verdict {
	k, ok := KindByID(string(id))
	if !ok {
		return Verdict{Rule: "E1", Code: CodeNotLaunchable, Reason: "Unknown assessment kind."}
	}
	var v Verdict
	// The tier the run's box really gets is one fact, decided before any rule
	// reads it (a kind with no required sandbox has no confined tier to judge).
	if needsSandbox(k) {
		rt := RunTierOf(k, f, r)
		v.Tier, v.TierRelaxed, v.TierNarrowed = rt.Live, rt.Relaxed, rt.Narrowed
	}
	for _, rl := range rules {
		if !rl.Applies(k) {
			continue
		}
		if why := rl.check(k, f, r, &v); why != "" {
			v.OK, v.Rule, v.Code, v.Reason = false, rl.ID, rl.Code, why
			return v
		}
	}
	v.OK = true
	if k.Sandbox == SandboxRequired {
		v.ForceSandbox, v.ForceSource = true, "live"
	}
	return v
}

// RuleIDs returns the rule ids in table order (for the plan and the tests).
func RuleIDs() []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.ID)
	}
	return out
}
