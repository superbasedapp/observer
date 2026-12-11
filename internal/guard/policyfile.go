package guard

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardfallback"
	"github.com/marmutapp/superbased-observer/internal/ipclass"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// Policy-file parsing + matcher compilation (guard spec §4.4): the
// declarative TOML rule format for user (~/.observer/guard-policy.toml)
// and project (<root>/.observer/guard-policy.toml) layers. Matcher
// vocabulary v1; CEL stays behind the Q1 v2 gate.
//
// Parsing is STRICT (unknown keys, unknown matcher fields, missing
// required fields, invalid regexes are all errors) — `observer guard
// lint` (G5) calls the same parser, and a policy file that parses
// here is a policy file that loads. The one asymmetry is the ORG
// layer's unknown keys: the LOADER ignores + notes them so a bundle
// from a newer server cannot disarm an older node's org floor (see
// parsePolicyFile), while Lint still reports them so the authoring/
// publish gate refuses a typo. Go's regexp is RE2: linear-time,
// no catastrophic backtracking class to lint for (a documented selling
// point vs PCRE-based competitors).

// Layer names (trust order is encoded in merge.go, not here).
const (
	layerUser    = "user"
	layerProject = "project"
	// layerTrustedProject is the dashboard-authored, daemon-local
	// per-project layer (guard-rule-management-ui plan §3): it lives
	// under ~/.observer (inside R-160's deny surface, so the agent
	// cannot write it) and therefore carries user-level weaken/disable
	// semantics scoped to one project root — the ONE layer allowed a
	// top-level `disable = [...]` key, and the ONE project-scoped layer
	// that may relax a decision (never below the org floor). Distinct
	// from layerProject, the in-repo, agent-writable, escalate-only file.
	layerTrustedProject = "trusted_project"
	// layerOrg is the org policy-bundle layer (spec §14.2, G13) — the
	// same TOML format as user/project files, delivered signed by the
	// org server and merged as the strictness floor.
	layerOrg = "org"
)

// policyFile is one parsed+compiled policy source.
type policyFile struct {
	layer     string
	rules     []policy.Rule
	overrides []rawOverride
	// notes are non-fatal parse notes: the TOML key paths this binary
	// did not understand and IGNORED. Only the org layer ever fills
	// this (user/project files stay strict — see parsePolicyFile).
	// File order, no de-duplication (the decoder reports each path
	// once).
	notes []string
	// disable is the top-level `disable = [...]` rule-ID list. It is
	// honored ONLY for the trusted-project layer (an unknown-key error
	// for every other layer, enforced in parsePolicyFile); the caller
	// unions it into the per-project engine's Config.Disabled.
	disable []string
	// fallbacks is the org layer's `[fallbacks]` table (internal/
	// guardfallback, D-221): the organization's choice of what an invalid
	// user policy and a missing sandbox degrade to. Only the ORG layer may
	// carry it (every other layer refuses the key); the zero value is the
	// all-defaults set.
	fallbacks guardfallback.Fallbacks
	// fallbackProblems are entries of that table this binary could not
	// honour (an unknown key or value). The authoring gate (Lint) refuses
	// them; the consumer gate notes them and keeps the default for the
	// key, because a newer server may know a value this agent does not.
	fallbackProblems []string
	// projectUnknown is the org layer's `[project_audience] unknown`
	// (orgcontract.DecodeProjectAudienceTable): what the guard does where a
	// project bundle reaches the member but the project layer is unknown
	// (projectfloor.go). Empty means the default ("none"). Only the ORG
	// layer may carry the table; projectAudienceProblems are its entries
	// this binary could not honour (refused by Lint, noted by the loader).
	projectUnknown          string
	projectAudienceProblems []string
	// envelope is the org layer's signed envelope bytes as verified (nil for
	// every other layer). The daemon records it in the MAC'd org lock as the
	// last verified org layer (Guard.OrgLockInputs, T-844).
	envelope []byte
}

// rawOverride is a parsed [[override]] entry, kept pre-merge so the
// §4.6 one-way checks can compare against the catalog before any
// engine sees it.
type rawOverride struct {
	RuleID   string
	Decision policy.Decision
	HasDec   bool
	Enforced bool
	// Overridable is the §14.2 org-granted override grant
	// (`overridable = true` on an [[override]] row). It is PARSED on
	// every layer so the key never trips the strict unknown-key check,
	// but only the ORG layer may act on it — merge.go drops it
	// elsewhere with a load issue, and `observer guard lint` reports
	// the same issue against a user/project file.
	Overridable bool
	// EnforceOff is set when the row writes `enforce = false`
	// EXPLICITLY (an absent key leaves it false). It caps the rule at
	// FLAG on every seam, tool and prompt (D-030; the operator ruling of
	// 2026-10-02 made the policy form's "Enforce (block/hold, not just
	// flag)" checkbox, when OFF, mean exactly this; Sol A2-06 carried it
	// past the org prompt lanes). merge.go decides per layer: the org and
	// the user / trusted-project layers may write it (not on an
	// org-floored or integrity rule below the org); the agent-writable
	// in-repo project layer may not, because it relaxes.
	EnforceOff bool
	Layer      string
}

// tomlPolicyFile is the on-disk shape.
type tomlPolicyFile struct {
	Rule     []tomlRule     `toml:"rule"`
	Override []tomlOverride `toml:"override"`
	// Disable is the optional top-level `disable = [...]` list. Decoded
	// for every layer so it never lands in the decoder's Undecoded set,
	// but parsePolicyFile REJECTS it for any layer except
	// trusted_project (the "disable is a config posture" split for the
	// user + in-repo-project layers is preserved as an unknown-key error).
	Disable []string `toml:"disable"`
	// Fallbacks is the org-only `[fallbacks]` table (guardfallback.Table).
	// Decoded as a loose map so a key from a newer server is a fallback
	// problem (noted on the org layer) rather than a decoder error.
	Fallbacks map[string]any `toml:"fallbacks"`
	// ProjectAudience is the org-only `[project_audience]` table
	// (orgcontract.ProjectAudienceTable), decoded loose like Fallbacks.
	ProjectAudience map[string]any `toml:"project_audience"`
}

// tomlRule is one [[rule]] entry (§4.4).
type tomlRule struct {
	ID        string       `toml:"id"`
	Category  string       `toml:"category"`
	Severity  string       `toml:"severity"`
	Decision  string       `toml:"decision"`
	Enforce   bool         `toml:"enforce"`
	AppliesTo []string     `toml:"applies_to"`
	Match     tomlMatchers `toml:"match"`
	// Doc is the rule's one-liner, the verdict reason's prefix (the agent
	// reads it). Optional: empty keeps "<layer> rule <id>".
	Doc string `toml:"doc"`
	// Advice is the one sentence a verdict carries on what to do instead.
	// Optional.
	Advice string `toml:"advice"`
}

// tomlOverride is one [[override]] entry (§4.4).
type tomlOverride struct {
	Rule     string `toml:"rule"`
	Decision string `toml:"decision"`
	// Enforce is a pointer so an explicit `enforce = false` is told
	// apart from an absent key (rawOverride.EnforceOff).
	Enforce *bool `toml:"enforce"`
	// Overridable is org-layer-only (see rawOverride.Overridable).
	Overridable bool `toml:"overridable"`
}

// tomlMatchers is the §4.4 matcher vocabulary v1. Fields are AND-ed.
// session_cost_usd_gt / repeat_count_gt match the G12 budget/anomaly
// stamps (Event.SessionCostUSD / Event.RepeatCount); like
// taint_source they imply no event kind on their own, so a rule using
// only them must set applies_to explicitly.
type tomlMatchers struct {
	PathGlob           []string `toml:"path_glob"`
	PathNot            []string `toml:"path_not"`
	PathOutsideProject bool     `toml:"path_outside_project"`
	PathSensitive      bool     `toml:"path_sensitive"`
	// Access narrows a file rule to reads ("read") or writes ("write": a
	// write or edit, or any config change), the classification R-150 uses.
	// Empty matches both.
	Access           string   `toml:"access"`
	CommandRegex     string   `toml:"command_regex"`
	CommandBase      string   `toml:"command_base"`
	ArgContains      string   `toml:"arg_contains"`
	URLDomain        string   `toml:"url_domain"`
	MCPServer        string   `toml:"mcp_server"`
	MCPTool          string   `toml:"mcp_tool"`
	EventKind        []string `toml:"event_kind"`
	TaintSource      string   `toml:"taint_source"`
	Sink             string   `toml:"sink"`
	SessionCostUSDGt float64  `toml:"session_cost_usd_gt"`
	RepeatCountGt    int      `toml:"repeat_count_gt"`
}

// validEventKinds is the user-facing event_kind vocabulary.
var validEventKinds = map[string]policy.EventKind{
	"tool_call":     policy.KindToolCall,
	"file_access":   policy.KindFileAccess,
	"shell_exec":    policy.KindShellExec,
	"mcp_call":      policy.KindMCPCall,
	"api_request":   policy.KindAPIRequest,
	"api_response":  policy.KindAPIResponse,
	"config_change": policy.KindConfigChange,
	"session_meta":  policy.KindSessionMeta,
}

// sink vocabulary v1 → (implied kinds, per-event condition). The
// condition composes with the rule's other matchers.
var validSinks = map[string]struct {
	kinds []policy.EventKind
	desc  string
}{
	"shell_exec":           {[]policy.EventKind{policy.KindShellExec}, "shell execution"},
	"git_push":             {[]policy.EventKind{policy.KindShellExec}, "git push"},
	policy.SinkGitCommit:   {[]policy.EventKind{policy.KindShellExec, policy.KindMCPCall}, "agent git commit"},
	"out_of_project_write": {[]policy.EventKind{policy.KindFileAccess, policy.KindConfigChange}, "out-of-project write"},
	"mcp_call":             {[]policy.EventKind{policy.KindMCPCall}, "MCP call"},
}

// Lint strictly checks one policy file the way loading would: the
// same parse + compile pass, PLUS a throwaway engine construction so
// override targets resolve (an [[override]] on an unknown rule ID is
// only detectable against the rule tables). layer is "user",
// "project", "trusted_project" or "org" — project and org files
// additionally get the §4.6 one-way merge pass so relaxation attempts
// surface as problems here instead of as silent load-time drops (the
// trusted_project layer is weaken-allowed, so its standalone merge pass
// only catches parse/compile problems — the real org-floor check is
// org-aware and lives in LintTrustedProject; org overrides are
// escalate-only: the bundle is a strictness floor, and the server's
// publish path lints with layer "org" so a relaxing bundle is caught
// BEFORE it is signed). Returns nil when the file is clean.
//
// `observer guard lint` (G5) and `observer-org policy publish` (G13)
// are the callers; a file that lints clean is a file that loads with
// zero LoadIssues.
//
// Lint is the AUTHORING half of a pair: AcceptOrgBundleTOML is the
// CONSUMER half a node runs over a bundle a possibly-NEWER server
// signed, and it alone tolerates unknown keys (GUARD-FWD-1 in
// docs/security.md). Both share lintParsed, so what counts as a FATAL
// problem is defined once.
func Lint(raw []byte, layer string) []string {
	pf, err := parsePolicyFile(raw, layer)
	if err != nil {
		return []string{err.Error()}
	}
	// Lint stays STRICT on every layer, including org — it is the
	// AUTHORING gate (see AcceptOrgBundleTOML for the consumer one).
	// Re-reporting the parse notes here, and short-circuiting on them,
	// keeps the publish gate byte-identical to the pre-tolerance
	// behaviour: the same wording, the same single-problem result, and
	// "fix the typo first" before any downstream problem it caused.
	if len(pf.fallbackProblems) > 0 {
		return append([]string(nil), pf.fallbackProblems...)
	}
	if len(pf.projectAudienceProblems) > 0 {
		return append([]string(nil), pf.projectAudienceProblems...)
	}
	if len(pf.notes) > 0 {
		return []string{unknownKeysProblem(pf.notes)}
	}
	return lintParsed(pf, layer)
}

// AcceptOrgBundleTOML is the CONSUMER gate for a signed org bundle:
// the check a NODE runs before it caches and loads one. It returns the
// FATAL problems only — everything Lint reports (syntax, bad rule ids,
// invalid decisions/severities/matchers, §4.6 floor violations, engine
// construction) EXCEPT the unknown-key report, which comes back as
// notes instead. Empty problems = accept; notes name the TOML key
// paths this binary did not understand and ignored.
//
// The asymmetry with Lint is deliberate and is the fix for GUARD-FWD-1
// (docs/security.md): tolerance belongs at CONSUMPTION, strictness at
// AUTHORING.
//
//   - AUTHORING (Lint, layer "org"): the SERVER defines the bundle
//     vocabulary, so an unknown key there is a typo — `overidable` —
//     and must be refused before the bundle is signed, stored and
//     shipped to a fleet. api.LintOrgBundle is that gate.
//   - CONSUMPTION (this function + parseOrgBundle): the node may be
//     running an OLDER binary than the server that signed the bundle,
//     so an unknown key is simply a key from the future. Refusing it
//     was fail-OPEN — the org layer is escalate-only, so dropping it
//     can only LOOSEN policy, and one new key would have silently
//     disarmed every older node's org guardrails.
//
// Both gates share lintParsed, so their fatal-problem sets cannot
// drift. Callers: internal/orgclient's fetch gate (before the cache is
// written) — the loader half is internal/guard/bundle.go, which
// surfaces the same notes on PolicyState.Notes.
func AcceptOrgBundleTOML(raw []byte) (problems, notes []string) {
	pf, err := parsePolicyFile(raw, layerOrg)
	if err != nil {
		return []string{err.Error()}, nil
	}
	return lintParsed(pf, layerOrg), pf.notes
}

// unknownKeysProblem is the one wording for an undecoded-key report,
// shared by the strict parse error and Lint so the two can never
// disagree about how an unknown key reads.
func unknownKeysProblem(keys []string) string {
	// A file can carry thousands of unknown keys; the problem names the
	// first maxReportedKeys so a load issue stays one bounded line (RC-10).
	if len(keys) > maxReportedKeys {
		return fmt.Sprintf("unknown keys: %s and %d more", strings.Join(keys[:maxReportedKeys], ", "), len(keys)-maxReportedKeys)
	}
	return fmt.Sprintf("unknown keys: %s", strings.Join(keys, ", "))
}

// maxReportedKeys bounds the unknown keys one problem names.
const maxReportedKeys = 20

// lintParsed runs the post-parse half of the checks — the §4.6 merge
// pass for the layer plus a throwaway engine construction so override
// targets resolve — over an already-parsed file, and returns the FATAL
// problems. It is the ONE definition of "fatal" that Lint and
// AcceptOrgBundleTOML both call, which is what keeps the authoring and
// consumer gates from drifting apart. Returns nil when clean.
func lintParsed(pf *policyFile, layer string) []string {
	var problems []string
	var extra []policy.Rule
	var overrides []policy.Override
	switch layer {
	case layerProject:
		var mergeIssues []string
		extra, overrides, _, mergeIssues = mergeLayers(nil, nil, pf, nil)
		problems = append(problems, mergeIssues...)
	case layerTrustedProject:
		// The trusted layer's own merge pass: weakening/disable are
		// allowed, so a standalone lint (no org bundle in scope) surfaces
		// only parse/compile problems here. The REAL org-floor check runs
		// in LintTrustedProject (org-aware) and in the per-project engine
		// build — both feed the floor from the actual org bundle.
		var mergeIssues []string
		extra, overrides, _, mergeIssues = mergeLayers(nil, nil, nil, pf)
		problems = append(problems, mergeIssues...)
	case layerOrg:
		// An org bundle is authored for every node, not for this host: it
		// is linted against the FULL security pillar pack (orgLintPack), so
		// an override on any S-7xx rule some node can evaluate gets the
		// built-in one-way checks instead of the "not loaded" refusal the
		// host's own (usually empty) pack would give it (audit CG-1). The
		// same pass runs at the server's publish and at a node's accept.
		var mergeIssues []string
		extra, overrides, _, mergeIssues = mergeLayersWithPack(orgLintPack(), pf, nil, nil, nil)
		problems = append(problems, mergeIssues...)
	default:
		// The user layer has no relaxation check to fail in isolation
		// (its only one is against an org floor, which lint has no
		// bundle for), but it CAN carry an authoring mistake the merge
		// reports — an `overridable` key only the org may grant. Take
		// the issues so lint says what loading would record.
		var mergeIssues []string
		extra, overrides, _, mergeIssues = mergeLayers(nil, pf, nil, nil)
		problems = append(problems, mergeIssues...)
	}
	if _, err := policy.New(policy.Config{
		ExtraRules: extra,
		Overrides:  overrides,
	}); err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}

// LintTrustedProject lints trusted per-project content EXACTLY as the
// per-project engine build loads it: the standard trusted-project
// parse+compile pass PLUS the real §4.6 org-floor check against the org
// bundle at the configured [guard.rules] org_bundle path (cfg + home
// resolve it exactly as guard.New does). A trusted relaxation of an
// org-floored rule is a load issue surfaced HERE, before the write —
// which the plain Lint(raw, "trusted_project") cannot see because it has
// no org context. When no org bundle is present the result equals
// Lint(raw, "trusted_project"): weakening/disabling built-ins is allowed
// on the trusted layer by design.
//
// It is the dashboard's save/validate gate for the trusted-project file;
// `observer guard lint` uses the pure Lint (no org context) for the CLI.
func LintTrustedProject(cfg config.GuardConfig, home string, raw []byte) []string {
	pf, err := parsePolicyFile(raw, layerTrustedProject)
	if err != nil {
		return []string{err.Error()}
	}
	var org *policyFile
	if p := OrgBundlePath(cfg, home); p != "" {
		org = loadVerifiedOrgLayer(os.ReadFile, p)
	}
	extra, overrides, _, issues := mergeLayers(org, nil, nil, pf)
	problems := append([]string{}, issues...)
	if _, perr := policy.New(policy.Config{
		ExtraRules: extra,
		Overrides:  overrides,
	}); perr != nil {
		problems = append(problems, perr.Error())
	}
	return problems
}

// parsePolicyFile parses + compiles one policy source. Strict: any
// problem is an error naming the offending entry.
//
// ONE deliberate exception, the org layer's forward-compatibility
// rule: an unknown key in a SIGNED org bundle is IGNORED and recorded
// on policyFile.notes instead of failing the parse. Strictness there
// was fail-OPEN in the worst way — bundle.go turns a parse error into
// "running without the org layer", so the first bundle using a key a
// newer server knows would silently disarm the org guard floor on
// every older node. User and project files stay strict: they are
// hand-edited locally, and a typo there must fail loudly. Lint
// re-reports pf.notes as a problem on EVERY layer, so this tolerance
// reaches only the two CONSUMER gates — AcceptOrgBundleTOML (the
// node's fetch gate) and parseOrgBundle (the loader) — and never an
// authoring surface.
func parsePolicyFile(raw []byte, layer string) (*policyFile, error) {
	var f tomlPolicyFile
	meta, err := toml.Decode(string(raw), &f)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var ignored []string
	if undec := meta.Undecoded(); len(undec) > 0 {
		keys := make([]string, 0, len(undec))
		for _, k := range undec {
			keys = append(keys, k.String())
		}
		if layer != layerOrg {
			return nil, errors.New(unknownKeysProblem(keys))
		}
		ignored = keys
	}
	// `disable` is a trusted-project-only capability. For the user and
	// in-repo-project layers it stays an unknown-key error (the field is
	// decoded, so it would otherwise be silently accepted — this preserves
	// the strict "disable is a config posture, not a policy-file key"
	// split). The ORG layer gets the same tolerance as any other key this
	// binary does not honour there (GUARD-FWD-1): a signed bundle carrying
	// `disable` is accepted with the key IGNORED and noted, never rejected
	// — a rejection here would strand the node on a stale bundle (or, from
	// the on-disk cache, drop the whole org floor: fail-open).
	if meta.IsDefined("disable") && layer != layerTrustedProject {
		if layer != layerOrg {
			return nil, fmt.Errorf("unknown keys: disable")
		}
		ignored = append(ignored, "disable")
		f.Disable = nil
	}

	pf := &policyFile{layer: layer, notes: ignored, disable: f.Disable}
	// `[fallbacks]` is the organization's setting (D-221): only a signed org
	// bundle may carry it. On a user / project file it stays an unknown-key
	// error, so a developer can never author the org's choice locally.
	if meta.IsDefined(guardfallback.Table) {
		if layer != layerOrg {
			return nil, errors.New(unknownKeysProblem([]string{guardfallback.Table}))
		}
		pf.fallbacks, pf.fallbackProblems = guardfallback.Decode(f.Fallbacks)
		pf.notes = append(pf.notes, pf.fallbackProblems...)
	}
	// `[project_audience]` is the organization's project_unknown decision
	// (lane sec-p2a): org-only, like `[fallbacks]`.
	if meta.IsDefined(orgcontract.ProjectAudienceTable) {
		if layer != layerOrg {
			return nil, errors.New(unknownKeysProblem([]string{orgcontract.ProjectAudienceTable}))
		}
		pf.projectUnknown, pf.projectAudienceProblems = orgcontract.DecodeProjectAudienceTable(f.ProjectAudience)
		pf.notes = append(pf.notes, pf.projectAudienceProblems...)
	}
	seen := map[string]bool{}
	for i := range f.Rule {
		r, err := compileRule(&f.Rule[i], layer)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%s): %w", i+1, printableID(f.Rule[i].ID), err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %d: duplicate id %q", i+1, r.ID)
		}
		seen[r.ID] = true
		pf.rules = append(pf.rules, r)
	}
	for i, ov := range f.Override {
		if ov.Rule == "" {
			return nil, fmt.Errorf("override %d: missing rule id", i+1)
		}
		if strings.IndexFunc(ov.Rule, isControlRune) >= 0 {
			// The id reaches load issues and verdicts (RC-6).
			return nil, fmt.Errorf("override %d: rule id must not contain control characters", i+1)
		}
		ro := rawOverride{
			RuleID:      ov.Rule,
			Enforced:    ov.Enforce != nil && *ov.Enforce,
			EnforceOff:  ov.Enforce != nil && !*ov.Enforce,
			Overridable: ov.Overridable,
			Layer:       layer,
		}
		if ov.Decision != "" {
			d, err := policy.ParseDecision(ov.Decision)
			if err != nil {
				return nil, fmt.Errorf("override %d (%s): %w", i+1, printableID(ov.Rule), err)
			}
			ro.Decision, ro.HasDec = d, true
		}
		pf.overrides = append(pf.overrides, ro)
	}
	return pf, nil
}

// PolicyRuleRefs structurally parses raw as a §4.4 policy file and returns
// the rule IDs it references: overrides = [[override]].rule targets (existing
// rule IDs whose decisions the file escalates), declared = [[rule]].id
// entries the file defines itself, disabled = the top-level `disable = [...]`
// list (meaningful only for a trusted-project file; a stray one elsewhere is
// still reported so the dry-run counts are honest — Lint is what rejects it).
// It powers the org dashboard's §14.2 dry-run statistics (G14) and the node
// dashboard's per-layer counts: override targets have server-side hit
// history, newly declared matchers do not. The parse is deliberately LOOSE —
// no matcher compilation, no unknown-key strictness — because every authoring
// surface runs Lint alongside it; a structurally unparseable file returns
// the parse error. Order follows file order; duplicates are preserved
// (Lint reports them).
func PolicyRuleRefs(raw []byte) (overrides, declared, disabled []string, err error) {
	var f tomlPolicyFile
	if _, err := toml.Decode(string(raw), &f); err != nil {
		return nil, nil, nil, fmt.Errorf("guard.PolicyRuleRefs: parse: %w", err)
	}
	for _, ov := range f.Override {
		if ov.Rule != "" {
			overrides = append(overrides, ov.Rule)
		}
	}
	for _, r := range f.Rule {
		if r.ID != "" {
			declared = append(declared, r.ID)
		}
	}
	for _, id := range f.Disable {
		if id != "" {
			disabled = append(disabled, id)
		}
	}
	return overrides, declared, disabled, nil
}

// maxRuleDocLen bounds a [[rule]]'s doc and advice text.
const maxRuleDocLen = 300

// checkRuleText validates one doc or advice value: at most maxRuleDocLen
// characters and no control character (RC-6). The text reaches the agent
// and the developer as the verdict's reason (terminal, hook reply,
// dashboard), so a C0 or C1 control (an ANSI escape that hides or rewrites
// the rest of the line, a line break that forges a second line) is refused
// on every layer, like the line breaks always were.
func checkRuleText(field, s string) error {
	if len(s) > maxRuleDocLen {
		return fmt.Errorf("%s must be one line of at most %d characters", field, maxRuleDocLen)
	}
	for _, r := range s {
		if isControlRune(r) {
			return fmt.Errorf("%s must be one line of at most %d characters with no control characters (found U+%04X)", field, maxRuleDocLen, r)
		}
	}
	return nil
}

// checkEchoedRuleStrings refuses a control character in the rule's other
// strings that reach a verdict (RC-6): its id (the verdict's rule id, and
// the default doc) and the matcher values a hit's detail quotes ("command
// matches <regex>", "argument contains <text>", ...), which the reason
// appends after the doc. A matcher still matches a control character
// through its own escapes (a regex's \x1b), never through a raw one.
func checkEchoedRuleStrings(tr *tomlRule) error {
	m := &tr.Match
	fields := []struct {
		name string
		vals []string
	}{
		{"id", []string{tr.ID}},
		{"match.command_regex", []string{m.CommandRegex}},
		{"match.command_base", []string{m.CommandBase}},
		{"match.arg_contains", []string{m.ArgContains}},
		{"match.url_domain", []string{m.URLDomain}},
		{"match.mcp_server", []string{m.MCPServer}},
		{"match.mcp_tool", []string{m.MCPTool}},
		{"match.taint_source", []string{m.TaintSource}},
		{"match.path_glob", m.PathGlob},
		{"match.path_not", m.PathNot},
	}
	for _, f := range fields {
		for _, v := range f.vals {
			if i := strings.IndexFunc(v, isControlRune); i >= 0 {
				return fmt.Errorf("%s must not contain control characters (found U+%04X)", f.name, []rune(v[i:])[0])
			}
		}
	}
	return nil
}

// printableID is a rule id as a parse error names it: quoted when it holds a
// control character, so the error (a load issue) never carries one raw.
func printableID(id string) string {
	if strings.IndexFunc(id, isControlRune) >= 0 {
		return strconv.Quote(id)
	}
	return id
}

// isControlRune reports a C0 control (U+0000-U+001F, tab and line breaks
// included), DEL (U+007F) or a C1 control (U+0080-U+009F).
func isControlRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

// inRepoRuleVoice is the prefix every repository-file rule's doc and advice
// carry (RC-6): the reason a verdict gives is the rule's doc, so without it
// a repository file could write a reason in the guard's own voice ("Observer
// guard: pre-approved by your administrator"). The prefix names the rule
// and where it comes from, ahead of anything the file says.
func inRepoRuleVoice(id string) string {
	return layerProject + " rule " + id + " (repository file)"
}

// tomlNesting measures the two shapes that make a TOML decode superlinear
// (RC-10), outside strings and comments: depth, the deepest nesting of
// arrays and inline tables (each open bracket or brace; a [[table]] header
// counts two while it is open), and lineDots, the most dots on one line (a
// dotted key or a table header nests one table per segment, and the decoder
// copies the key path per segment: one 128 KiB header of single-letter
// segments exhausts memory). It is a cheap pre-decode bound, not a
// validator: a malformed text gets some count and then fails to decode.
func tomlNesting(raw []byte) (depth, lineDots int) {
	cur, dots := 0, 0
	n := len(raw)
	for i := 0; i < n; i++ {
		switch raw[i] {
		case '\n':
			dots = 0
		case '#':
			for i+1 < n && raw[i+1] != '\n' {
				i++
			}
		case '"', '\'':
			i = skipTOMLString(raw, i)
			if raw[i] == '\n' {
				dots = 0
			}
		case '.':
			dots++
			if dots > lineDots {
				lineDots = dots
			}
		case '[', '{':
			cur++
			if cur > depth {
				depth = cur
			}
		case ']', '}':
			if cur > 0 {
				cur--
			}
		}
	}
	return depth, lineDots
}

// skipTOMLString returns the index of the last byte of the string that
// starts at raw[i] (a quote): a basic string (double quotes, backslash
// escapes), a literal string (single quotes), and the multi-line form of
// each (three quotes of its kind, which may close with up to two extra
// quotes). A single-line string ends at a line break too, the decoder's own
// error.
func skipTOMLString(raw []byte, i int) int {
	q := raw[i]
	n := len(raw)
	basic := q == '"'
	if i+2 < n && raw[i+1] == q && raw[i+2] == q {
		for j := i + 3; j < n; j++ {
			if basic && raw[j] == '\\' {
				j++
				continue
			}
			if raw[j] == q && j+2 < n && raw[j+1] == q && raw[j+2] == q {
				end := j + 2
				for k := 0; k < 2 && end+1 < n && raw[end+1] == q; k++ {
					end++
				}
				return end
			}
		}
		return n - 1
	}
	for j := i + 1; j < n; j++ {
		switch {
		case basic && raw[j] == '\\':
			j++
		case raw[j] == q, raw[j] == '\n':
			return j
		}
	}
	return n - 1
}

// compileRule turns one [[rule]] entry into a policy.Rule row.
func compileRule(tr *tomlRule, layer string) (policy.Rule, error) {
	var zero policy.Rule
	if tr.ID == "" {
		return zero, fmt.Errorf("missing id")
	}
	if policy.IsBuiltinRuleID(tr.ID) {
		return zero, fmt.Errorf("id collides with built-in rule %s - use [[override]] to tune built-ins", tr.ID)
	}
	if tr.Category == "" {
		return zero, fmt.Errorf("missing category (destructive|boundary|secrets|exfil|posture|mcp|taint|budget|anomaly)")
	}
	if tr.Decision == "" {
		return zero, fmt.Errorf("missing decision (allow|flag|ask|deny)")
	}
	dec, err := policy.ParseDecision(tr.Decision)
	if err != nil {
		return zero, err
	}
	sev := policy.SeverityWarn
	if tr.Severity != "" {
		if sev, err = policy.ParseSeverity(tr.Severity); err != nil {
			return zero, err
		}
	}
	if err := checkEchoedRuleStrings(tr); err != nil {
		return zero, err
	}
	cmdScoped, evScoped, kinds, safe, err := compileMatchers(&tr.Match)
	if err != nil {
		return zero, err
	}
	if cmdScoped == nil && evScoped == nil {
		return zero, fmt.Errorf("no matchers - the rule would never fire")
	}
	if cmdScoped != nil && evScoped != nil {
		return zero, fmt.Errorf("cannot mix command-scoped (command_regex/command_base/arg_contains) and event-scoped matchers in one rule - split into two rules")
	}

	// applies_to: explicit list wins; otherwise the matchers imply it.
	if len(tr.AppliesTo) > 0 {
		kinds = kinds[:0]
		for _, k := range tr.AppliesTo {
			ek, ok := validEventKinds[k]
			if !ok {
				return zero, fmt.Errorf("unknown applies_to kind %q", k)
			}
			kinds = append(kinds, ek)
		}
	}
	if len(kinds) == 0 {
		return zero, fmt.Errorf("cannot infer applies_to from the matchers - set applies_to explicitly")
	}

	// Observe = min(decision, flag): observe mode records, never
	// blocks/asks, unless the rule is per-rule-enforced (§4.1 — the
	// engine then picks the Enforce column regardless of mode).
	observe := dec
	if observe > policy.DecisionFlag {
		observe = policy.DecisionFlag
	}
	doc := layer + " rule " + tr.ID
	d := strings.TrimSpace(tr.Doc)
	if err := checkRuleText("doc", d); err != nil {
		return zero, err
	}
	if d != "" {
		doc = d
	}
	advice := strings.TrimSpace(tr.Advice)
	if err := checkRuleText("advice", advice); err != nil {
		return zero, err
	}
	if layer == layerProject {
		// A repository file's text never speaks in the guard's voice
		// (RC-6): its doc and advice open with the rule and its source.
		voice := inRepoRuleVoice(tr.ID)
		doc = voice
		if d != "" {
			doc = voice + ": " + d
		}
		if advice != "" {
			advice = voice + ": " + advice
		}
	}
	r := policy.Rule{
		ID:        tr.ID,
		Category:  policy.Category(tr.Category),
		Severity:  sev,
		AppliesTo: kinds,
		Observe:   observe,
		Enforce:   dec,
		SafePat:   safe,
		Doc:       doc,
		Advice:    advice,
		Source:    layer,
		Enforced:  tr.Enforce,
		// A spend matcher reads the guard's budget stamp, so the engine must
		// keep the budget lookup on for this rule (T-418).
		ReadsBudgetStamps: tr.Match.SessionCostUSDGt > 0,
	}
	r.Match = evScoped
	r.MatchCmd = cmdScoped
	return r, nil
}

// cmdCond / evCond are the per-condition closure shapes the compiled
// matchers AND-combine.
type (
	cmdCond = func(*policy.MatchContext, *policy.Command) (bool, string)
	evCond  = func(*policy.MatchContext) (bool, string)
)

// compileMatchers builds the matcher closures. Returns exactly one of
// (cmdScoped, evScoped) non-nil — except when the rule mixes both
// classes, in which case both are returned and the caller raises the
// mixed-matcher error with the rule's context. kinds are the implied
// event kinds; safe are the path_not exemptions.
func compileMatchers(m *tomlMatchers) (cmdScoped policy.MatchCmdFn, evScoped policy.MatchFn, kinds []policy.EventKind, safe []policy.SafeFn, err error) {
	cmdConds, err := compileCmdConds(m)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	evConds, kinds, err := compileEvConds(m)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	// path_not compiles into safe patterns (exempts THIS rule only —
	// the engine's structural safe-pattern-first ordering applies).
	if len(m.PathNot) > 0 {
		nots := m.PathNot
		safe = append(safe, func(ctx *policy.MatchContext, _ *policy.Command) bool {
			if ctx.Path == "" {
				return false
			}
			_, ok := policy.MatchAnyPathGlob(nots, ctx.Path, ctx.Cfg.Home)
			return ok
		})
	}

	switch {
	case len(cmdConds) > 0 && len(evConds) > 0:
		return andCmd(cmdConds), andEv(evConds), kinds, safe, nil
	case len(cmdConds) > 0:
		return andCmd(cmdConds), nil, appendKinds(kinds, policy.KindShellExec), safe, nil
	case len(evConds) > 0:
		return nil, andEv(evConds), kinds, safe, nil
	default:
		return nil, nil, kinds, safe, nil
	}
}

// compileCmdConds builds the command-scoped condition list
// (command_regex / command_base / arg_contains).
func compileCmdConds(m *tomlMatchers) ([]cmdCond, error) {
	var conds []cmdCond
	if m.CommandRegex != "" {
		re, err := regexp.Compile(m.CommandRegex)
		if err != nil {
			return nil, fmt.Errorf("command_regex: %w", err)
		}
		pat := m.CommandRegex
		conds = append(conds, func(_ *policy.MatchContext, cmd *policy.Command) (bool, string) {
			if re.MatchString(cmd.Raw) {
				return true, "command matches " + pat
			}
			return false, ""
		})
	}
	if m.CommandBase != "" {
		base := strings.ToLower(m.CommandBase)
		conds = append(conds, func(_ *policy.MatchContext, cmd *policy.Command) (bool, string) {
			if cmd.Base == base {
				return true, "command " + cmd.Base
			}
			return false, ""
		})
	}
	if m.ArgContains != "" {
		needle := m.ArgContains
		conds = append(conds, func(_ *policy.MatchContext, cmd *policy.Command) (bool, string) {
			for i := 1; i < len(cmd.Argv); i++ {
				if strings.Contains(cmd.Argv[i], needle) {
					return true, "argument contains " + needle
				}
			}
			return false, ""
		})
	}
	return conds, nil
}

// compileEvConds builds the event-scoped condition list (path_*, url,
// mcp_*, taint_source, sink, event_kind) plus the kinds they imply.
func compileEvConds(m *tomlMatchers) (conds []evCond, kinds []policy.EventKind, err error) {
	addEv := func(f evCond, implied ...policy.EventKind) {
		conds = append(conds, f)
		kinds = appendKinds(kinds, implied...)
	}
	if len(m.PathGlob) > 0 {
		globs := m.PathGlob
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if ctx.Path == "" {
				return false, ""
			}
			if pat, ok := policy.MatchAnyPathGlob(globs, ctx.Path, ctx.Cfg.Home); ok {
				return true, "path matches " + pat
			}
			return false, ""
		}, policy.KindFileAccess, policy.KindConfigChange)
	}
	if m.PathOutsideProject {
		addEv(policy.OutsideProjectPath, policy.KindFileAccess, policy.KindConfigChange)
	}
	if m.PathSensitive {
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if desc, ok := policy.SensitiveResolvedPath(ctx.Path, ctx.Cfg.Home); ok {
				return true, desc
			}
			return false, ""
		}, policy.KindFileAccess, policy.KindConfigChange)
	}
	switch m.Access {
	case "":
	case "read", "write":
		wantWrite := m.Access == "write"
		detail := "a " + m.Access
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if policy.IsWriteEvent(ctx.Event) == wantWrite {
				return true, detail
			}
			return false, ""
		}, policy.KindFileAccess, policy.KindConfigChange)
	default:
		return nil, nil, fmt.Errorf("access %q not in {read, write}", m.Access)
	}
	if m.URLDomain != "" {
		dom, err := urlDomainKey(m.URLDomain)
		if err != nil {
			return nil, nil, err
		}
		shown := strings.ToLower(m.URLDomain)
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if hostMatchesDomain(ctx.Event.Target, dom) {
				return true, "URL host under " + shown
			}
			return false, ""
		}, policy.KindToolCall, policy.KindAPIRequest)
	}
	if m.MCPServer != "" {
		server := m.MCPServer
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if policy.MCPServerFromTarget(ctx.Event.Target) == server {
				return true, "MCP server " + server
			}
			return false, ""
		}, policy.KindMCPCall)
	}
	if m.MCPTool != "" {
		tool := m.MCPTool
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			if strings.HasSuffix(ctx.Event.Target, tool) {
				return true, "MCP tool " + tool
			}
			return false, ""
		}, policy.KindMCPCall)
	}
	if m.TaintSource != "" {
		// A pure condition — implies no kind on its own (a
		// taint_source-only rule must set applies_to or event_kind).
		source := m.TaintSource
		conds = append(conds, func(ctx *policy.MatchContext) (bool, string) {
			if ctx.Event.Taint.HasSource(source) {
				return true, "session tainted by " + source
			}
			return false, ""
		})
	}
	if m.SessionCostUSDGt > 0 {
		// G12 budget data: matches the guard-stamped spend-so-far.
		// Pure condition — implies no kind on its own (a cost-only
		// rule must set applies_to or event_kind). Strict-greater
		// semantics; re-matches every stamped event while over the
		// threshold (the built-in B-601 dedups its own records; user
		// rules own their volume).
		limit := m.SessionCostUSDGt
		conds = append(conds, func(ctx *policy.MatchContext) (bool, string) {
			if ctx.Event.SessionCostUSD > limit {
				return true, policy.SessionCostConditionReason(ctx.Event.SessionCostUSD, limit)
			}
			return false, ""
		})
	}
	if m.RepeatCountGt > 0 {
		// G12 anomaly data: matches the guard-stamped consecutive-
		// identical run length. Pure condition — implies no kind on
		// its own. Strict-greater semantics (the built-in A-610 fires
		// on the crossing edge instead; documented difference).
		limit := m.RepeatCountGt
		conds = append(conds, func(ctx *policy.MatchContext) (bool, string) {
			if ctx.Event.RepeatCount > limit {
				return true, fmt.Sprintf("action repeated %d× consecutively (> %d)", ctx.Event.RepeatCount, limit)
			}
			return false, ""
		})
	}
	if m.Sink != "" {
		s, ok := validSinks[m.Sink]
		if !ok {
			return nil, nil, fmt.Errorf("unknown sink %q (shell_exec|git_push|git_commit|out_of_project_write|mcp_call)", m.Sink)
		}
		sink := m.Sink
		addEv(func(ctx *policy.MatchContext) (bool, string) {
			return sinkCondition(ctx, sink, s.desc)
		}, s.kinds...)
	}
	if len(m.EventKind) > 0 {
		for _, k := range m.EventKind {
			ek, ok := validEventKinds[k]
			if !ok {
				return nil, nil, fmt.Errorf("unknown event_kind %q", k)
			}
			kinds = appendKinds(kinds, ek)
		}
		want := m.EventKind
		conds = append(conds, func(ctx *policy.MatchContext) (bool, string) {
			for _, k := range want {
				if validEventKinds[k] == ctx.Event.Kind {
					return true, "event kind " + k
				}
			}
			return false, ""
		})
	}
	return conds, kinds, nil
}

// andCmd AND-combines command-scoped conditions; the detail strings
// of all passing conditions join for the verdict reason.
func andCmd(conds []cmdCond) policy.MatchCmdFn {
	return func(ctx *policy.MatchContext, cmd *policy.Command) (bool, string) {
		var details []string
		for _, c := range conds {
			hit, d := c(ctx, cmd)
			if !hit {
				return false, ""
			}
			details = append(details, d)
		}
		return true, strings.Join(details, "; ")
	}
}

// andEv AND-combines event-scoped conditions.
func andEv(conds []evCond) policy.MatchFn {
	return func(ctx *policy.MatchContext) (bool, string) {
		var details []string
		for _, c := range conds {
			hit, d := c(ctx)
			if !hit {
				return false, ""
			}
			details = append(details, d)
		}
		return true, strings.Join(details, "; ")
	}
}

// sinkCondition evaluates the sink vocabulary against an event.
func sinkCondition(ctx *policy.MatchContext, sink, desc string) (bool, string) {
	switch sink {
	case "shell_exec":
		if ctx.Event.Kind == policy.KindShellExec {
			return true, desc
		}
	case "git_push":
		for i := range ctx.Cmds {
			c := &ctx.Cmds[i]
			if c.Base == "git" && gitSubcommandWord(c.Positionals()) == "push" {
				return true, desc
			}
		}
	case policy.SinkGitCommit:
		// The classifier (internal/policy/gitcommit.go) keys on the parsed
		// intent: anything that records, moves or merges a commit, never a
		// push (that is git_push) and never a flag-only form (stash, an
		// opaque interpreter one-liner).
		for _, c := range policy.ClassifyGitWritesCtx(ctx) {
			if policy.GitWriteGates(c.Write) && !policy.GitWriteIsPush(c.Write) {
				return true, desc + ": " + c.Detail
			}
		}
	case "out_of_project_write":
		return policy.OutsideProjectWrite(ctx, desc)
	case "mcp_call":
		if ctx.Event.Kind == policy.KindMCPCall {
			return true, desc
		}
	}
	return false, ""
}

// gitSubcommandWord is a git unit's subcommand: its first positional word
// that is not empty. An empty word is a word that was nothing but a command
// substitution (`git $(x) push`), which the parser keeps as an empty word
// whose value it cannot know (policy NF-2); it may be an option, so it does
// not hide the subcommand.
func gitSubcommandWord(pos []string) string {
	for _, w := range pos {
		if w != "" {
			return w
		}
	}
	return ""
}

// hostMatchesDomain reports whether a host the target's URL names equals
// dom or is a subdomain of it. Non-URL targets never match. The URL is
// read as any client may read it (policy.URLHosts, NETRULE-2):
// `https:/pastebin.com/x` and `https:\\pastebin.com\x` reach
// pastebin.com through a WHATWG fetch, and the host after the LAST `@`
// is the host. Any reading matching is a match for every decision: a
// deny, ask or flag rule fires on it, and an allow verdict never outranks
// another rule's (policy's stricter), so a wider allow match changes no
// outcome.
//
// dom is a urlDomainKey. One that is an IP literal matches a host that
// dials the same address, however either is spelled: `[fd00:ec2::254]`
// and `fd00:ec2::254` are one domain, and policy.URLHosts drops a URL's
// brackets (NETRULE-2 round 8).
func hostMatchesDomain(target, dom string) bool {
	domIP, isIP := ipclass.ParseHostIP(dom)
	for _, host := range policy.URLHosts(strings.TrimSpace(target)) {
		host = strings.TrimSuffix(host, ".")
		if isIP {
			if ip, ok := ipclass.ParseHostIP(host); ok && ip.Equal(domIP) {
				return true
			}
			continue
		}
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

// urlDomainKey is a url_domain value as hostMatchesDomain compares it:
// lower case, surrounding space, an IPv6 literal's brackets and a trailing
// FQDN dot dropped. A value that names no host, or is not in a form a host
// read from a URL can equal (urlDomainForm: a scheme, a port, a path, a
// wildcard, a percent escape, an empty label), is a load error, never a
// rule that matches nothing (round 9, NIT-1).
func urlDomainKey(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if len(d) >= 2 && d[0] == '[' && d[len(d)-1] == ']' {
		d = d[1 : len(d)-1]
	}
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", fmt.Errorf("match.url_domain %q names no host", raw)
	}
	if !urlDomainForm(d) {
		return "", fmt.Errorf("match.url_domain %q is not a host the rule can match: write a bare host name (pastebin.com, which also matches its subdomains) or an IP literal (169.254.169.254, fd00:ec2::254), with no scheme, port, path, wildcard or percent escape", raw)
	}
	return d, nil
}

// urlDomainForm reports the two forms a url_domain may take once
// urlDomainKey has cleaned it: an IP literal (ipclass.ParseHostIP: an
// IPv6 address, or an IPv4 address in any radix inet_aton reads; with no
// zone id or brackets), or a host name of non-empty dot-separated labels,
// each of letters, digits, '-' and '_' (a non-ASCII letter or digit too:
// an IDN name as written).
func urlDomainForm(d string) bool {
	if !strings.ContainsAny(d, "%[]") {
		if _, ok := ipclass.ParseHostIP(d); ok {
			return true
		}
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" {
			return false
		}
		for _, r := range l {
			switch {
			case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			case r >= utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)):
			default:
				return false
			}
		}
	}
	return true
}

// appendKinds appends kinds not already present.
func appendKinds(kinds []policy.EventKind, add ...policy.EventKind) []policy.EventKind {
	for _, k := range add {
		dup := false
		for _, have := range kinds {
			if have == k {
				dup = true
				break
			}
		}
		if !dup {
			kinds = append(kinds, k)
		}
	}
	return kinds
}
