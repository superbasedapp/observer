package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Decision is the admission verdict, ordered by strictness so a layered /
// merged policy can ESCALATE but never relax (admission spec §4). Allow is the
// weakest, Deny the strongest.
type Decision int

const (
	DecisionAllow Decision = iota // admit the request
	DecisionFlag                  // admit but record a concern
	DecisionAsk                   // route to a human / require confirmation
	DecisionDeny                  // reject the request
)

// String renders the persisted, user-facing decision token.
func (d Decision) String() string {
	switch d {
	case DecisionAllow:
		return "allow"
	case DecisionFlag:
		return "flag"
	case DecisionAsk:
		return "ask"
	case DecisionDeny:
		return "deny"
	default:
		return "allow"
	}
}

// ParseDecision maps a token to a Decision; unknown/empty → Allow (the safe
// default — an unreadable decision must never silently deny). ok reports
// whether the token was recognized so lint can flag typos.
func ParseDecision(s string) (Decision, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow", "":
		return DecisionAllow, true
	case "flag":
		return DecisionFlag, true
	case "ask":
		return DecisionAsk, true
	case "deny", "block":
		return DecisionDeny, true
	default:
		return DecisionAllow, false
	}
}

// Severity borrows the guard-layer vocabulary as a CONVENTION (admission spec
// borrows-conventions note), ordered low→high.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityWarn
	SeverityHigh
	SeverityCritical
)

// String renders the persisted severity token.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityWarn:
		return "warn"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "info"
	}
}

// ParseSeverity maps a token to a Severity; unknown/empty → Warn (a sensible
// mid default). ok reports recognition for lint.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return SeverityInfo, true
	case "warn", "warning", "":
		return SeverityWarn, true
	case "high":
		return SeverityHigh, true
	case "critical":
		return SeverityCritical, true
	default:
		return SeverityWarn, false
	}
}

// CriterionType selects which pipeline layer adjudicates a criterion.
// denied_topics + jailbreak are deterministic pre-filters; valid_use_case +
// custom are judged by the LLM.
type CriterionType string

const (
	TypeValidUseCase CriterionType = "valid_use_case"
	TypeDeniedTopics CriterionType = "denied_topics"
	TypeJailbreak    CriterionType = "jailbreak"
	TypeCustom       CriterionType = "custom"
)

// Judged reports whether this type is adjudicated by the LLM judge (vs a
// deterministic pre-filter). Exported so callers outside this package (the
// evaluation engine in internal/obs/admission, and RequiresJudge/
// ValidateRuntimeCaps below) can branch on it via the CriterionType alias.
func (t CriterionType) Judged() bool {
	return t == TypeValidUseCase || t == TypeCustom
}

// criterionTypes is every criterion type this build evaluates, the one list
// Known reads. A type added here needs its lint arm (lint.go), its engine
// arm (internal/obs/admission) and its agent-version gate (agentversion.go).
var criterionTypes = []CriterionType{
	TypeValidUseCase, TypeDeniedTopics, TypeJailbreak, TypeCustom, TypePII, TypeSecrets,
	TypeExternal, // W2-EXTDET (external.go)
}

// Known reports whether this build evaluates criteria of type t. Compile
// keeps an unknown type (forward-compatible decoding); Lint refuses it, the
// org server refuses to publish it (PublishProblem), and the engine refuses
// the request under it rather than skip it (review W1R-3).
func (t CriterionType) Known() bool {
	for _, k := range criterionTypes {
		if t == k {
			return true
		}
	}
	return false
}

// Mode is the admission enforcement posture (off | observe | enforce). P1
// ships observe only; enforce is P2.
type Mode int

const (
	ModeOff Mode = iota
	ModeObserve
	ModeEnforce
)

// ParseMode maps a token to a Mode; empty → Observe (observe-first).
func ParseMode(s string) Mode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "disabled":
		return ModeOff
	case "enforce":
		return ModeEnforce
	default:
		return ModeObserve
	}
}

// String renders the mode token.
func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeEnforce:
		return "enforce"
	default:
		return "observe"
	}
}

// Scope selects how much of the conversation the judge sees. P1 = last_user.
type Scope int

const (
	ScopeLastUser Scope = iota
	ScopeConversation
)

// ParseScope maps a token to a Scope; empty/unknown → last_user (P1 default).
func ParseScope(s string) Scope {
	if strings.EqualFold(strings.TrimSpace(s), "conversation") {
		return ScopeConversation
	}
	return ScopeLastUser
}

// String renders the scope token.
func (s Scope) String() string {
	if s == ScopeConversation {
		return "conversation"
	}
	return "last_user"
}

// Criterion is one compiled policy rule. denied_topics criteria carry
// normalized substring Topics; judged types carry a Definition rendered into
// the rubric. (Regex power lives in the prefilter allow/deny lists; topics are
// plain phrases so admins author them without regex — spec §4.)
type Criterion struct {
	ID         string
	Type       CriterionType
	Name       string
	Definition string
	Topics     []string
	Decision   Decision
	Severity   Severity
	// FailMode is the criterion's own fail mode when its check cannot decide
	// (FailModeOpen, FailModeClosed); "" is the policy's Strict, today's
	// behaviour. Carried through Compile and hashed only when set; nothing
	// reads it yet (the detection engine lane does).
	FailMode string
	// TimeoutMillis is the criterion's own check deadline; 0 is the engine
	// default. Carried and hashed like FailMode.
	TimeoutMillis int
	// Categories narrow a detector criterion (pii, secrets) to these
	// categories, lowercased; nil means every category of its type.
	Categories []string
	// Action is a detector criterion's action ("", deny, mask, redact),
	// lowercased; see vocab.go. "" for every other type.
	Action string
}

// Prefilter is the compiled deterministic layer (spec §3 layers 1-2).
type Prefilter struct {
	Allow           []*regexp.Regexp
	Deny            []*regexp.Regexp
	MaxMessageBytes int
}

// PolicySpec is the compiled, ready-to-evaluate policy. Hash is the content
// address of the policy (cache-key component + audit provenance).
type PolicySpec struct {
	Mode      Mode
	Strict    bool
	Scope     Scope
	Criteria  []Criterion
	Prefilter Prefilter
	// SecretRemoteJudge is the local decision applied when a request carries a
	// pattern-certain secret and the judge is REMOTE, so the request is never
	// egressed to the hosted judge (spec §3 layer 3). DecisionAllow = off.
	SecretRemoteJudge Decision
	// JudgeChunkBytes bounds a single judge call's content size. Content longer
	// than this is split into overlapping windows, each judged, and the
	// verdicts reduced strictest-wins (map-reduce, spec §4 / the demo's
	// app-layer chunking brought in-core — docs/admission-ollama-demo-playbook.md).
	// 0 = the engine default (DefaultJudgeChunkBytes).
	JudgeChunkBytes int
	// JudgeChunkOverlapBytes is the overlap between adjacent judge windows so a
	// concern straddling a window boundary is still seen whole by one chunk.
	// 0 = the engine default (DefaultJudgeChunkOverlapBytes); it is clamped
	// below JudgeChunkBytes so chunking always makes forward progress.
	JudgeChunkOverlapBytes int
	// JudgeRetries is how many EXTRA bounded in-process attempts judgeOne makes
	// on a judge transport error before applying the fail-mode (Strict → Deny;
	// else Allow). 0 = one attempt, no retry (today's behavior). A cheap
	// reliability lever for a flaky/cold-starting judge that does NOT change the
	// synchronous single-Result contract — distinct from a request-queueing
	// posture, which would need a new proxy AdmitResult shape.
	JudgeRetries int
	// Normalize turns on text normalization before detection; false is
	// today's behaviour. Carried through Compile and hashed only when set;
	// nothing reads it yet (the detection engine lane does).
	Normalize bool
	// ScanToolResults extends detection to tool-result content; false is
	// today's behaviour. Carried and hashed like Normalize.
	ScanToolResults bool
	// AppliesTo scopes the policy to a set of services, keys, models or
	// tags; nil applies it to everything, today's behaviour. Carried and
	// hashed like Normalize.
	AppliesTo *Selector
	// Heuristics is the jailbreak heuristics version ("" or v1: the default
	// table; v2: the multilingual and structural table), lowercased.
	Heuristics string
	// Order lists criterion ids in evaluation order (wave 2, gap row B15);
	// nil keeps the listed order, today's behaviour. Criteria it does not
	// name follow, in listed order. The engine's layers keep their own
	// order (deterministic, then detectors, then the judge); Order orders
	// the criteria inside each layer. Lint refuses an unknown or repeated
	// id.
	Order []string
	// Chain makes a later criterion see the request as an earlier mask or
	// redact criterion left it (wave 2, gap row B15); false, today's
	// behaviour, has every criterion read the request as sent.
	Chain bool
	// Allow is the app allow-list (decision D1, apps seam build contract
	// 2.5): the models and providers a call may name. nil, or an empty
	// list, applies no constraint, today's behaviour. Carried and hashed
	// only when set; nothing evaluates it yet (the engine lanes do).
	Allow *AllowList
	// RatePerInstance is the per-running-process request rate (decision
	// D1); nil applies no rate, today's behaviour. Carried and hashed only
	// when set; nothing evaluates it yet.
	RatePerInstance *InstanceRate
	Hash            string
}

// AllowList is a policy's model and provider allow-list (decision D1). A
// non-empty list means the call's model (provider) must match one entry,
// case-insensitive, an entry ending in "*" matching every value that starts
// with the rest; an empty list is no constraint.
type AllowList struct {
	Models    []string
	Providers []string
}

// InstanceRate is a token bucket per running process (an SDK instance, an
// edge process, or the org check per key and instance): Requests per
// WindowSeconds. It is not a global rate.
type InstanceRate struct {
	Requests      int
	WindowSeconds int
}

// MaxRateWindowSeconds bounds rate.per_instance.window_seconds (one day).
const MaxRateWindowSeconds = 86400

// Selector scopes a policy (PolicySpec.AppliesTo). Each list is an
// allow-list of its dimension; how the lists combine is the detection
// engine's rule (nothing reads a Selector yet).
type Selector struct {
	Services []string
	Keys     []string
	Models   []string
	Tags     []string
}

// The criterion fail-mode vocabulary (Criterion.FailMode). "" defers to the
// policy's Strict.
const (
	FailModeOpen   = "open"
	FailModeClosed = "closed"
)

// ValidFailMode reports whether s is a fail mode Lint accepts: "", open or
// closed, ignoring case and surrounding space.
func ValidFailMode(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", FailModeOpen, FailModeClosed:
		return true
	default:
		return false
	}
}

// PolicyInput is the plain, pre-compile policy translated from config AT THE
// BOUNDARY (admissionsvc), so this pure package never imports internal/config.
type PolicyInput struct {
	Mode      string
	Strict    bool
	Scope     string
	Criteria  []CriterionInput
	Prefilter PrefilterInput
	// SecretRemoteJudge names the local decision (allow|flag|ask|deny) for the
	// secret-bearing-request-to-a-remote-judge gate. Empty = allow = off.
	SecretRemoteJudge string
	// JudgeChunkBytes / JudgeChunkOverlapBytes configure map-reduce judge
	// chunking; 0 for either = the engine default. See PolicySpec.
	JudgeChunkBytes        int
	JudgeChunkOverlapBytes int
	// JudgeRetries is the bounded in-process retry count on judge transport
	// error before the fail-mode fires. 0 = no retry. See PolicySpec.
	JudgeRetries int
	// Normalize, ScanToolResults and AppliesTo are carried to PolicySpec
	// unchanged; their zero values are today's behaviour. See PolicySpec.
	Normalize       bool
	ScanToolResults bool
	AppliesTo       *Selector
	// Heuristics is the jailbreak heuristics version ("", v1, v2); see
	// PolicySpec.
	Heuristics string
	// Order and Chain (wave 2) are carried to PolicySpec unchanged; their
	// zero values are today's behaviour. See PolicySpec.
	Order []string
	Chain bool
	// Allow and RatePerInstance (decision D1) are carried to PolicySpec
	// unchanged; nil is today's behaviour. See PolicySpec.
	Allow           *AllowList
	RatePerInstance *InstanceRate
}

// CriterionInput is one uncompiled criterion.
type CriterionInput struct {
	ID         string
	Type       string
	Name       string
	Definition string
	Topics     []string
	Decision   string
	Severity   string
	// FailMode ("", open, closed) and TimeoutMillis are carried to Criterion
	// unchanged; Lint rejects an unknown FailMode. See Criterion.
	FailMode      string
	TimeoutMillis int
	// Categories and Action apply to the detector types (pii, secrets);
	// Compile refuses them on any other type. See vocab.go.
	Categories []string
	Action     string
}

// PrefilterInput is the uncompiled deterministic layer.
type PrefilterInput struct {
	Allow           []string
	Deny            []string
	MaxMessageBytes int
}

// Compile validates a PolicyInput and produces a ready PolicySpec: it compiles
// every regex, resolves the decision/severity/type vocabulary, and computes a
// deterministic content Hash. A malformed regex or unknown decision is a hard
// error so a bad policy is caught at load, never at request time.
func Compile(in PolicyInput) (PolicySpec, error) {
	secretDec, ok := ParseDecision(in.SecretRemoteJudge)
	if !ok {
		return PolicySpec{}, fmt.Errorf("admission.Compile: unknown secret_remote_judge decision %q", in.SecretRemoteJudge)
	}
	heuristics, ok := ParseHeuristics(in.Heuristics)
	if !ok {
		return PolicySpec{}, fmt.Errorf("admission.Compile: unknown heuristics %q (want v1|v2)", in.Heuristics)
	}
	spec := PolicySpec{
		Mode:                   ParseMode(in.Mode),
		Strict:                 in.Strict,
		Scope:                  ParseScope(in.Scope),
		SecretRemoteJudge:      secretDec,
		JudgeChunkBytes:        in.JudgeChunkBytes,
		JudgeChunkOverlapBytes: in.JudgeChunkOverlapBytes,
		JudgeRetries:           in.JudgeRetries,
		Normalize:              in.Normalize,
		ScanToolResults:        in.ScanToolResults,
		AppliesTo:              cloneSelector(in.AppliesTo),
		Heuristics:             heuristics,
		Order:                  trimmedIDs(in.Order),
		Chain:                  in.Chain,
		Allow:                  cloneAllowList(in.Allow),
		RatePerInstance:        cloneInstanceRate(in.RatePerInstance),
	}

	pf, err := compilePatterns("prefilter.allow", in.Prefilter.Allow)
	if err != nil {
		return PolicySpec{}, err
	}
	pd, err := compilePatterns("prefilter.deny", in.Prefilter.Deny)
	if err != nil {
		return PolicySpec{}, err
	}
	spec.Prefilter = Prefilter{Allow: pf, Deny: pd, MaxMessageBytes: in.Prefilter.MaxMessageBytes}

	for _, ci := range in.Criteria {
		dec, ok := ParseDecision(ci.Decision)
		if !ok {
			return PolicySpec{}, fmt.Errorf("admission.Compile: criterion %q: unknown decision %q", ci.ID, ci.Decision)
		}
		sev, ok := ParseSeverity(ci.Severity)
		if !ok {
			return PolicySpec{}, fmt.Errorf("admission.Compile: criterion %q: unknown severity %q", ci.ID, ci.Severity)
		}
		categories, action, err := compileDetector(ci)
		if err != nil {
			return PolicySpec{}, err
		}
		spec.Criteria = append(spec.Criteria, Criterion{
			ID:         ci.ID,
			Type:       CriterionType(strings.TrimSpace(ci.Type)),
			Name:       ci.Name,
			Definition: ci.Definition,
			Topics:     NormalizeTopics(ci.Topics),
			Decision:   dec,
			Severity:   sev,

			FailMode:      ci.FailMode,
			TimeoutMillis: ci.TimeoutMillis,

			Categories: categories,
			Action:     action,
		})
	}

	spec.Hash = hashPolicy(in)
	return spec, nil
}

// cloneSelector copies a selector so a compiled spec never aliases the
// input's lists; nil stays nil.
func cloneSelector(s *Selector) *Selector {
	if s == nil {
		return nil
	}
	return &Selector{
		Services: append([]string(nil), s.Services...),
		Keys:     append([]string(nil), s.Keys...),
		Models:   append([]string(nil), s.Models...),
		Tags:     append([]string(nil), s.Tags...),
	}
}

// cloneAllowList copies an allow-list so a compiled spec never aliases the
// input's lists; nil stays nil.
func cloneAllowList(a *AllowList) *AllowList {
	if a == nil {
		return nil
	}
	return &AllowList{
		Models:    append([]string(nil), a.Models...),
		Providers: append([]string(nil), a.Providers...),
	}
}

// cloneInstanceRate copies a rate; nil stays nil.
func cloneInstanceRate(r *InstanceRate) *InstanceRate {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

// NormalizeTopics lowercases each denied-topic phrase and strips an optional
// "label:" organizational prefix (e.g. "competitor:AcmeCorp" → "acmecorp"),
// so the match term is what the admin actually wants matched. Empty entries
// are dropped. Exported because internal/obs/admission's templates.go (a
// caller outside this package) also normalizes rendered topics.
func NormalizeTopics(topics []string) []string {
	var out []string
	for _, t := range topics {
		t = strings.TrimSpace(t)
		if i := strings.IndexByte(t, ':'); i >= 0 && isLabelPrefix(t[:i]) {
			t = strings.TrimSpace(t[i+1:])
		}
		if t == "" {
			continue
		}
		out = append(out, strings.ToLower(t))
	}
	return out
}

// isLabelPrefix reports whether s is a simple organizational label (letters /
// digits / _ / - only) — used to decide whether a "prefix:value" topic should
// have its prefix stripped. A value containing spaces or regex-ish characters
// is NOT a label, so "http://..." or "a: b" keep their colon.
func isLabelPrefix(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// compilePatterns compiles each pattern case-insensitively. A pattern is
// treated as a regex; plain substrings/prefixes are valid regexes too, so no
// separate "prefix vs regex" mode is needed.
func compilePatterns(where string, pats []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, p := range pats {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			return nil, fmt.Errorf("admission.Compile: %s: bad pattern %q: %w", where, p, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// hashPolicy computes a stable content hash over the semantic policy fields so
// the same policy always yields the same Hash (cache key + audit). Field order
// is fixed and criteria are sorted by id.
func hashPolicy(in PolicyInput) string {
	h := sha256.New()
	writeField := func(parts ...string) {
		for _, p := range parts {
			_, _ = h.Write([]byte(p))
			_, _ = h.Write([]byte{0x1e})
		}
	}
	writeField("mode", ParseMode(in.Mode).String())
	writeField("scope", ParseScope(in.Scope).String())
	if in.Strict {
		writeField("strict", "1")
	}
	writeField("pf_max", fmt.Sprintf("%d", in.Prefilter.MaxMessageBytes))
	if in.SecretRemoteJudge != "" {
		writeField("secret_remote_judge", in.SecretRemoteJudge)
	}
	if in.JudgeChunkBytes > 0 {
		writeField("judge_chunk_bytes", fmt.Sprintf("%d", in.JudgeChunkBytes))
	}
	if in.JudgeChunkOverlapBytes > 0 {
		writeField("judge_chunk_overlap", fmt.Sprintf("%d", in.JudgeChunkOverlapBytes))
	}
	if in.JudgeRetries > 0 {
		writeField("judge_retries", fmt.Sprintf("%d", in.JudgeRetries))
	}
	for _, a := range in.Prefilter.Allow {
		writeField("pf_allow", a)
	}
	for _, d := range in.Prefilter.Deny {
		writeField("pf_deny", d)
	}
	// The W0.5 fields are written only when set, so every policy that sets
	// none keeps the hash it had before they existed
	// (TestPolicyHashUnchangedForExistingPolicies).
	if in.Normalize {
		writeField("normalize", "1")
	}
	if in.ScanToolResults {
		writeField("scan_tool_results", "1")
	}
	if a := in.AppliesTo; a != nil {
		writeField("applies_to")
		for _, v := range a.Services {
			writeField("applies_service", v)
		}
		for _, v := range a.Keys {
			writeField("applies_key", v)
		}
		for _, v := range a.Models {
			writeField("applies_model", v)
		}
		for _, v := range a.Tags {
			writeField("applies_tag", v)
		}
	}
	// The wave-1 vocabulary is written only when set, like the W0.5 fields.
	if in.Heuristics != "" {
		writeField("heuristics", in.Heuristics)
	}
	// The wave-2 fields too: written only when set.
	for _, id := range in.Order {
		writeField("order", strings.TrimSpace(id))
	}
	if in.Chain {
		writeField("chain", "1")
	}
	// The D1 fields (apps seam): written only when set.
	if a := in.Allow; a != nil {
		for _, v := range a.Models {
			writeField("allow_model", v)
		}
		for _, v := range a.Providers {
			writeField("allow_provider", v)
		}
	}
	if r := in.RatePerInstance; r != nil {
		writeField("rate_per_instance", fmt.Sprintf("%d", r.Requests), fmt.Sprintf("%d", r.WindowSeconds))
	}
	crit := append([]CriterionInput(nil), in.Criteria...)
	sort.Slice(crit, func(i, j int) bool { return crit[i].ID < crit[j].ID })
	for _, c := range crit {
		writeField("crit", c.ID, c.Type, c.Definition, c.Decision, c.Severity)
		for _, t := range c.Topics {
			writeField("topic", t)
		}
		if c.FailMode != "" {
			writeField("crit_fail_mode", c.FailMode)
		}
		if c.TimeoutMillis != 0 {
			writeField("crit_timeout_ms", fmt.Sprintf("%d", c.TimeoutMillis))
		}
		for _, cat := range c.Categories {
			writeField("crit_category", cat)
		}
		if c.Action != "" {
			writeField("crit_action", c.Action)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
