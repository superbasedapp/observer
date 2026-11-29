package admission

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// output.go is the admission.output family (lane W1-DETECT-VOCAB, gap row
// B19): criteria over a model's OUTPUT text and its tool calls. Lane
// W1-DETECT-VOCAB built the schema, the strict decoder, the compiler and the
// lint; lane W2-GUARD-WIRE added the hold mode, the check timeout, order and
// chaining, the structured-output schema and the dangerous_actions type, and
// the evaluator (internal/obs/admission output.go) that the AI gateway's
// response guard and the node's app lane run.

// OutputEnforced reports whether any enforcement point evaluates an
// admission.output policy: true since lane W2-GUARD-WIRE, where the AI
// gateway's response guard and the node's app lane (/up) evaluate it.
const OutputEnforced = true

// OutputEnforcedMessage is the advisory lint finding every admission.output
// policy carries: where it is enforced, and where it is not.
const OutputEnforcedMessage = "enforced on responses that pass through the AI gateway and the node's app lane (/up); a response that reaches the app any other way is not checked"

// OutputNotEnforcedMessage was the wave-1 lint finding while OutputEnforced
// was false. Kept for callers that matched on it; no lint emits it now.
const OutputNotEnforcedMessage = "not yet enforced: admission.output policies are accepted and stored, and are evaluated from a later release"

// The hold modes of an output guard (OutputBodyV1.Hold): how much of a
// response the guard holds back before a check releases it. "" is
// part_complete.
const (
	// OutputHoldPass releases text as it arrives and checks it as it goes:
	// a block stops the rest, but the text that fired may already have
	// reached the app. No leak guarantee.
	OutputHoldPass = "pass"
	// OutputHoldChars holds the last HoldChars characters back, so a
	// pattern of HoldChars characters or fewer never leaks.
	OutputHoldChars = "hold_chars"
	// OutputHoldPartComplete holds each part (a text block, a tool call)
	// until it is complete and checked: no protected byte leaks.
	OutputHoldPartComplete = "part_complete"
	// OutputHoldBufferAll holds the whole response until every part is
	// checked; the only mode that can check a whole body (schema).
	OutputHoldBufferAll = "buffer_all"
)

// outputHoldModes are the hold modes, the table the lint walks.
var outputHoldModes = []string{OutputHoldPass, OutputHoldChars, OutputHoldPartComplete, OutputHoldBufferAll}

// Output guard limits.
const (
	// MaxOutputHoldChars is the largest hold_chars window.
	MaxOutputHoldChars = 1 << 16
	// DefaultOutputCheckTimeout is the per-check deadline when
	// check_timeout_ms is 0 (contract C6).
	DefaultOutputCheckTimeout = 2 * time.Second
	// MaxOutputCheckTimeoutMillis is the largest check_timeout_ms.
	MaxOutputCheckTimeoutMillis = 30000
)

// The schema on_invalid values. "" is refuse.
const (
	// OutputSchemaRefuse refuses an invalid body (422 output_schema_invalid).
	OutputSchemaRefuse = "refuse"
	// OutputSchemaFlag releases an invalid body, marked by a response header.
	OutputSchemaFlag = "flag"
)

// outputSchemaNeedsBufferAll is the lint message for a schema under a hold
// mode other than buffer_all.
const outputSchemaNeedsBufferAll = "schema needs hold: buffer_all: only buffer_all can check a whole body before release"

// outputJudgedHoldCharsMessage is the fatal lint message for a judged
// (custom) criterion under hold: hold_chars (review W2M-66 F6, lead ruling
// L-237 (2)). hold_chars checks an open text part on every upstream chunk,
// so a judged criterion would call the judge once per chunk, each under the
// per-check deadline. It stays fatal until judged criteria run only on
// complete parts. The other hold modes check a text part once it is
// complete, so a judged criterion is accepted under them.
const outputJudgedHoldCharsMessage = "a custom (judged) criterion cannot run under hold: hold_chars: hold_chars checks the text on every chunk, so the judge would be called once per chunk; use part_complete or buffer_all, or remove the criterion"

// The output criterion targets: what part of the response a criterion reads.
const (
	OutputTargetText      = "text"
	OutputTargetToolCalls = "tool_calls"
	OutputTargetBoth      = "both"
)

// TypeToolNames is the output-only criterion type that matches a tool call
// by the tool's name (OutputCriterionBodyV1.Tools).
const TypeToolNames CriterionType = "tool_names"

// TypeDangerousActions is the output-only criterion type that runs the Plane
// B dangerous-action rules (internal/policy, R-101 to R-307) over a tool
// call's name and arguments (wave 2, lane W2-GUARD-WIRE). Tools, when set,
// narrows it to those tool names.
const TypeDangerousActions CriterionType = "dangerous_actions"

// outputTypeRow is one output criterion type and what it requires.
type outputTypeRow struct {
	typ           CriterionType
	needsDef      bool
	needsTopics   bool
	needsTools    bool
	toolCallsOnly bool
}

// outputCriterionTypes are the criterion types an admission.output policy
// may use, with whether each needs a definition, topics or tools. Walked as
// a table by the compiler and the lint.
var outputCriterionTypes = []outputTypeRow{
	{TypeDeniedTopics, false, true, false, false},
	{TypePII, false, false, false, false},
	{TypeSecrets, false, false, false, false},
	{TypeCustom, true, false, false, false},
	{TypeToolNames, false, false, true, true},
	{TypeDangerousActions, false, false, false, true},
}

// OutputBodyV1 is the org-wire v1 body of the admission.output family.
type OutputBodyV1 struct {
	Mode      string                  `json:"mode"`
	Strict    bool                    `json:"strict,omitempty"`
	AppliesTo *SelectorBodyV1         `json:"applies_to,omitempty"`
	Criteria  []OutputCriterionBodyV1 `json:"criteria,omitempty"`
	// The wave-2 fields (lane W2-GUARD-WIRE) are omitempty and last, so a
	// body that sets none encodes, and hashes, exactly as before.
	//
	// Hold is the guard's hold mode (OutputHold*); "" is part_complete.
	Hold string `json:"hold,omitempty"`
	// HoldChars is N for hold: hold_chars (1 to MaxOutputHoldChars); 0
	// under every other mode.
	HoldChars int `json:"hold_chars,omitempty"`
	// CheckTimeoutMillis is the per-check deadline; 0 is
	// DefaultOutputCheckTimeout, at most MaxOutputCheckTimeoutMillis.
	CheckTimeoutMillis int `json:"check_timeout_ms,omitempty"`
	// Order lists criterion ids in evaluation order (order.go).
	Order []string `json:"order,omitempty"`
	// Chain makes a later criterion see the payload as an earlier mask or
	// redact criterion left it (order.go).
	Chain bool `json:"chain,omitempty"`
	// Schema is the structured-output check (schema.go); hold must be
	// buffer_all.
	Schema *OutputSchemaBodyV1 `json:"schema,omitempty"`
}

// OutputSchemaBodyV1 is the wire shape of the structured-output check.
type OutputSchemaBodyV1 struct {
	// JSON is the JSON Schema document (the supported subset, schema.go),
	// at most MaxOutputSchemaBytes.
	JSON json.RawMessage `json:"json"`
	// OnInvalid is refuse (the default) or flag.
	OnInvalid string `json:"on_invalid,omitempty"`
}

// OutputCriterionBodyV1 is one output criterion on the wire.
type OutputCriterionBodyV1 struct {
	ID         string   `json:"id"`
	Type       string   `json:"type"`
	Name       string   `json:"name,omitempty"`
	Definition string   `json:"definition,omitempty"`
	Topics     []string `json:"topics,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Action     string   `json:"action,omitempty"`
	// Target is text (the default), tool_calls or both.
	Target string `json:"target,omitempty"`
	// Tools narrows a tool_calls criterion to these tool names; for
	// tool_names it is the list matched. Empty on another type means every
	// tool.
	Tools         []string `json:"tools,omitempty"`
	Decision      string   `json:"decision"`
	Severity      string   `json:"severity,omitempty"`
	FailMode      string   `json:"fail_mode,omitempty"`
	TimeoutMillis int      `json:"timeout_ms,omitempty"`
}

// OutputCriterion is one compiled output criterion.
type OutputCriterion struct {
	ID            string
	Type          CriterionType
	Name          string
	Definition    string
	Topics        []string
	Categories    []string
	Action        string
	Target        string
	Tools         []string
	Decision      Decision
	Severity      Severity
	FailMode      string
	TimeoutMillis int
}

// OutputPolicySpec is the compiled admission.output policy.
type OutputPolicySpec struct {
	Mode      Mode
	Strict    bool
	AppliesTo *Selector
	Criteria  []OutputCriterion
	// Hold is the hold mode, resolved: "" compiles to
	// OutputHoldPartComplete.
	Hold string
	// HoldChars is N under OutputHoldChars, else 0.
	HoldChars int
	// CheckTimeout is the per-check deadline, resolved: 0 compiles to
	// DefaultOutputCheckTimeout.
	CheckTimeout time.Duration
	// Order is the criterion evaluation order (order.go); nil is listed
	// order.
	Order []string
	// Chain is the chaining switch (order.go).
	Chain bool
	// Schema is the structured-output check; nil when the policy has none.
	Schema *OutputSchema
	// Hash is the content address of the canonical body.
	Hash string
}

// OutputSchema is the compiled structured-output check.
type OutputSchema struct {
	// JSON is the schema document as the canonical body carries it.
	JSON []byte
	// OnInvalid is OutputSchemaRefuse or OutputSchemaFlag, resolved.
	OnInvalid string
}

// DecodeOutputBody strictly decodes an admission.output body (unknown
// fields, an oversize document and trailing bytes refused), as DecodeBody
// does for admission.input.
func DecodeOutputBody(raw []byte, maxBytes int64) (OutputBodyV1, error) {
	if maxBytes <= 0 {
		return OutputBodyV1{}, fmt.Errorf("policyfam/admission.DecodeOutputBody: cap must be positive, got %d", maxBytes)
	}
	if int64(len(raw)) > maxBytes {
		return OutputBodyV1{}, fmt.Errorf("policyfam/admission.DecodeOutputBody: body is %d bytes, exceeds the %d-byte cap", len(raw), maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var body OutputBodyV1
	if err := dec.Decode(&body); err != nil {
		return OutputBodyV1{}, fmt.Errorf("policyfam/admission.DecodeOutputBody: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return OutputBodyV1{}, fmt.Errorf("policyfam/admission.DecodeOutputBody: trailing bytes after the document")
	}
	return body, nil
}

// CompileOutputBody decodes, canonicalizes and compiles an admission.output
// body, returning the canonical bytes to sign. Every hard rule of
// LintOutput is a compile error here, so a body that cannot mean what it
// says is refused at publish and at accept.
func CompileOutputBody(raw []byte, maxBytes int64) (OutputPolicySpec, []byte, error) {
	body, err := DecodeOutputBody(raw, maxBytes)
	if err != nil {
		return OutputPolicySpec{}, nil, err
	}
	canon, err := json.Marshal(body)
	if err != nil {
		return OutputPolicySpec{}, nil, fmt.Errorf("policyfam/admission.CompileOutputBody: %w", err)
	}
	if issues := LintOutput(body); HasFatal(issues) {
		for _, i := range issues {
			if i.Fatal {
				if i.CriterionID != "" {
					return OutputPolicySpec{}, nil, fmt.Errorf("policyfam/admission.CompileOutputBody: criterion %q: %s", i.CriterionID, i.Message)
				}
				return OutputPolicySpec{}, nil, fmt.Errorf("policyfam/admission.CompileOutputBody: %s", i.Message)
			}
		}
	}
	spec := OutputPolicySpec{
		Mode: ParseMode(body.Mode), Strict: body.Strict,
		Hold: outputHold(body.Hold), Order: trimmedIDs(body.Order), Chain: body.Chain,
		CheckTimeout: DefaultOutputCheckTimeout,
	}
	if spec.Hold == OutputHoldChars {
		spec.HoldChars = body.HoldChars
	}
	if body.CheckTimeoutMillis > 0 {
		spec.CheckTimeout = time.Duration(body.CheckTimeoutMillis) * time.Millisecond
	}
	if sc := body.Schema; sc != nil {
		onInvalid := strings.ToLower(strings.TrimSpace(sc.OnInvalid))
		if onInvalid == "" {
			onInvalid = OutputSchemaRefuse
		}
		spec.Schema = &OutputSchema{JSON: append([]byte(nil), sc.JSON...), OnInvalid: onInvalid}
	}
	if a := body.AppliesTo; a != nil {
		spec.AppliesTo = cloneSelector(&Selector{Services: a.Services, Keys: a.Keys, Models: a.Models, Tags: a.Tags})
	}
	for _, c := range body.Criteria {
		dec, _ := ParseDecision(c.Decision)
		sev, _ := ParseSeverity(c.Severity)
		action, _ := ParseAction(c.Action)
		var cats []string
		for _, cat := range c.Categories {
			cats = append(cats, strings.ToLower(strings.TrimSpace(cat)))
		}
		spec.Criteria = append(spec.Criteria, OutputCriterion{
			ID: strings.TrimSpace(c.ID), Type: CriterionType(strings.TrimSpace(c.Type)), Name: c.Name,
			Definition: c.Definition, Topics: NormalizeTopics(c.Topics), Categories: cats, Action: action,
			Target: outputTarget(c), Tools: append([]string(nil), c.Tools...), Decision: dec, Severity: sev,
			FailMode: c.FailMode, TimeoutMillis: c.TimeoutMillis,
		})
	}
	sum := sha256.Sum256(canon)
	spec.Hash = hex.EncodeToString(sum[:])
	return spec, canon, nil
}

// outputHold resolves a hold mode token: "" is part_complete.
func outputHold(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return OutputHoldPartComplete
	}
	return h
}

// outputTarget is a criterion's effective target: tool_calls for a type
// that reads tool calls only (tool_names, dangerous_actions), else the
// stated target, else text.
func outputTarget(c OutputCriterionBodyV1) string {
	t := CriterionType(strings.TrimSpace(c.Type))
	for _, r := range outputCriterionTypes {
		if r.typ == t && r.toolCallsOnly {
			return OutputTargetToolCalls
		}
	}
	if t := strings.ToLower(strings.TrimSpace(c.Target)); t != "" {
		return t
	}
	return OutputTargetText
}

// LintOutput statically checks an admission.output body. Fatal issues make
// it invalid (and CompileOutputBody refuses it); every body also carries the
// advisory finding naming where it is enforced (OutputEnforcedMessage).
func LintOutput(b OutputBodyV1) []Issue {
	var issues []Issue
	if OutputEnforced {
		issues = append(issues, Issue{Message: OutputEnforcedMessage})
	} else {
		issues = append(issues, Issue{Message: OutputNotEnforcedMessage})
	}
	switch strings.ToLower(strings.TrimSpace(b.Mode)) {
	case "", "off", "disabled", "observe", "enforce":
	default:
		issues = append(issues, Issue{Message: fmt.Sprintf("unknown mode %q (want off|observe|enforce)", b.Mode), Fatal: true})
	}
	if len(b.Criteria) == 0 {
		issues = append(issues, Issue{Message: "policy has no criteria: it checks nothing"})
	}
	if a := b.AppliesTo; a != nil {
		issues = append(issues, lintSelector(&Selector{Services: a.Services, Keys: a.Keys, Models: a.Models, Tags: a.Tags}, LintContext{})...)
	}
	seen := map[string]bool{}
	for _, c := range b.Criteria {
		id := strings.TrimSpace(c.ID)
		switch {
		case id == "":
			issues = append(issues, Issue{Message: "criterion with empty id", Fatal: true})
		case seen[id]:
			issues = append(issues, Issue{CriterionID: id, Message: "duplicate criterion id", Fatal: true})
		}
		seen[id] = true
		issues = append(issues, lintOutputCriterion(id, c)...)
	}
	issues = append(issues, lintOutputGuard(b)...)
	return issues
}

// lintOutputGuard checks the wave-2 guard fields: the hold mode and its
// window, the check timeout, order and chain, and the schema.
func lintOutputGuard(b OutputBodyV1) []Issue {
	var issues []Issue
	fatal := func(format string, args ...any) {
		issues = append(issues, Issue{Message: fmt.Sprintf(format, args...), Fatal: true})
	}
	hold := outputHold(b.Hold)
	if !containsString(outputHoldModes, hold) {
		fatal("unknown hold %q (want %s)", b.Hold, strings.Join(outputHoldModes, "|"))
	}
	switch {
	case hold == OutputHoldChars && (b.HoldChars < 1 || b.HoldChars > MaxOutputHoldChars):
		fatal("hold: hold_chars needs hold_chars between 1 and %d", MaxOutputHoldChars)
	case hold != OutputHoldChars && b.HoldChars != 0:
		fatal("hold_chars is set only with hold: hold_chars")
	}
	if hold == OutputHoldPass {
		issues = append(issues, Issue{Message: "hold pass releases text before it is checked: a block stops the rest of the response, but the text that fired may already have reached the app"})
	}
	if hold == OutputHoldChars {
		for _, c := range b.Criteria {
			if CriterionType(strings.TrimSpace(c.Type)).Judged() {
				issues = append(issues, Issue{CriterionID: strings.TrimSpace(c.ID), Message: outputJudgedHoldCharsMessage, Fatal: true})
			}
		}
	}
	if b.CheckTimeoutMillis < 0 || b.CheckTimeoutMillis > MaxOutputCheckTimeoutMillis {
		fatal("check_timeout_ms must be between 0 (the %s default) and %d", DefaultOutputCheckTimeout, MaxOutputCheckTimeoutMillis)
	}
	ids := make([]string, 0, len(b.Criteria))
	rewrites := false
	for _, c := range b.Criteria {
		ids = append(ids, c.ID)
		if CriterionType(strings.TrimSpace(c.Type)).IsDetector() && Rewrites(c.Action) {
			rewrites = true
		}
	}
	issues = append(issues, lintOrder(ids, b.Order)...)
	if b.Chain && !rewrites {
		issues = append(issues, Issue{Message: chainNote})
	}
	if sc := b.Schema; sc != nil {
		if hold != OutputHoldBufferAll {
			fatal("%s", outputSchemaNeedsBufferAll)
		}
		switch strings.ToLower(strings.TrimSpace(sc.OnInvalid)) {
		case "", OutputSchemaRefuse, OutputSchemaFlag:
		default:
			fatal("unknown schema.on_invalid %q (want refuse|flag)", sc.OnInvalid)
		}
		if _, err := CompileOutputJSONSchema(sc.JSON); err != nil {
			fatal("schema: %v", err)
		}
	}
	return issues
}

// lintOutputCriterion is LintOutput's per-criterion rule set.
//
//nolint:gocyclo // one independent check per output-criterion field, in the order an admin reads them; splitting them would scatter the vocabulary.
func lintOutputCriterion(id string, c OutputCriterionBodyV1) []Issue {
	var issues []Issue
	fatal := func(format string, args ...any) {
		issues = append(issues, Issue{CriterionID: id, Message: fmt.Sprintf(format, args...), Fatal: true})
	}
	dec, ok := ParseDecision(c.Decision)
	if !ok {
		fatal("unknown decision %q", c.Decision)
	}
	if _, ok := ParseSeverity(c.Severity); !ok {
		fatal("unknown severity %q", c.Severity)
	}
	if !ValidFailMode(c.FailMode) {
		fatal("unknown fail_mode %q (want open|closed, or empty for the policy's strict)", c.FailMode)
	}
	if c.TimeoutMillis < 0 {
		fatal("timeout_ms must not be negative")
	}
	t := CriterionType(strings.TrimSpace(c.Type))
	var row *outputTypeRow
	for i := range outputCriterionTypes {
		if outputCriterionTypes[i].typ == t {
			row = &outputCriterionTypes[i]
		}
	}
	if row == nil {
		fatal("unknown output criterion type %q (want %s)", c.Type, strings.Join(OutputCriterionTypes(), "|"))
		return issues
	}
	switch strings.ToLower(strings.TrimSpace(c.Target)) {
	case "", OutputTargetText, OutputTargetToolCalls, OutputTargetBoth:
	default:
		fatal("unknown target %q (want text|tool_calls|both)", c.Target)
	}
	if row.toolCallsOnly && c.Target != "" && !strings.EqualFold(strings.TrimSpace(c.Target), OutputTargetToolCalls) {
		fatal("a %s criterion reads tool calls only; leave target empty or tool_calls", t)
	}
	if row.needsDef && strings.TrimSpace(c.Definition) == "" {
		fatal("judged criterion has an empty definition: the judge has nothing to check")
	}
	if row.needsTopics {
		if len(NormalizeTopics(c.Topics)) == 0 {
			fatal("denied_topics criterion has no topics")
		}
		for _, tp := range NormalizeTopics(c.Topics) {
			if msg := TopicProblem(tp); msg != "" {
				fatal("%s", msg)
			}
		}
	}
	if row.needsTools && len(c.Tools) == 0 {
		fatal("tool_names criterion lists no tools")
	}
	for _, tool := range c.Tools {
		if strings.TrimSpace(tool) == "" {
			fatal("tools has an empty entry")
		}
	}
	if len(c.Tools) > MaxSelectorEntries {
		fatal("tools has %d entries, more than the %d allowed", len(c.Tools), MaxSelectorEntries)
	}
	action, ok := ParseAction(c.Action)
	if !ok {
		fatal("unknown action %q (want deny|mask|redact)", c.Action)
	}
	if !t.IsDetector() {
		if len(c.Categories) > 0 || (ok && action != "") {
			fatal("categories and action apply only to pii and secrets criteria")
		}
		return issues
	}
	for _, cat := range c.Categories {
		if !detectorCategoryValid(t, strings.ToLower(strings.TrimSpace(cat))) {
			fatal("unknown %s category %q (want %s)", t, cat, detectorCategoryList(t))
		}
	}
	switch {
	case action == ActionDeny && dec != DecisionDeny:
		fatal("action deny needs decision deny")
	case Rewrites(action) && (dec == DecisionDeny || dec == DecisionAsk):
		fatal("mask and redact rewrite the response rather than block it: use decision allow or flag with them, or action deny")
	}
	return issues
}

// OutputRequiresJudge reports whether an output policy has a judged
// criterion (the body-derived "judge" capability, as RequiresJudge for
// admission.input).
func OutputRequiresJudge(spec OutputPolicySpec) bool {
	for _, c := range spec.Criteria {
		if c.Type.Judged() {
			return true
		}
	}
	return false
}

// OutputCriterionTypes names the output criterion types, sorted (for the
// editors and the docs).
func OutputCriterionTypes() []string {
	out := make([]string, 0, len(outputCriterionTypes))
	for _, r := range outputCriterionTypes {
		out = append(out, string(r.typ))
	}
	sort.Strings(out)
	return out
}
