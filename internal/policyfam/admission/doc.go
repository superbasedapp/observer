// Package admission is the PURE admission.input / admission.output family
// compiler (docs/plane-a/unified-policy-resource.md §3): it turns a plain,
// versioned wire body into the ready-to-evaluate PolicySpec that
// internal/obs/admission already knows how to run.
//
// It is the extracted core of what used to live directly in
// internal/obs/admission's policy.go + lint.go: PolicyInput/PolicySpec/
// Criterion/Prefilter, the Decision/Severity/Mode/Scope/CriterionType
// enums, Compile, and Lint. internal/obs/admission now imports this
// package and re-exports every one of those names via a type alias or a
// package-level var (see its policy.go), so no existing call site — inside
// or outside internal/obs — changed shape (Plane-A P0-5 Phase F,
// docs/plans/plane-a-p0-5-unified-policy-resource-v1-plan.md).
//
// Purity (CLAUDE.md #1, obs plan §11): this package imports no
// database/sql, net/http, fsnotify, or internal/obs — pinned by
// imports_test.go.
//
// BodyV1 + DecodeBody + CompileBody are the new v1 wire boundary
// (unified-policy-resource.md §6): they turn the raw JSON an org publisher
// POSTs (and an agent later fetches inside a SignedPolicyResource.Body)
// into a strictly-decoded, canonicalized BodyV1 and then a compiled
// PolicySpec — so internal/orgserver and internal/orgclient can compile a
// resource body without ever importing internal/obs. RequiresJudge /
// ValidateRuntimeCaps let a caller reject a body whose judged criteria the
// runtime cannot honor (capability_mismatch, plan §6.6) before it is ever
// installed.
package admission

// # Detector criteria and the masked formats (lane W1-DETECT-VOCAB)
//
// Two deterministic criterion types match sensitive values in a request:
// pii (categories card, iban, ssn, aadhaar, phone, email, nino, pan, and the
// PHI categories npi and dea; internal/scrub.PIICategories) and secrets (the
// typed credential detectors; internal/scrub.SecretTypes). Empty categories
// means every category of the type. Each carries an action:
//
//   - "" or deny: the text is left as it is and the criterion's decision
//     applies (action deny requires decision deny);
//   - mask: each match is rewritten in the masked format below;
//   - redact: each match is replaced whole by [REDACTED:<category>].
//
// Mask and redact rewrite rather than refuse, so they pair with decision
// allow or flag. The masked format, per category:
//
//	card      the last 4 digits kept:            ****-****-****-1234
//	iban      the country and the last 4 kept:   DE****************3000
//	phone     the last 2 digits kept, the rest
//	          of each digit starred, separators
//	          kept:                              +* (***) ***-**71
//	email     the first character and the
//	          domain kept:                       j***@example.com
//	any other [REDACTED:<category>] (a secret's category is its detector
//	          type, e.g. [REDACTED:github_pat])
//
// The engine returns the rewrite as a redaction result; the caller applies
// it. Since lane W2-GUARD-WIRE the AI gateway applies it to the request it
// forwards, so RedactionApplied is true and LintFor accepts mask and redact
// in a gateway-enforced family too. The paths that do not rewrite (the SDK
// admit endpoint and the node's own admission) refuse, under enforce, a
// request the policy would rewrite, with CriterionRedactionUnavailable
// (review W2M-65 F4), and the lint says so (RedactionPathsMessage). Under
// chain at most one criterion may rewrite (W2M-65 F2: a later rewrite's
// offsets index an earlier one's output). Reversible tokenization has a pure
// core only (internal/obs/admission tokenize.go); the vault that would map
// tokens back stops at operator decision D-6, so no policy field turns it
// on.
//
// # Order, chaining and the output guard (lane W2-GUARD-WIRE)
//
// order (both families) lists criterion ids in evaluation order; chain makes
// a later criterion read the payload as an earlier mask or redact criterion
// left it (order.go). admission.output adds the guard's hold mode (hold,
// hold_chars; a judged criterion is refused under hold_chars, review W2M-66
// F6), the per-check deadline (check_timeout_ms), a structured-output
// schema checked under hold buffer_all only (schema.go), and the
// dangerous_actions criterion type, which runs the Plane B dangerous-action
// rules R-101 to R-307 over a tool call. The input fields order and chain are
// gated by Wave2AgentVersion; admission.output is served to no node, so it
// has no version gate.
//
// heuristics: v2 selects the multilingual and structural jailbreak table
// (internal/obs/admission/injection_table.go); "" and v1 keep the default
// table. Every v2 hit is labelled a heuristic.
//
// Every input field above is new in wave 1 or wave 2 and gated by
// RequiredAgentVersion (agentversion.go): the org server never serves a body
// that uses one to a node below the version that decodes it.
