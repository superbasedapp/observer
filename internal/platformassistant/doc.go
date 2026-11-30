// Package platformassistant is the decision core of the free hosted setup
// assistant's platform-provided model on a pooled server (wave 4 lane
// W4-ASSIST-B; rulings R-FB-3, R-FB-4 and R-FB-5 of
// docs/plans/ai-gateway-competitive/triage-v1.44-feedback-2026-11-27.md
// section 8). An org that brings its own key (BYOK) never reaches it: this
// package meters only turns served on the platform's key.
//
// It holds the DECISIONS; its subpackages do the I/O:
//
//   - settings.go: Settings, the platform assistant in force: the
//     [platform.assistant] config overlaid by the staff row of the signed
//     availability envelope (platformcontract.AssistantAvailability), field
//     by field, and Validate's bounds (every call under 100K prompt tokens,
//     HardMaxPromptTokens, past which the model is priced five times
//     higher).
//   - caps.go: the caps of ruling R-FB-4 as one reservation request for the
//     shared reserve core (internal/reserve), in canonical order: the
//     per-call prompt bound, one turn at a time per org, the org's questions
//     this month (the lower of the plan's allowance and the staff setting),
//     the org's dollars today and the platform's dollars today across every
//     org. The worst case of a turn is its every provider call at the prompt
//     bound and the output cap.
//   - settle.go: what a turn books once the gateway reported its real usage
//     (ProviderDescriptor.ReportUsage, ChatAnswer.Usage): the usage priced,
//     a turn that never reached the model released (it costs the org no
//     question), and a turn whose usage was lost kept at its worst case.
//   - meter.go: Meter, the ONE entry seam the chat turn calls, Reserve
//     before the turn and Settle after it. Its inputs (the settings, the
//     org's plan allowance, the staff kill switch, the ledger and the clock)
//     are injected. When a cap is reached the member is told plainly
//     (CapError), and the org's own key keeps working: the refusal is for
//     the platform's model only.
//
// The package is pure: no database/sql, net/http, os or fsnotify
// (imports_test.go). The SQL seam is platformassistant/pastore (the one
// writer of platform_assistant_spend and platform_assistant_holds, org
// PostgreSQL 0648), and the composition (config, entitlement, availability,
// the bridge descriptor) is platformassistant/pasvc.
package platformassistant
