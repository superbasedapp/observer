// admissionMark: the admission decision a trace row carries (FX-C, B-1 /
// U-20), for both dashboards. The node's GET /api/obs/traces and
// /api/obs/trace/{id}, and the org's GET /api/org/obs/trajectories and
// /api/org/obs/trace/{id}, return `admission` on a trace that has verdicts:
// its most restrictive one (internal/admissionmark; on the org,
// rollup.attachObsTraceAdmission). A denied trace's status is "ok" (nothing
// failed), so this chip is what says admission stopped it. Pure: the node
// renders the pill in web/src/components/apps/AdmissionMarkPill.tsx, the
// org in web2/src/pages/obs/Trajectories.tsx.

/** AdmissionMark mirrors internal/admissionmark.Mark. */
export interface AdmissionMark {
  decision: string;
  criterion_id?: string;
  mode?: string;
  count: number;
}

export type AdmissionChipValue = "allow" | "flag" | "ask" | "would_block" | "deny";

const BLOCKING = new Set(["ask", "deny"]);

/** admissionChip maps a mark to its ADMISSION_DECISION value and a tooltip.
 *  A blocking decision made in observe mode did not block, so it reads
 *  "would block". null when there is no mark. */
export function admissionChip(m: AdmissionMark | null | undefined): { value: AdmissionChipValue | string; title: string } | null {
  if (!m || !m.decision) return null;
  const observed = m.mode === "observe" && BLOCKING.has(m.decision);
  const value = observed ? "would_block" : m.decision;
  const parts = [observed ? `Admission would have answered ${m.decision} (observe mode, not enforced)` : `Admission answered ${m.decision}`];
  if (m.criterion_id) parts.push(`criterion ${m.criterion_id}`);
  if (m.count > 1) parts.push(`${m.count} verdicts on this trace`);
  return { value, title: parts.join(", ") + "." };
}

// --- the answer's check (v1.49.0 output guardrails, RV2-OUT-1) -------------
//
// The org's trace list row and trace detail head also carry
// `response_check`: the trace's most restrictive OUTPUT verdict (an answer
// the output guardrails checked), the same AdmissionMark shape, decision one
// of allow | flag | redact | deny (rollup.ObsTraceListRow.ResponseCheck,
// documented stable for the per-turn drawer). It is a separate mark from
// `admission` so an answer's block never reads as a request's.

export type ResponseCheckChipValue = "flag" | "redact" | "would_block" | "deny";

/** One outcome of an answer check, every word the web shows for it. */
export type ResponseCheckOutcome = {
  /** The pill's tone (RESPONSE_CHECK in obsVocab.ts derives from this). */
  tone: "warn" | "danger";
  /** The pill's label. */
  label: string;
  /** The pill tooltip's opening words. */
  tooltip: string;
  /** The inspector's "Response checked: ..." words, given the criterion. */
  line: (criterion: string) => string;
};

// RESPONSE_CHECK_OUTCOMES: the ONE owner of the answer check's vocabulary
// (v1.49 r3, RV2-OUT N8): the trace list's pill (RESPONSE_CHECK in
// shared/lib/obsVocab.ts reads its tone and label from here), the pill's
// tooltip (responseCheckChip) and the inspector's verdict line
// (web2/src/lib/verdicts.ts traceVerdictLine). An allowed answer has no
// entry: it draws no pill and its line reads "allowed".
export const RESPONSE_CHECK_OUTCOMES: Readonly<Record<ResponseCheckChipValue, ResponseCheckOutcome>> = {
  flag: { tone: "warn", label: "response flagged", tooltip: "The answer was flagged and released", line: (c) => `flagged by ${c}` },
  redact: { tone: "warn", label: "response redacted", tooltip: "The answer was released with values redacted", line: (c) => `redacted by ${c}` },
  would_block: {
    tone: "danger",
    label: "response would be blocked",
    tooltip: "The answer would have been blocked (observe mode, released)",
    line: (c) => `would be blocked by ${c} (observe mode)`,
  },
  deny: { tone: "danger", label: "response blocked", tooltip: "The answer was blocked: the end user did not get it", line: (c) => `blocked by ${c}` },
};

// RESPONSE_CHECK_VALUE_RULES: which outcome a check's decision reads as,
// ordered, first match wins (CLAUDE.md #5). A mark carries the policy's
// mode beside decision "deny"; a verdict row's shown decision already says
// "would_deny" for a released deny. "redacted" is a verdict row's spelling of
// a redact.
const RESPONSE_CHECK_VALUE_RULES: readonly { when: (decision: string, observe: boolean) => boolean; value: ResponseCheckChipValue }[] = [
  { when: (d, observe) => d === "deny" && observe, value: "would_block" },
  { when: (d) => d === "would_deny", value: "would_block" },
  { when: (d) => d === "deny", value: "deny" },
  { when: (d) => d === "redact" || d === "redacted", value: "redact" },
  { when: (d) => d === "flag", value: "flag" },
];

/** responseCheckValue is the outcome an answer check's decision reads as
 *  (RESPONSE_CHECK_VALUE_RULES), or null for an allowed answer or a
 *  decision outside the output vocabulary. */
export function responseCheckValue(decision: string | null | undefined, observe = false): ResponseCheckChipValue | null {
  const d = decision ?? "";
  return RESPONSE_CHECK_VALUE_RULES.find((r) => r.when(d, observe))?.value ?? null;
}

/** responseCheckChip maps a trace's response check to its RESPONSE_CHECK
 *  value and a tooltip. An allowed answer is the normal case and draws no
 *  pill (the inspector still says "Response checked: allowed"); an
 *  observe-mode deny was released, so it reads "would block". A decision
 *  outside the output vocabulary is passed through raw (the pill draws it
 *  neutral, never a guess). null when there is no mark. */
export function responseCheckChip(m: AdmissionMark | null | undefined): { value: ResponseCheckChipValue | string; title: string } | null {
  if (!m || !m.decision || m.decision === "allow") return null;
  const known = responseCheckValue(m.decision, m.mode === "observe");
  const value = known ?? m.decision;
  const words = known ? RESPONSE_CHECK_OUTCOMES[known].tooltip : `The answer's check answered ${m.decision}`;
  const parts = [words];
  if (m.criterion_id) parts.push(`criterion ${m.criterion_id}`);
  if (m.count > 1) parts.push(`${m.count} answer checks on this trace`);
  return { value, title: parts.join(", ") + "." };
}

/** responseCheckHeadLine is a trace head's answer-check line in the trace
 *  inspector (r3 RV2-OUT N9): the folded mark the trace detail returns
 *  (rollup.ObsTraceListRow.ResponseCheck), in RESPONSE_CHECK_OUTCOMES'
 *  words, so it reads the same as the verdict lines below it and holds even
 *  when the verdict rows are outside the inspector's window. null when the
 *  answer was not checked. */
export function responseCheckHeadLine(m: AdmissionMark | null | undefined): string | null {
  if (!m || !m.decision) return null;
  const known = responseCheckValue(m.decision, m.mode === "observe");
  const crit = m.criterion_id || "a response criterion";
  const what = m.decision === "allow" ? "allowed" : known ? RESPONSE_CHECK_OUTCOMES[known].line(crit) : `answered ${m.decision}`;
  const checks = m.count > 1 ? ` (${m.count} answer checks on this trace)` : "";
  return `Response checked: ${what}${checks}`;
}

/** The status a trace row shows: its stored status, or "blocked" when the
 *  answer was blocked. */
export type TraceRowStatus = "ok" | "error" | "blocked" | (string & {});

// TRACE_ROW_STATUS_RULES: ordered, first match wins (CLAUDE.md #5). A trace
// whose answer the output guardrails blocked (an enforced deny) stored "ok"
// or the gateway's "error": the cause is the block, so the row reads
// "blocked". An observe-mode deny was released and keeps the stored status.
const TRACE_ROW_STATUS_RULES: readonly {
  when: (row: { status?: string; response_check?: AdmissionMark | null }) => boolean;
  status: (row: { status?: string }) => TraceRowStatus;
}[] = [
  { when: (r) => r.response_check?.decision === "deny" && r.response_check.mode !== "observe", status: () => "blocked" },
  { when: () => true, status: (r) => r.status || "ok" },
];

/** traceRowStatus is the status a trace row draws (TRACE_ROW_STATUS):
 *  "blocked" when its answer was blocked, else the stored status ("ok" when
 *  empty). */
export function traceRowStatus(row: { status?: string; response_check?: AdmissionMark | null }): TraceRowStatus {
  for (const rule of TRACE_ROW_STATUS_RULES) {
    if (rule.when(row)) return rule.status(row);
  }
  return row.status || "ok";
}
