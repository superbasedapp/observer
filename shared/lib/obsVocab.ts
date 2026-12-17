// Plane A (hosted-app observability) vocabularies (promoted from
// web2/src/lib/vocabs/obs.ts for B5-0, 2026-11-19; web2 keeps a re-export
// shim): span kinds, trace/span
// status, eval verdicts, admission decisions and degraded codes, gateway
// capture levels.
//
// Before 2026-09-28 the span-kind colour lived twice (obs/chips KindChip and
// the inspector's KindPill, "keep in sync by hand") and the free-text eval
// label heuristic twice, with different word lists.
import { FlaskConical, Tags, TriangleAlert } from "lucide-react";
import type { VocabDef } from "./vocabDef.ts";
import { RESPONSE_CHECK_OUTCOMES, type ResponseCheckChipValue } from "./admissionMark.ts";

/** A gateway capture policy's level (web2 lib/api.ts GatewayCaptureLevel). */
export type GatewayCaptureLevel = "metadata_only" | "classified_safe" | "full_redacted";

// SPAN_KIND: an OTel GenAI span's kind. The tones double as the agent
// graph's node colours (AgentGraphSvg), so they are categorical here.
export const SPAN_KIND: VocabDef<"llm" | "tool" | "agent" | "retriever" | "chain" | "embedding" | "other"> = {
  vocab: "spanKind",
  entries: {
    llm: { tone: "accent" },
    tool: { tone: "info" },
    agent: { tone: "success" },
    retriever: { tone: "warn" },
    chain: { tone: "neutral" },
    embedding: { tone: "neutral" },
    other: { tone: "neutral" },
  },
};

// SPAN_CATEGORY: what a span with a generic stored kind (chain, other or
// none) did, read from its attribute keys by the server
// (internal/genaiattr.SpanCategory, lane L-497). Display only: the stored
// kind stays SPAN_KIND's.
export const SPAN_CATEGORY: VocabDef<"http_server" | "http_client" | "http" | "database" | "rpc" | "messaging"> = {
  vocab: "spanCategory",
  entries: {
    http_server: { tone: "neutral", label: "HTTP server", case: "none", hint: "A request this app served, read from the span's attributes" },
    http_client: { tone: "neutral", label: "HTTP client", case: "none", hint: "A request this app made, read from the span's attributes" },
    http: { tone: "neutral", label: "HTTP", case: "none", hint: "An HTTP span, read from the span's attributes" },
    database: { tone: "neutral", label: "Database", case: "none", hint: "A database call, read from the span's attributes" },
    rpc: { tone: "neutral", label: "RPC", case: "none", hint: "A remote procedure call, read from the span's attributes" },
    messaging: { tone: "neutral", label: "Messaging", case: "none", hint: "A message queue call, read from the span's attributes" },
  },
};

/** spanCategoryOf is the SPAN_CATEGORY value of a display kind, or null
 *  for an absent or unknown one (the stored kind shows then). */
export function spanCategoryOf(displayKind: string | null | undefined): keyof typeof SPAN_CATEGORY.entries | null {
  if (!displayKind || !Object.prototype.hasOwnProperty.call(SPAN_CATEGORY.entries, displayKind)) return null;
  return displayKind as keyof typeof SPAN_CATEGORY.entries;
}

// TRACE_STATUS: a trace's or span's status.
export const TRACE_STATUS: VocabDef<"ok" | "error"> = {
  vocab: "traceStatus",
  entries: {
    ok: { tone: "success" },
    error: { tone: "danger" },
  },
};

// TRACE_ROW_STATUS: the status a trace ROW draws (shared/lib/admissionMark.ts
// traceRowStatus): the stored ok / error plus "blocked", an answer the
// output guardrails blocked (RV2-OUT-1). Not a span or filter vocabulary:
// obs_traces.status never holds "blocked", so TRACE_STATUS stays the filter.
export const TRACE_ROW_STATUS: VocabDef<"ok" | "error" | "blocked"> = {
  vocab: "traceStatus",
  entries: {
    ok: { tone: "success" },
    error: { tone: "danger" },
    blocked: { tone: "danger", label: "blocked", hint: "The output guardrails blocked this trace's answer" },
  },
};

// EVAL_VERDICT: an eval result as pass / fail / neutral, plus the run
// markers shown beside it.
export const EVAL_VERDICT: VocabDef<"pass" | "fail" | "neutral" | "reviewed" | "regression" | "online" | "org-run"> = {
  vocab: "evalVerdict",
  entries: {
    pass: { tone: "success" },
    fail: { tone: "danger" },
    neutral: { tone: "neutral" },
    reviewed: { tone: "info" },
    regression: { tone: "danger" },
    online: { tone: "info" },
    "org-run": { tone: "accent" },
  },
};

// Eval labels are free text ("correct", "unsafe", "PASS", "no"), so a label
// is bucketed by whole words. FAIL is checked first: "incorrect" and
// "unsafe" contain a pass word. Short words (no, ok) only match a whole
// word, so "none" or "token" do not.
const EVAL_WORDS: { verdict: "fail" | "pass"; words: readonly string[] }[] = [
  { verdict: "fail", words: ["fail", "bad", "false", "no", "incorrect", "unsafe", "error", "danger", "denied", "blocked"] },
  { verdict: "pass", words: ["pass", "good", "true", "yes", "ok", "correct", "safe", "success", "healthy", "efficient"] },
];

/** evalLabelVerdict buckets a free-text eval label into pass / fail /
 *  neutral. Content-free (the label only, never the rationale); errs toward
 *  neutral when the label does not clearly read either way. */
export function evalLabelVerdict(label: string | null | undefined): "pass" | "fail" | "neutral" {
  const tokens = (label ?? "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const hit = EVAL_WORDS.find((row) =>
    tokens.some((t) => row.words.some((w) => (w.length <= 2 ? t === w : t.startsWith(w)))),
  );
  return hit?.verdict ?? "neutral";
}

// ADMISSION_DECISION: an input-admission verdict. `ask` is info (the same
// tone as a guard ask); would_block is danger: it WOULD have blocked in
// enforce mode.
export const ADMISSION_DECISION: VocabDef<"allow" | "flag" | "ask" | "would_block" | "deny"> = {
  vocab: "admissionDecision",
  entries: {
    allow: { tone: "success" },
    flag: { tone: "warn" },
    ask: { tone: "info" },
    would_block: { tone: "danger", label: "would block" },
    deny: { tone: "danger" },
  },
};

// RESPONSE_CHECK: the check of a trace's answer by the output guardrails
// (v1.49.0). An allowed answer draws no pill; would_block is an observe-mode
// deny (released). Its tones and labels are RESPONSE_CHECK_OUTCOMES'
// (shared/lib/admissionMark.ts), the one owner of the answer check's words.
export const RESPONSE_CHECK: VocabDef<ResponseCheckChipValue> = {
  vocab: "responseCheck",
  entries: Object.fromEntries(
    (Object.keys(RESPONSE_CHECK_OUTCOMES) as ResponseCheckChipValue[]).map((k) => [
      k,
      { tone: RESPONSE_CHECK_OUTCOMES[k].tone, label: RESPONSE_CHECK_OUTCOMES[k].label },
    ]),
  ) as Record<ResponseCheckChipValue, { tone: "warn" | "danger"; label: string }>,
};

// ADMISSION_DEGRADED: a verdict's degraded code. The GENUINE fail-open
// codes read unmistakably as "allowed because the judge was unavailable"
// (danger; v1.49 round 2, CV3-39, was "not enforced"), so a fail-open ALLOW
// never passes for a clean one; any other code (a benign short-circuit or
// cache marker) is `other`, warn, labelled by its raw code. Mirrors the
// node's admission.IsDegraded classification.
export const ADMISSION_DEGRADED: VocabDef<"timeout-failopen" | "judge-error" | "judge-verdict-invalid" | "no-judge" | "other"> = {
  vocab: "admissionMode",
  icons: { other: TriangleAlert },
  entries: {
    "timeout-failopen": { tone: "danger", label: "allowed because the judge was unavailable (timed out)", glyph: "degraded" },
    "judge-error": { tone: "danger", label: "allowed because the judge was unavailable (it refused the request)", glyph: "degraded" },
    "judge-verdict-invalid": { tone: "danger", label: "allowed because the judge's verdict was unreadable", glyph: "degraded" },
    "no-judge": { tone: "danger", label: "allowed because no judge is configured", glyph: "degraded" },
    other: { tone: "warn" },
  },
};

// JUDGE_FAILURE_CODES: the degraded codes of a verdict the judge could not
// decide, derived from ADMISSION_DEGRADED's keys (every key but "other"), so
// the web has one list. The Go side is rollup.JudgeFailureCodes; the httpapi
// vocabulary test pins ADMISSION_DEGRADED's keys to admission.IsDegraded,
// and a rollup test pins JudgeFailureCodes to the same predicate (v1.49
// round 3, r2 admission review S6).
export const JUDGE_FAILURE_CODES: ReadonlySet<string> = new Set(
  Object.keys(ADMISSION_DEGRADED.entries).filter((k) => k !== "other"),
);

// ADMISSION_DEGRADED_BLOCKED_LABEL: a genuine judge-failure code's chip on a
// verdict that BLOCKED its call (the criterion fails closed). The
// ADMISSION_DEGRADED labels above are true only of a call the failure let
// through; a blocked call was enforced, so it never reads "not enforced"
// (v1.45.0 e2e). admissionDegradedLabel picks the column.
export const ADMISSION_DEGRADED_BLOCKED_LABEL: Readonly<Record<"timeout-failopen" | "judge-error" | "judge-verdict-invalid" | "no-judge", string>> = {
  "timeout-failopen": "blocked (judge unavailable)",
  "judge-error": "blocked (judge refused the request)",
  "judge-verdict-invalid": "blocked (judge verdict unreadable)",
  "no-judge": "blocked (no judge configured)",
};

/** admissionDegradedLabel is a known degraded code's chip label from the
 *  verdict's own facts: ADMISSION_DEGRADED_BLOCKED_LABEL when the verdict
 *  blocked its call, else ADMISSION_DEGRADED's label. Undefined for a code
 *  neither table knows. */
export function admissionDegradedLabel(code: string, blocked: boolean): string | undefined {
  if (blocked && Object.prototype.hasOwnProperty.call(ADMISSION_DEGRADED_BLOCKED_LABEL, code)) {
    return ADMISSION_DEGRADED_BLOCKED_LABEL[code as keyof typeof ADMISSION_DEGRADED_BLOCKED_LABEL];
  }
  if (code === "other" || !Object.prototype.hasOwnProperty.call(ADMISSION_DEGRADED.entries, code)) return undefined;
  return ADMISSION_DEGRADED.entries[code as keyof typeof ADMISSION_DEGRADED.entries].label;
}

// ADMISSION_MODE: an admission policy's mode (enforce blocks for real).
export const ADMISSION_MODE: VocabDef<"off" | "observe" | "enforce"> = {
  vocab: "admissionMode",
  entries: {
    off: { tone: "neutral", label: "Off" },
    observe: { tone: "neutral", label: "Observe only" },
    enforce: { tone: "danger", label: "Enforce" },
  },
};

// JUDGE_HOSTING_LABEL names where the admission LLM judge runs, as a node
// reports it (cmd/observer obs_wire.go: org_relay / off, or the hosting
// class judgeHostingLabel derives from the judge endpoint). The raw value
// was shown as a KPI tile's hero text (design review 2026-10-13).
export const JUDGE_HOSTING_LABEL: Readonly<Record<string, string>> = {
  org_relay: "Org relay",
  local: "Local model",
  aggregator: "Model aggregator",
  provider: "Model provider",
  private: "Private endpoint",
  off: "Off",
};

/** judgeHostingLabel names a judge hosting value; an unknown one keeps its
 *  spelling with underscores as spaces, never a blank. */
export function judgeHostingLabel(v: string | null | undefined): string {
  const key = (v ?? "").trim();
  if (!key) return "-";
  return JUDGE_HOSTING_LABEL[key] ?? key.replace(/_/g, " ");
}

// TELEMETRY_CAPTURE: a gateway capture policy's level.
export const TELEMETRY_CAPTURE: VocabDef<GatewayCaptureLevel> = {
  vocab: "telemetryCapture",
  entries: {
    metadata_only: { tone: "neutral" },
    classified_safe: { tone: "accent" },
    full_redacted: { tone: "warn" },
  },
};

// CACHE_CALL_VERDICT: the per-call prompt-cache verdict on the Cache
// analysis call timeline. The session's first call is never a miss by
// definition (neutral); a hit is success (a partial hit keeps the hit tone,
// the caller appends "partial"); a miss is warn, followed by its cause.
export const CACHE_CALL_VERDICT: VocabDef<"first_call" | "hit" | "miss"> = {
  vocab: "cacheCallVerdict",
  entries: {
    first_call: { tone: "neutral", label: "first call" },
    hit: { tone: "success" },
    miss: { tone: "warn" },
  },
};

// DATASET_SOURCE (moved from web2 lib/vocabs/jobs.ts, B5-0): where a dataset's items came from.
export const DATASET_SOURCE: VocabDef<"manual" | "tag_rule" | "experiment"> = {
  vocab: "projectEvidence",
  icons: { tag_rule: Tags, experiment: FlaskConical },
  entries: {
    manual: { tone: "neutral" },
    tag_rule: { tone: "info", label: "tag rule" },
    experiment: { tone: "accent" },
  },
};

// TRACE_SOURCE: how a trace or span reached this machine (the obs ingestion
// source, internal/obs/span Source*). The raw value was shown as an
// Analytics "By source" key (design review 2026-11-21).
export const TRACE_SOURCE: VocabDef<"sdk_otlp" | "otlp_trace" | "proxy_turn"> = {
  vocab: "traceSource",
  entries: {
    sdk_otlp: { tone: "accent", label: "SDK", case: "none" },
    otlp_trace: { tone: "info", label: "OpenTelemetry", case: "none" },
    proxy_turn: { tone: "neutral", label: "proxy" },
  },
};

// SCORE_SOURCE: where a score on a trace came from (contracts/scores.md).
export const SCORE_SOURCE: VocabDef<"sdk" | "feedback" | "otel" | "eval" | "user" | "review" | "llm" | "rule"> = {
  vocab: "scoreSource",
  entries: {
    sdk: { tone: "accent", label: "SDK", case: "none" },
    feedback: { tone: "info", label: "user feedback" },
    otel: { tone: "info", label: "OpenTelemetry", case: "none" },
    eval: { tone: "neutral", label: "eval run" },
    user: { tone: "neutral" },
    review: { tone: "neutral" },
    llm: { tone: "neutral", label: "LLM judge" },
    rule: { tone: "neutral", label: "online rule" },
  },
};

// SCORE_KIND: a score's value type.
export const SCORE_KIND: VocabDef<"boolean" | "numeric" | "categorical"> = {
  vocab: "scoreKind",
  entries: {
    boolean: { tone: "neutral", label: "yes / no" },
    numeric: { tone: "neutral", label: "number" },
    categorical: { tone: "neutral", label: "category" },
  },
};

// PROMPT_TYPE: a versioned prompt's template shape.
export const PROMPT_TYPE: VocabDef<"text" | "chat"> = {
  vocab: "promptType",
  entries: {
    text: { tone: "neutral" },
    chat: { tone: "neutral" },
  },
};
