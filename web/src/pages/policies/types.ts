// Shared types + write helpers for the Policies module tabs (Overview lives in
// Policies.tsx; Guardrails + Test in this folder). The DTO shapes mirror the
// backend wire shapes 1:1 (internal/obs/httpapi/admission.go + egress_editor.go
// and the [observability.judge]/[.admission.budget] config blocks), so the
// editor round-trips without lossy remapping.

import { ApiError } from "@/lib/api";
import { ADMISSION_APPLY_PERSISTS, NO_ANSWER_TEXT, policyPostUrl, policyStatusText } from "./applyRule";

export { ADMISSION_OFF_TEXT, policyStatusText } from "./applyRule";
import { getRemoteCSRF, isRemoteView } from "@/lib/remote";

export type Decision = "allow" | "flag" | "ask" | "deny";
export type Severity = "info" | "warn" | "high" | "critical";
export type AdmissionMode = "off" | "observe" | "enforce";
export type EgressMode = "off" | "advise" | "enforce";
export type CriterionType = "valid_use_case" | "denied_topics" | "jailbreak" | "custom" | "pii" | "secrets";

// JUDGED_TYPES are the criterion types that call the LLM judge (and therefore
// need a `definition`). The rest are deterministic and run offline.
export const JUDGED_TYPES: CriterionType[] = ["valid_use_case", "custom"];
export function isJudged(t: CriterionType): boolean {
  return JUDGED_TYPES.includes(t);
}

// DETECTOR_TYPES are the deterministic detector types (AI gateway wave 1):
// pii matches personal data by category, secrets matches credentials by
// typed detector. Each carries `categories` (empty = every one) and an
// `action`. The lists mirror internal/scrub (PIICategories, SecretTypes),
// held equal by policyfam/admission TestEditorVocabMirrorsDetectorLists.
export const DETECTOR_TYPES: CriterionType[] = ["pii", "secrets"];
export function isDetector(t: CriterionType): boolean {
  return DETECTOR_TYPES.includes(t);
}
// W2-EXTDET appends mrn (medical record numbers) and date_of_service (M40).
export const PII_CATEGORIES = ["card", "iban", "ssn", "aadhaar", "phone", "email", "nino", "pan", "npi", "dea", "mrn", "date_of_service"] as const;
export const SECRET_TYPES = [
  "github_pat",
  "bearer_token",
  "api_key_prefixed",
  "api_key_named",
  "aws_access_key",
  "private_key_block",
  "json_secret_value",
  "env_secret_value",
  "secret_assignment",
  "api_key_assignment",
  "export_secret",
  "connection_string_password",
  "github_pat_fine",
  "gcp_api_key",
  "superbased_gateway_key",
  "slack_token",
  "jwt",
  "aws_secret_key",
] as const;

// A detector's action: "" or deny leaves the text and applies the decision;
// mask and redact rewrite each match (pair them with decision allow or flag).
// This machine's policy may use mask and redact; an org-published one may
// not until the gateway applies them.
export type DetectorAction = "" | "deny" | "mask" | "redact";
export const DETECTOR_ACTIONS: DetectorAction[] = ["", "deny", "mask", "redact"];

// The jailbreak heuristics table: "" (v1, the default) or v2.
export type AdmissionHeuristics = "" | "v1" | "v2";

export type AdmissionCriterion = {
  id: string;
  type: CriterionType;
  name: string;
  definition: string;
  topics: string[];
  decision: Decision;
  severity: Severity;
  /** categories narrow a pii or secrets criterion (empty = every one). */
  categories?: string[];
  /** action of a pii or secrets criterion. */
  action?: DetectorAction;
  /** fail_mode: what the criterion does when its check cannot decide
   *  ("" = the policy's strict). */
  fail_mode?: CriterionFailMode;
  /** timeout_ms: the criterion's own check deadline (0 = engine default). */
  timeout_ms?: number;
};

// A criterion's fail mode when its check cannot decide; "" = the policy's
// strict (AI gateway wave 1, L-209 ruling 5).
export type CriterionFailMode = "" | "open" | "closed";
export const CRITERION_FAIL_MODES: CriterionFailMode[] = ["", "open", "closed"];

/** AdmissionSelector is a policy's applies_to (on this machine a key is an
 *  app lane id); every list optional, all empty = every request. */
export type AdmissionSelector = {
  services?: string[];
  keys?: string[];
  models?: string[];
  tags?: string[];
};

// --- The node output policy ([observability.admission.output], lane
// W2-GUARD-WIRE): criteria checked on a model's output on a local app lane
// (/up/<id>) before it is released to the app. The wire shape is the org
// family's admission.output body (policyfam/admission OutputBodyV1); this
// machine carries no schema. Every list is a table of rows. ---

export type OutputCriterionType = "denied_topics" | "pii" | "secrets" | "custom" | "tool_names" | "dangerous_actions";
export const OUTPUT_CRITERION_TYPES: OutputCriterionType[] = ["denied_topics", "pii", "secrets", "custom", "tool_names", "dangerous_actions"];

/** OUTPUT_TYPE_NEEDS says what each output criterion type needs (one row
 *  per type). */
export const OUTPUT_TYPE_NEEDS: Readonly<Record<OutputCriterionType, { definition?: boolean; topics?: boolean; tools?: boolean; toolCallsOnly?: boolean; detector?: boolean }>> = {
  denied_topics: { topics: true },
  pii: { detector: true },
  secrets: { detector: true },
  custom: { definition: true },
  tool_names: { tools: true, toolCallsOnly: true },
  dangerous_actions: { toolCallsOnly: true },
};

export type OutputTarget = "" | "text" | "tool_calls" | "both";
export const OUTPUT_TARGETS: OutputTarget[] = ["", "text", "tool_calls", "both"];

/** OutputHold is the hold-back mode; "" is part_complete. */
export type OutputHold = "" | "pass" | "hold_chars" | "part_complete" | "buffer_all";
export const OUTPUT_HOLDS: OutputHold[] = ["", "pass", "hold_chars", "part_complete", "buffer_all"];

export type OutputCriterion = {
  id: string;
  type: OutputCriterionType;
  name?: string;
  definition?: string;
  topics?: string[];
  categories?: string[];
  action?: DetectorAction;
  target?: OutputTarget;
  tools?: string[];
  decision: Decision;
  severity?: Severity;
  fail_mode?: CriterionFailMode;
  timeout_ms?: number;
};

/** NodeOutputPolicy is the node output policy in its wire shape. mode ""
 *  is observe (a block never written). */
export type NodeOutputPolicy = {
  mode: "" | AdmissionMode;
  strict?: boolean;
  applies_to?: AdmissionSelector;
  criteria?: OutputCriterion[];
  hold?: OutputHold;
  hold_chars?: number;
  check_timeout_ms?: number;
  order?: string[];
  chain?: boolean;
};

/** outputPolicyNotes are the client-side checks the daemon's lint also
 *  makes, shown while editing (the daemon stays the real gate). */
export function outputPolicyNotes(p: NodeOutputPolicy): string[] {
  const notes: string[] = [];
  const hold = p.hold ?? "";
  if (hold === "hold_chars" && !(p.hold_chars && p.hold_chars >= 1)) notes.push("Hold N characters needs N of at least 1.");
  if (hold !== "hold_chars" && p.hold_chars) notes.push("N applies only to Hold N characters.");
  if ((p.check_timeout_ms ?? 0) > 30000) notes.push("The check deadline is at most 30000 ms.");
  const ids = new Set((p.criteria ?? []).map((c) => c.id));
  const seen = new Set<string>();
  for (const id of p.order ?? []) {
    if (!ids.has(id)) notes.push(`Order names ${id}, which is not a criterion.`);
    if (seen.has(id)) notes.push(`Order names ${id} twice.`);
    seen.add(id);
  }
  return notes;
}

/** newOutputCriterionId returns an id unique within the output policy. */
export function newOutputCriterionId(existing: OutputCriterion[]): string {
  let n = existing.length + 1;
  const ids = new Set(existing.map((c) => c.id));
  while (ids.has(`output-${n}`)) n += 1;
  return `output-${n}`;
}

export type AdmissionPrefilter = {
  allow: string[];
  deny: string[];
  max_message_bytes: number;
};

export type AdmissionPolicy = {
  mode: AdmissionMode;
  strict: boolean;
  scope: "last_user" | "conversation";
  secret_remote_judge: "" | Decision;
  prefilter: AdmissionPrefilter;
  criteria: AdmissionCriterion[];
  /** heuristics: the jailbreak table version ("" = v1). */
  heuristics?: AdmissionHeuristics;
  /** normalize: also check normalized (decoded, folded) text. */
  normalize?: boolean;
  /** scan_tool_results: also check tool-result content. */
  scan_tool_results?: boolean;
  /** applies_to: absent = every request. */
  applies_to?: AdmissionSelector;
  /** output: this machine's output policy; absent on a daemon without one
   *  (and on a POST that leaves it untouched). */
  output?: NodeOutputPolicy;
};

export type AdmissionPolicyGet = {
  enabled: boolean;
  mode: string;
  policy_hash?: string;
  policy: AdmissionPolicy;
};

// --- Egress (Routing tab + the Overview mode toggle) ---
export type EgressShape = "anthropic" | "openai";
export type EgressTarget = { id: string; url: string; shape: EgressShape };

export type EgressWhen = {
  verdict_at_least: string;
  criterion: string;
  severity_at_least: string;
  content_class: string;
  model_glob: string;
  provider: string;
  user: string;
  user_cohort: string;
  // A pointer on the wire: null = unset, 0 = a real "any burn" threshold.
  budget_band_at_least: number | null;
  min_prompt_tokens: number;
};
export type EgressAction = {
  route_to_upstream: string;
  route_to_model: string;
  set_effort: string;
  deny: boolean;
  no_route: boolean;
};
export type EgressRule = {
  name: string;
  when: EgressWhen;
  action: EgressAction;
  on_unavailable: string; // fail_open | deny
  reason: string;
  reason_code: string;
};
export type EgressPolicy = {
  mode: EgressMode;
  cooldown_seconds: number;
  targets: EgressTarget[];
  rules: EgressRule[];
  cohorts: Record<string, string>;
};
export type EgressPolicyGet = {
  enabled: boolean;
  mode: string;
  policy_hash?: string;
  policy: EgressPolicy;
};

// The closed reason-code vocabulary: the one shared copy, which
// internal/policyfam/egress/reasoncodes_mirror_test.go holds to the Go owner
// (FRONT-02). "" = let the engine derive it from the action + fail-posture.
export { EGRESS_REASON_CODES } from "@shared/lib/egressReasonCodes";

// The action "kind" - exactly one primary is set on the wire; the UI edits a
// single kind + operand and materializes the one-hot EgressAction on submit.
export type EgressActionKind = "route_to_upstream" | "route_to_model" | "set_effort" | "deny" | "no_route";
export function egressActionKind(a: EgressAction): EgressActionKind {
  if (a.deny) return "deny";
  if (a.no_route) return "no_route";
  if (a.route_to_model) return "route_to_model";
  if (a.set_effort) return "set_effort";
  return "route_to_upstream";
}
export function emptyEgressWhen(): EgressWhen {
  return {
    verdict_at_least: "",
    criterion: "",
    severity_at_least: "",
    content_class: "",
    model_glob: "",
    provider: "",
    user: "",
    user_cohort: "",
    budget_band_at_least: null,
    min_prompt_tokens: 0,
  };
}

// --- POST /policy response (shared by admission + egress editors) ---
export type LintIssue = {
  criterion_id?: string;
  rule_name?: string;
  message: string;
  fatal: boolean;
  /** policy: "output" for a finding about the output policy. */
  policy?: string;
};
export type PolicyApplyResponse = {
  applied: boolean;
  persisted: boolean;
  persist_error?: string;
  policy_hash?: string;
  error?: string;
  issues: LintIssue[];
  /** output_applied: a posted output policy is live. */
  output_applied?: boolean;
};

// --- Admission verdict (POST /admission/test) ---
export type Verdict = {
  allowed: boolean;
  decision: Decision;
  severity: Severity;
  criterion?: string;
  reason?: string;
  mode: string;
  judge_used: boolean;
  // A CODE, not a flag (admission pipeline.go Degraded*): a genuine fail-open
  // ("timeout-failopen", "judge-error", "judge-verdict-invalid", "no-judge") or the deterministic layer
  // that decided ("prefiltered", "secret-gate", "budget-gate", ...).
  degraded?: string;
  enforce_decision: Decision;
  latency_ms: number;
};

// --- Judge + budget (edited via PUT /api/config/section/observability) ---
export type JudgeConfig = {
  Model: string;
  BaseURL: string;
  APIKeyEnv: string;
  TimeoutMS: number;
  MaxTokens: number;
  NumCtx: number;
};
export type BudgetConfig = {
  Enabled: boolean;
  PerUser5hUSD: number;
  PerUserWeeklyUSD: number;
  PerUserMonthlyUSD: number;
  UserHeader: string;
};
export type ObservabilityConfig = {
  Enabled: boolean;
  Judge: JudgeConfig;
  Admission: { Enabled?: boolean; Mode?: string; Budget: BudgetConfig; Judge: JudgeConfig };
};
export type ConfigResponse = { config: { Observability: ObservabilityConfig } };

// judgeHosting derives the same hosting bucket the backend derives from a
// judge base_url, so the editor can show a live badge as the operator types a
// URL (loopback → local/no-key; openrouter → aggregator; a known provider
// host → provider; anything else non-empty → private).
export function judgeHosting(baseURL: string): "local" | "aggregator" | "provider" | "private" | "none" {
  const u = baseURL.trim().toLowerCase();
  if (u === "") return "none";
  if (u.includes("127.0.0.1") || u.includes("localhost") || u.includes("::1") || u.includes("0.0.0.0")) return "local";
  if (u.includes("openrouter.ai")) return "aggregator";
  if (u.includes("api.openai.com") || u.includes("anthropic.com") || u.includes("googleapis.com") || u.includes("generativelanguage")) return "provider";
  return "private";
}

// postPolicy POSTs an admission/egress policy DTO and returns the parsed body
// on BOTH 200 and 422. The lint-reject path is a 422 whose body carries the
// `issues` array, so this must NOT throw on 422 - it reads the body itself
// instead of going through fetchJSON (which throws on any non-2xx and
// truncates the body to 200 chars). It mirrors fetchJSON's remote-CSRF header
// so a paired remote device can still author policy. A genuine 5xx / unparsable
// body throws.
export async function postPolicy(
  path: string,
  dto: unknown,
  persist: boolean,
): Promise<{ status: number; data: PolicyApplyResponse }> {
  const url = policyPostUrl(path, persist);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (isRemoteView()) {
    const csrf = getRemoteCSRF();
    if (csrf) headers["X-Remote-CSRF"] = csrf;
  }
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(dto) });
  const text = await res.text();
  if (!text) return { status: res.status, data: { applied: false, persisted: false, issues: [] } };
  let data: PolicyApplyResponse;
  try {
    data = JSON.parse(text) as PolicyApplyResponse;
  } catch {
    // A plain-text answer (404 "admission not enabled") is an API error the
    // caller words through policyErrorText, never shown raw.
    throw new ApiError(res.status, path, text);
  }
  return { status: res.status, data };
}

/** policyErrorText words a thrown policy request error for a toast or a
 *  callout, by its HTTP status; anything without one is a daemon that did
 *  not answer. */
export function policyErrorText(e: unknown): string {
  if (e instanceof ApiError) return policyStatusText(e.status);
  return NO_ANSWER_TEXT;
}

/** applyAdmissionPolicy applies an admission policy live AND saves it to
 *  config (UI review U-27: a live-only apply was silently lost on the next
 *  daemon restart). The front door and the proxy share one admission service
 *  under `observer start`, so no restart is needed for the policy itself. */
export function applyAdmissionPolicy(dto: AdmissionPolicy): Promise<{ status: number; data: PolicyApplyResponse }> {
  return postPolicy("/api/obs/admission/policy", dto, ADMISSION_APPLY_PERSISTS);
}

// Guard / admission decision and severity tones live in ONE place,
// @shared/lib/guardCatalog (decisionTone / severityTone); the glyphs in
// @shared/lib/vocabIcons. Render them with @shared/lib/vocabPill.

// A stable-ish id for a freshly-added criterion. The engine only requires
// uniqueness within the policy; this is human-readable and collision-safe
// enough for hand-authoring (the operator can rename it).
export function newCriterionId(existing: AdmissionCriterion[]): string {
  let n = existing.length + 1;
  const ids = new Set(existing.map((c) => c.id));
  while (ids.has(`criterion-${n}`)) n += 1;
  return `criterion-${n}`;
}
