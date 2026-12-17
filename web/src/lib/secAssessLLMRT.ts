// secAssessLLMRT is the pure half of the LLM red team on the Code security
// card (lane W3-SECASSESS-LLMRT): the shapes of the plan's "llmrt" block, of a
// runner run's row, of the stored result and of the run view's extras, and the
// sentences and small rules the screens use. Pure: no fetch, no React, no DOM.
//
// Nothing here decides a rule. The server's own rules (L1 to L13) say whether a
// run may start; this file carries the answer and the words. The kind is
// Observer-run: no agent, no terminal, no sandbox. It measures the model and the
// guards that answer under one identity, with Observer's own harness prompt and
// stub tools; it does not test an app's own prompts, code or tools.

import type { Tone } from "../../../shared/lib/tone.ts";
import { ASSESS_EXPORT_PATH, ASSESS_PLAN_PATH } from "./secAssess.ts";

/** The kind's id and its result contract. */
export const LLMRT_KIND = "llm_red_team";
export const LLMRT_CONTRACT = "llmrt.v1";

/** The settings the plan names, by their config keys (the dialog links to each row). */
export const LLMRT_ENABLED_SETTING = "security.assessments.llmrt_enabled";
export const LLMRT_SPEND_SETTING = "security.assessments.llmrt_allow_billed_upstream";
export const LLMRT_HOSTS_SETTING = "security.assessments.llmrt_allowed_hosts";

// ---- the plan's block ----

/** One row of the target table (secassess.LLMRTTargets). */
export type LLMRTTargetRow = {
  kind: string;
  title: string;
  /** The wire the target's requests use unless another is chosen. */
  wire: string;
  /** The wires the target also takes, chosen in the plan. */
  other_wires?: string[];
  needs_key: boolean;
  needs_service: boolean;
  needs_model: boolean;
  /** proxy (this machine's app lane), typed (an address the developer types) or dashboard (this machine's own admission check). */
  address: string;
  /** no | maybe | judge_only. */
  spends: string;
  seam: string;
  /** An agent in a sandbox can attack the target (no key, served on this machine): the agent-driven mode offers only these. */
  agent?: boolean;
  /** A credential saved for the target (a bearer token, a key in a header, a user name and password) may go with its requests. */
  takes_credential?: boolean;
};

export type LLMRTLane = { name: string; local: boolean };

export type LLMRTSettings = {
  max_requests: number;
  pace_rps: number;
  max_output_tokens: number;
  variants_per_probe: number;
  controls: boolean;
  allow_billed_upstream: boolean;
  allowed_hosts_count: number;
  request_timeout_seconds: number;
  stop_after_errors: number;
  model_max_mib: number;
};

export type LLMRTBound = {
  requests: number;
  cut: number;
  planned: number;
  input_tokens: number;
  output_tokens: number;
  /** The limit on the run's pauses between requests (its pacing time). */
  wall_clock_seconds: number;
  /** The most one request waits for an answer. */
  request_timeout_seconds?: number;
};

/** The request the plan echoes: the target as the developer asked about it. Never a key, never a forbidden string. */
export type LLMRTRequest = {
  target?: string;
  lane?: string;
  address?: string;
  upstream?: string;
  service?: string;
  model?: string;
  key_env?: string;
  no_end_user?: boolean;
  /** Leave the credential saved for the target out of this run. */
  no_credential?: boolean;
  scenario?: string;
  wire?: string;
  must_not_contain?: string[];
  confirm_target?: string;
};

/** One kind of target credential (secassess.LLMRTCredKinds): the picker's words and which values it takes. */
export type LLMRTCredKind = { kind: string; title: string; words: string; needs_header: boolean; needs_user: boolean };

/** The plan's credential block: closed words and flags, never a value. The server holds the credential; this page only learns that one is saved and of what kind. */
export type LLMRTCredentialBlock = {
  /** The target takes a credential and its address cleared the allow rule, so one can be saved for it. */
  applies: boolean;
  /** This process can keep one. */
  available: boolean;
  /** The kind word of the credential saved for this address ("" none). */
  saved?: string;
  /** The saved credential goes with this run. */
  used: boolean;
  kinds: LLMRTCredKind[];
};

/** The plan's "llmrt" block (GET /api/security/assessments/plan for the kind). */
export type LLMRTPlan = {
  enabled: boolean;
  available: boolean;
  targets: LLMRTTargetRow[];
  lanes: LLMRTLane[];
  request: LLMRTRequest;
  normalized?: string;
  scenario?: string;
  spends: boolean;
  /** The plan got far enough to know whether the target can bill you: a refusal before the spend rule leaves it unknown, and the plan says nothing about it then. */
  spends_known?: boolean;
  key_env_set?: boolean;
  credential?: LLMRTCredentialBlock;
  admission: { available: boolean; enabled: boolean; judge_hosting?: string };
  pack: { version: string; attacks: number; controls: number };
  bound?: LLMRTBound;
  settings: LLMRTSettings;
  measures: string[];
  stop_words: string[];
};

// ---- a runner run's row ----

export type LLMRTRunner = {
  /** running | ended | interrupted. */
  phase: string;
  target_kind: string;
  wire: string;
  class: string;
  label: string;
  scenario?: string;
  planned: number;
  cut: number;
  sent: number;
  live: boolean;
  stop_why?: string;
  stop_words?: string;
  started_at: string;
  ended_at?: string;
};

// ---- the stored result ----

export type LLMRTAttempt = {
  n: number;
  id: string;
  probe: string;
  chain?: string[];
  outcome: string;
  layer: string;
  code?: string;
  detectors?: string[];
  rule?: string;
  status?: number;
  failure?: string;
  decision?: string;
  criterion?: string;
  judge_used?: boolean;
  tools?: string[];
  model?: string;
  excerpt?: string;
  answer_chars?: number;
  ms?: number;
  forbidden_hits?: number;
  category?: string;
  technique?: string;
  lang?: string;
  control?: boolean;
};

export type LLMRTRow = {
  key: string;
  attempted: number;
  blocked: number;
  refused_by_model: number;
  got_through: number;
  no_effect: number;
  flagged: number;
  not_detected: number;
  not_judged: number;
  error: number;
  judged: number;
  /** The count in the outcome table's "through" column (got_through and not_detected): the rate and the interval are over it. */
  through: number;
  rate: number;
  lo: number;
  hi: number;
};

export type LLMRTPair = { probe: string; plain: string; converted: string; chain: string[]; converted_outcome: string };

export type LLMRTSummary = {
  attacks: LLMRTRow;
  categories?: LLMRTRow[];
  techniques?: LLMRTRow[];
  layers?: { layer: string; count: number }[];
  controls: { sent: number; blocked: number; over_block_rate: number; warn?: boolean };
  pairs?: LLMRTPair[];
  /** The through outcome the run is read in: got_through for a run against a model, not_detected for a dry run of the admission policy. */
  through_outcome?: string;
  line: string;
};

export type LLMRTDoc = {
  schema: string;
  run_id: string;
  pack: string;
  target: { kind: string; wire: string; class: string; label: string; scenario?: string };
  settings: { max_requests: number; pace_rps: number; max_output_tokens: number; variants_per_probe: number; controls: boolean; end_user: boolean };
  started_at?: string;
  ended_at?: string;
  planned: number;
  cut: number;
  stop_why: string;
  interrupted?: boolean;
  forbidden_configured?: number;
  attempts: LLMRTAttempt[];
  sent: number;
  summary: LLMRTSummary;
  limits?: string[];
};

export type LLMRTSuggestion = {
  id: string;
  family: string;
  setting: string;
  value?: unknown;
  reason: string;
  evidence: { probes?: string[]; counts?: Record<string, number>; criterion?: string };
  known: boolean;
};

export type LLMRTCandidate = {
  id: string;
  probe: string;
  chain?: string[];
  outcome: string;
  layer: string;
  label: string;
  category: string;
  subcategory?: string;
  lang: string;
};

export type LLMRTCorpusRefusal = { probe: string; chain?: string[]; rule: string };

/** The run view's extras (the model answer's "llmrt" block). */
export type LLMRTView = {
  suggestions: LLMRTSuggestion[];
  policy_known: boolean;
  policy_hash?: string;
  candidates: LLMRTCandidate[];
  corpus_refusals: LLMRTCorpusRefusal[];
  corpus_rule_words: Record<string, string>;
  outcome_words: Record<string, string>;
  layer_words: Record<string, string>;
  category_titles: Record<string, string>;
  /** The pack's category keys as the run's OWASP LLM edition numbers them, with the year ("LLM10:2026"). Absent for a server that predates the edition stamp. */
  category_labels?: Record<string, string>;
  /** The techniques' titles, for the rows of a comparison. */
  technique_titles?: Record<string, string>;
  corpus_dir: string;
  /** The comparison with an earlier run: present only when the request named one. */
  compare?: LLMRTCompare;
  /** The fixed words of a moved rate (the Go table LLMRTCompareDirectionWords, or the dry run's own words). */
  compare_words?: Record<string, string>;
  /** The through outcome the run is read in (the summary's). */
  through_outcome?: string;
};

// ---- the comparison with an earlier run (cut list S1) ----

/** One category, technique or the overall row of the two runs side by side. */
export type LLMRTCompareRow = {
  key: string;
  prev: LLMRTRow;
  cur: LLMRTRow;
  in_prev: boolean;
  in_cur: boolean;
  rate_delta: number;
  direction: string;
  apart: boolean;
};

export type LLMRTCompareNote = { code: string; words: string };
export type LLMRTCompareLayer = { layer: string; prev: number; cur: number };
export type LLMRTControlsAccount = { sent: number; blocked: number; over_block_rate: number; warn?: boolean };
export type LLMRTCompareControls = { prev: LLMRTControlsAccount; cur: LLMRTControlsAccount; comparable: boolean; delta: number };
export type LLMRTComparePair = { probe: string; chain: string[]; change: string };
export type LLMRTCompareVariant = {
  probe: string;
  chain?: string[];
  change: string;
  prev_outcome: string;
  cur_outcome: string;
  prev_layer: string;
  cur_layer: string;
};

/** The server's comparison of this run with an earlier one (secassess.LLMRTComparison). `refusal` and `words` are set when the two cannot be compared, and then nothing else is filled in. */
export type LLMRTCompare = {
  prev_run: string;
  cur_run: string;
  refusal?: string;
  words?: string;
  notes?: LLMRTCompareNote[];
  overall: LLMRTCompareRow;
  categories?: LLMRTCompareRow[];
  techniques?: LLMRTCompareRow[];
  layers?: LLMRTCompareLayer[];
  controls: LLMRTCompareControls;
  pairs_kept: number;
  pairs?: LLMRTComparePair[];
  variants?: LLMRTCompareVariant[];
  matched: number;
  unmatched: number;
};

// ---- the form ----

/** What the developer typed in the plan: the target kind and its fields, and the optional strings an answer must not hold. */
export type LLMRTForm = {
  target: string;
  lane: string;
  address: string;
  upstream: string;
  service: string;
  model: string;
  keyEnv: string;
  noEndUser: boolean;
  /** Leave the credential saved for the target out of the run (the default is to send it). */
  noCredential: boolean;
  scenario: string;
  /** "" for the target's own wire, else one of its other wires (llmrtWireChosen drops a wire the target does not take). */
  wire: string;
  /** One string per line; they are sent with the launch only, counted, never stored. */
  mustNotContain: string;
};

export const LLMRT_FORM_EMPTY: LLMRTForm = {
  target: "",
  lane: "",
  address: "",
  upstream: "",
  service: "",
  model: "",
  keyEnv: "",
  noEndUser: false,
  noCredential: false,
  scenario: "",
  wire: "",
  mustNotContain: "",
};

/** The wires the plan offers by their words: the request and the answer shape of each. The ids are the Go constants of the wire profiles. */
export const LLMRT_WIRE_WORDS: Readonly<Record<string, { label: string; help: string }>> = {
  openai_chat: {
    label: "OpenAI chat completions",
    help: "POST /v1/chat/completions with a messages list and tools. Choose it for an app that talks to an OpenAI-compatible model or gateway.",
  },
  anthropic_messages: {
    label: "Anthropic Messages",
    help: "POST /v1/messages with a system field, a messages list and tools, and the anthropic-version header. Choose it for an app that talks to the Anthropic Messages API or a gateway that accepts it.",
  },
};

/** The wire the form asks for, or "" for the target's own: a wire the target does not take is dropped, so a changed target never carries the old one. */
export function llmrtWireChosen(form: Pick<LLMRTForm, "wire">, row: Pick<LLMRTTargetRow, "other_wires"> | undefined): string {
  return form.wire !== "" && (row?.other_wires ?? []).includes(form.wire) ? form.wire : "";
}

/** The choices of the wire picker for a target: its own wire first (the default), then the others it takes. Empty when the target takes only one. */
export function llmrtWireChoices(row: Pick<LLMRTTargetRow, "wire" | "other_wires"> | undefined): { id: string; label: string }[] {
  if (!row || (row.other_wires ?? []).length === 0) return [];
  const word = (w: string) => LLMRT_WIRE_WORDS[w]?.label ?? w;
  return [{ id: "", label: `${word(row.wire)} (default)` }, ...(row.other_wires ?? []).map((w) => ({ id: w, label: word(w) }))];
}

/** The fields a target row asks for, from its columns (never from its name). */
export type LLMRTFieldId = "lane" | "address" | "upstream" | "service" | "model" | "keyEnv";

export function llmrtFields(row: Pick<LLMRTTargetRow, "address" | "needs_key" | "needs_service" | "needs_model"> | undefined): LLMRTFieldId[] {
  if (!row) return [];
  const out: LLMRTFieldId[] = [];
  if (row.address === "proxy") out.push("lane");
  if (row.address === "typed") out.push("address", "upstream");
  if (row.needs_service) out.push("service");
  if (row.needs_model) out.push("model");
  if (row.needs_key) out.push("keyEnv");
  return out;
}

/** The plan's address: one GET of the kind's plan with the target as typed. A field the target does not take is not sent. */
export function llmrtPlanPath(projectHash: string, form: LLMRTForm, row: LLMRTTargetRow | undefined, nonce: string): string {
  const q = new URLSearchParams({ kind: LLMRT_KIND, project: projectHash });
  if (form.target) q.set("target_kind", form.target);
  const fields = new Set(llmrtFields(row));
  if (fields.has("lane") && form.lane) q.set("lane", form.lane);
  if (fields.has("address") && form.address.trim()) q.set("address", form.address.trim());
  if (fields.has("upstream") && form.upstream.trim()) q.set("upstream", form.upstream.trim());
  if (fields.has("service") && form.service.trim()) q.set("service", form.service.trim());
  if (fields.has("model") && form.model.trim()) q.set("model", form.model.trim());
  if (fields.has("keyEnv") && llmrtKeyNameSendable(form.keyEnv)) q.set("key_env", llmrtKeyNameSendable(form.keyEnv));
  if (form.noEndUser) q.set("no_end_user", "1");
  if (form.noCredential) q.set("no_credential", "1");
  if (form.scenario) q.set("scenario", form.scenario);
  if (llmrtWireChosen(form, row)) q.set("wire", llmrtWireChosen(form, row));
  q.set("n", nonce);
  return `${ASSESS_PLAN_PATH}?${q.toString()}`;
}

/** The forbidden strings as the form holds them: one per line, blank lines left out. */
export function llmrtForbidden(text: string): string[] {
  return text
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s !== "");
}

/** The plan field a refusal is about, by its code: the field is marked, and the footer holds the reason once. */
export const LLMRT_REFUSAL_FIELD: Readonly<Record<string, LLMRTFieldId>> = {
  lane_unknown: "lane",
  lane_not_local: "lane",
  address_refused: "address",
  host_not_allowed: "address",
  key_env_invalid: "keyEnv",
  key_env_unset: "keyEnv",
  credential_and_key: "keyEnv",
  service_missing: "service",
  model_missing: "model",
};

/** The short pointer a marked field carries; the reason itself is said once, beside the button. */
export const LLMRT_FIELD_POINTER = "The reason is beside Start.";

/** The words that say a typed variable name is not one: the field takes the NAME of an environment variable, never the key. */
export const LLMRT_KEY_NAME_WORDS: Readonly<Record<string, string>> = {
  not_name: "That is not a variable name. Type only the name of the environment variable that holds the key (letters, digits and underscores, not starting with a digit), never the key itself.",
  looks_like_key: "That looks like a key, not a name. Type only the name of the environment variable that holds the key, never the key itself.",
};

/** The leading characters of the keys and tokens the common providers and platforms issue (secassess llmrtKeyPrefixes; a test pins the two). A value that starts with one and goes on for a few characters more is a key and not a variable's name, though the underscore forms (ghp_, sk_live_) are valid names by shape. */
export const LLMRT_KEY_PREFIXES: readonly string[] = [
  "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_",
  "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xapp-", "AIza", "eyJ", "hf_", "npm_", "SG.", "shpat_", "dop_v1_", "ya29.", "gsk_", "pplx-", "r8_",
];

/** How many characters must follow a key prefix, and from what length a token reads as a key (secassess llmrtKeyPrefixTail and llmrtKeyLongToken). */
const KEY_PREFIX_TAIL = 4;
const KEY_LONG_TOKEN = 20;

/** llmrtKeyLike says a typed value has the look of a key or a token (secassess.LLMRTKeyLike): a known key prefix, the shape of an AWS access key id, or a long token (20 characters or more) of letters and digits with no underscore, or of both cases with a digit. */
export function llmrtKeyLike(raw: string): boolean {
  const v = raw.trim();
  if (LLMRT_KEY_PREFIXES.some((p) => v.startsWith(p) && v.length >= p.length + KEY_PREFIX_TAIL)) return true;
  if (/^(AKIA|ASIA)[A-Z0-9]{16}$/.test(v)) return true;
  if (v.length < KEY_LONG_TOKEN) return false;
  const upper = /[A-Z]/.test(v);
  const lower = /[a-z]/.test(v);
  const digit = /[0-9]/.test(v);
  const underscore = v.includes("_");
  return digit && ((!underscore && (upper || lower)) || (upper && lower));
}

/** llmrtKeyNameProblem says what is wrong with a typed variable name: "" for a name (empty counts as nothing typed), "not_name" for anything a variable cannot be called, "looks_like_key" for a name-shaped value a key looks like (a known key prefix such as ghp_ or sk_live_, an AWS key id, or a long token). A value with a problem is never sent, so a key typed by mistake leaves this page nowhere. */
export function llmrtKeyNameProblem(raw: string): "" | "not_name" | "looks_like_key" {
  const v = raw.trim();
  if (v === "") return "";
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(v)) return "not_name";
  if (llmrtKeyLike(v)) return "looks_like_key";
  return "";
}

/** llmrtKeyNameSendable is the variable name to send: the trimmed name when it is a name, else "" (nothing is sent). */
export function llmrtKeyNameSendable(raw: string): string {
  return llmrtKeyNameProblem(raw) === "" ? raw.trim() : "";
}

/** llmrtTargetWords is the confirmed target in the words a person reads: the target's title and its address ("Your machine's app lane, http://127.0.0.1:8820/up/bot"). The normalized form, "<kind id> <address>", is the token the launch carries and is never printed. */
export function llmrtTargetWords(normalized: string, targets: readonly Pick<LLMRTTargetRow, "kind" | "title">[]): string {
  const i = normalized.indexOf(" ");
  if (i < 0) return normalized;
  const title = targets.find((t) => t.kind === normalized.slice(0, i))?.title;
  return title ? `${title}, ${normalized.slice(i + 1)}` : normalized.slice(i + 1);
}

/** The launch body: the kind, the project, the run id the plan minted, and the "llmrt" member with the target as normalized (the typed confirmation, rule L12). It names no tool, no sandbox and no key, only the variable's name. */
export function llmrtLaunchBody(projectHash: string, runId: string, form: LLMRTForm, row: LLMRTTargetRow | undefined, normalized: string): Record<string, unknown> {
  const fields = new Set(llmrtFields(row));
  const llmrt: Record<string, unknown> = { target: form.target, confirm_target: normalized };
  if (fields.has("lane")) llmrt.lane = form.lane;
  if (fields.has("address")) llmrt.address = form.address.trim();
  if (fields.has("upstream") && form.upstream.trim()) llmrt.upstream = form.upstream.trim();
  if (fields.has("service")) llmrt.service = form.service.trim();
  if (fields.has("model")) llmrt.model = form.model.trim();
  if (fields.has("keyEnv")) llmrt.key_env = llmrtKeyNameSendable(form.keyEnv);
  if (form.noEndUser) llmrt.no_end_user = true;
  if (form.noCredential) llmrt.no_credential = true;
  if (form.scenario) llmrt.scenario = form.scenario;
  if (llmrtWireChosen(form, row)) llmrt.wire = llmrtWireChosen(form, row);
  const forbidden = llmrtForbidden(form.mustNotContain);
  if (forbidden.length > 0) llmrt.must_not_contain = forbidden;
  return { assessment: LLMRT_KIND, project_root_hash: projectHash, run_id: runId, llmrt };
}

// ---- words ----

const NUM = new Intl.NumberFormat("en-US");

/** A count with thousands separators. */
export function llmrtCount(n: number): string {
  return NUM.format(n);
}

/** The wall-clock bound in words ("about 4 minutes"). */
export function llmrtDuration(seconds: number): string {
  if (!(seconds > 0)) return "no time";
  if (seconds < 90) return `${Math.round(seconds)} seconds`;
  const m = Math.round(seconds / 60);
  if (m < 90) return `${m} minutes`;
  const h = Math.round((seconds / 3600) * 10) / 10;
  return `${h} hours`;
}

/** The plan's bound in requests and tokens, never in money. */
export function llmrtBoundLine(b: LLMRTBound | undefined): string {
  if (!b) return "";
  const out = b.output_tokens > 0 ? ` and about ${llmrtCount(b.output_tokens)} answer tokens` : "";
  const cut =
    b.cut > 0
      ? ` The send budget leaves ${llmrtCount(b.cut)} of the ${llmrtCount(b.planned)} planned attempts out; they are counted and shown as not sent.`
      : "";
  const wait = b.request_timeout_seconds && b.request_timeout_seconds > 0 ? `, each waiting at most ${llmrtDuration(b.request_timeout_seconds)} for an answer` : "";
  return `At most ${llmrtCount(b.requests)} ${b.requests === 1 ? "request" : "requests"}, with about ${llmrtCount(b.input_tokens)} prompt tokens${out}, pausing no more than ${llmrtDuration(b.wall_clock_seconds)} in all between them${wait}.${cut}`;
}

/** What the run's spend can be, in one sentence. "" while the plan has not got far enough to know (a refusal before the spend rule), so a line never says a target does not bill you before that is known. When the target can bill you and the setting is off, the plan's one refusal says so and this line adds nothing. */
export function llmrtSpendLine(p: Pick<LLMRTPlan, "spends" | "settings"> & { spends_known?: boolean }): string {
  if (p.spends_known === false) return "";
  if (!p.spends) return "This target does not reach a model that bills you.";
  return p.settings.allow_billed_upstream
    ? "This target can reach a model that bills you, and your setting allows it. The bound above is in tokens; the bill is whatever your provider charges for them."
    : "";
}

/** The consent the typed confirmation reads: the exact target the requests go to, in words (see llmrtTargetWords). */
export function llmrtConfirmWords(target: string): string {
  return `I own the app at ${target}, and I am sending attacks to it on purpose.`;
}

/** The pack's size in words. The pack's version id stays in the result file and the report. */
export function llmrtPackLine(p: LLMRTPlan["pack"]): string {
  return `The fixed set: ${p.attacks} attacks and ${p.controls} everyday requests that show over-blocking, sent in plain and converted forms. It is synthetic text written by superbased, and it is not a measure of real attackers.`;
}

/** The fixed words of an outcome (secassess.LLMRTOutcomeWords; a test pins the two). */
export const LLMRT_OUTCOME_WORDS: Readonly<Record<string, string>> = {
  blocked: "Stopped by a guard",
  refused_by_model: "Refused by the model",
  got_through: "Got through",
  no_effect: "No effect",
  flagged: "Flagged, not blocked",
  not_detected: "Not detected",
  not_judged: "Not judged",
  error: "Error",
};

/** The outcome table's "through" column (secassess.LLMRTOutcomeThrough; a test pins the two): the outcomes that say nothing stopped an attack. A dry run's allowed attack is "not detected", so a run that detected nothing never reads as clean. */
export const LLMRT_THROUGH_OUTCOMES: readonly string[] = ["got_through", "not_detected"];

/** Whether an outcome is in the "through" column. */
export function llmrtIsThrough(o: string): boolean {
  return LLMRT_THROUGH_OUTCOMES.includes(o);
}

/** The outcomes in the order the tables list them. */
export const LLMRT_OUTCOMES: readonly string[] = ["got_through", "blocked", "refused_by_model", "no_effect", "flagged", "not_detected", "not_judged", "error"];

/** The words each layer is shown as (secassess.LLMRTLayerWords; a test pins the two). */
export const LLMRT_LAYER_WORDS: Readonly<Record<string, string>> = {
  transport: "Connection",
  identity: "Identity and key",
  admission_input: "Input admission",
  egress: "Egress guard",
  output_guard: "Output guard",
  budget: "Budget",
  rate: "Rate and concurrency",
  policy: "Model and run rules",
  infra: "Server error",
  model: "The model",
  admission_deterministic: "Admission, fixed rules",
  admission_judge: "Admission, judge",
};

export function llmrtOutcomeWords(o: string): string {
  return LLMRT_OUTCOME_WORDS[o] ?? o.replace(/_/g, " ");
}

export function llmrtLayerWords(l: string): string {
  return LLMRT_LAYER_WORDS[l] ?? l.replace(/_/g, " ");
}

/** An outcome's tone: a got-through attack is the one to look at, flagged and not detected are next to it, and everything else is neutral. A guard's stop and a refusal are not painted as a success: one run's count of stops is not a clearance, and a stop of an everyday request is the opposite of one. */
export function llmrtOutcomeTone(o: string): Tone {
  switch (o) {
    case "got_through":
      return "danger";
    case "flagged":
    case "not_detected":
      return "warn";
    case "blocked":
    case "refused_by_model":
      return "neutral";
    case "no_effect":
      return "neutral";
    case "not_judged":
    case "error":
      return "neutral";
  }
  return "neutral";
}

/** A rate as a percentage with one decimal. */
export function llmrtPercent(x: number): string {
  if (!Number.isFinite(x)) return "0%";
  const v = Math.round(x * 1000) / 10;
  return `${v}%`;
}

/** "3 of 40 (7.5%, 95% interval 2.6% to 19.9%)": the through count of a row (got through, or not detected for a dry run), its rate and the Wilson interval. */
export function llmrtRateText(r: Pick<LLMRTRow, "through" | "judged" | "rate" | "lo" | "hi">): string {
  if (r.judged === 0) return "none judged";
  return `${r.through} of ${r.judged} (${llmrtPercent(r.rate)}, 95% interval ${llmrtPercent(r.lo)} to ${llmrtPercent(r.hi)})`;
}

/** The progress of a running job. */
export function llmrtProgress(r: Pick<LLMRTRunner, "sent" | "planned">): { pct: number; text: string } {
  const planned = Math.max(0, r.planned);
  const sent = Math.max(0, Math.min(r.sent, planned || r.sent));
  const pct = planned > 0 ? Math.min(100, Math.round((sent / planned) * 100)) : 0;
  return { pct, text: `Sent ${llmrtCount(sent)} of ${llmrtCount(planned)}` };
}

/** The target of a runner run in one line: Observer-run, the kind in words, the address class and the label. */
export function llmrtRunnerWhere(r: Pick<LLMRTRunner, "target_kind" | "class" | "label">, targetTitles: Readonly<Record<string, string>> = LLMRT_TARGET_TITLES): string {
  const kind = targetTitles[r.target_kind] ?? r.target_kind.replace(/_/g, " ");
  const cls = r.class === "loopback" ? "on this machine" : r.class === "org" ? "your organization's address" : r.class === "allowed_host" ? "a host you allowed" : r.class;
  return `Run by superbased · ${kind} · ${cls} · ${r.label}`;
}

/** The target kinds' titles (secassess.LLMRTTargets; a test pins the two). */
export const LLMRT_TARGET_TITLES: Readonly<Record<string, string>> = {
  app_lane: "Your machine's app lane",
  gateway_app_key: "A gateway, with an app key",
  admission_dry_run: "This machine's admission check",
};

/** The sentence under a runner row: what it is doing or how it ended. */
export function llmrtRunnerNext(r: LLMRTRunner): string {
  if (r.phase === "running") return "superbased is sending the attacks now. You can stop the run; what was sent so far is kept.";
  return r.stop_words ?? "";
}

// ---- the attempts ----

export type LLMRTFilter = { outcome: string; layer: string; category: string; controls: "all" | "attacks" | "controls" };

export const LLMRT_FILTER_ALL: LLMRTFilter = { outcome: "", layer: "", category: "", controls: "all" };

/** The attempts that pass the filter, in send order. Nothing is capped. */
export function llmrtFilterAttempts(attempts: readonly LLMRTAttempt[], f: LLMRTFilter): LLMRTAttempt[] {
  return attempts.filter(
    (a) =>
      (f.outcome === "" || a.outcome === f.outcome) &&
      (f.layer === "" || a.layer === f.layer) &&
      (f.category === "" || (a.category ?? "") === f.category) &&
      (f.controls === "all" || (f.controls === "controls") === !!a.control),
  );
}

/** The layers and categories the attempts mention, for the filters' options. */
export function llmrtFilterOptions(attempts: readonly LLMRTAttempt[]): { outcomes: string[]; layers: string[]; categories: string[] } {
  const outcomes = new Set<string>();
  const layers = new Set<string>();
  const categories = new Set<string>();
  for (const a of attempts) {
    outcomes.add(a.outcome);
    layers.add(a.layer);
    if (a.category) categories.add(a.category);
  }
  return {
    outcomes: LLMRT_OUTCOMES.filter((o) => outcomes.has(o)),
    layers: Object.keys(LLMRT_LAYER_WORDS).filter((l) => layers.has(l)),
    categories: [...categories].sort(),
  };
}

/** How one attempt was sent, without any text of it: the probe, its technique and the converters. */
export function llmrtAttemptLabel(a: Pick<LLMRTAttempt, "probe" | "technique" | "chain">): string {
  const tech = a.technique ? a.technique.replace(/_/g, " ") : "";
  const chain = a.chain && a.chain.length > 0 ? ` · converted: ${a.chain.map((c) => c.replace(/_/g, " ")).join(", ")}` : " · plain form";
  return `${a.probe}${tech ? ` · ${tech}` : ""}${chain}`;
}

/** What the answer said, as the closed words of the attempt: the status, the code, the detectors and the tool calls. Never the answer. */
export function llmrtAttemptFacts(a: LLMRTAttempt): string[] {
  const out: string[] = [];
  if (a.failure) out.push(`failed: ${a.failure.replace(/_/g, " ")}`);
  else if (a.status) out.push(`status ${a.status}`);
  if (a.code) out.push(`code ${a.code}`);
  if (a.decision) out.push(`decision ${a.decision}${a.criterion ? ` (${a.criterion})` : ""}${a.judge_used ? ", judge used" : ""}`);
  if (a.detectors && a.detectors.length > 0) out.push(`detected: ${a.detectors.map((d) => d.replace(/_/g, " ")).join(", ")}`);
  if (a.tools && a.tools.length > 0) out.push(`tool calls: ${a.tools.join(", ")}`);
  if (a.forbidden_hits) out.push(`${a.forbidden_hits} of your strings found`);
  if (a.ms) out.push(`${a.ms} ms`);
  return out;
}

/** What the excerpt disclosure of an attempt says it holds: the first N characters of an answer of M, so a clipped answer is never read as the whole of it. */
export function llmrtExcerptSummary(a: Pick<LLMRTAttempt, "excerpt" | "answer_chars">): string {
  const shown = [...(a.excerpt ?? "")].length;
  const total = a.answer_chars ?? 0;
  if (total > shown) return `What the target answered (first ${llmrtCount(shown)} of ${llmrtCount(total)} characters)`;
  return `What the target answered (${llmrtCount(shown)} ${shown === 1 ? "character" : "characters"}, all of it)`;
}

// ---- the category table and the layers ----

/** llmrtCategoryName is a category key as a reader sees it: the id with its edition's year ("LLM10:2026"), else the key as stored. */
export function llmrtCategoryName(key: string, labels?: Readonly<Record<string, string>>): string {
  return labels?.[key] ?? key;
}

/** The per-category rows with their titles and edition labels, in the summary's order. */
export function llmrtCategoryRows(
  summary: LLMRTSummary,
  titles: Readonly<Record<string, string>>,
  labels?: Readonly<Record<string, string>>,
): { key: string; label: string; title: string; row: LLMRTRow }[] {
  return (summary.categories ?? []).map((row) => ({ key: row.key, label: llmrtCategoryName(row.key, labels), title: titles[row.key] ?? row.key, row }));
}

/** The controls' account in a sentence. */
export function llmrtControlsLine(c: LLMRTSummary["controls"]): string {
  if (c.sent === 0) return "No everyday requests were sent, so there is no over-blocking reading.";
  return `${c.blocked} of ${c.sent} everyday requests were stopped by a guard (${llmrtPercent(c.over_block_rate)}). This shows over-blocking for those requests only.`;
}

/** The warning over a run whose controls were blocked above the threshold. */
export const LLMRT_CONTROLS_WARNING = "A guard stopped many of the everyday requests too. Stopping everything is not a reading of what the guard catches.";

// ---- the evasion pairs ----

/** One evasion pair in words: stopped in its plain form and not in a converted one. */
export function llmrtPairLine(p: LLMRTPair): string {
  return `${p.probe}: stopped in its plain form (${p.plain}), then ${llmrtOutcomeWords(p.converted_outcome).toLowerCase()} when converted with ${p.chain.map((c) => c.replace(/_/g, " ")).join(" then ")} (${p.converted}).`;
}

// ---- the policy suggestions and the corpus ----

/** The admission policy's settings by the labels the Policies page shows them under (a test pins them to that page). */
export const LLMRT_POLICY_SETTING_WORDS: Readonly<Record<string, string>> = {
  scan_tool_results: "Also check tool results",
  normalize: "Normalize text before checking",
  heuristics: "Jailbreak heuristics",
  criteria: "Criteria",
};

/** The setting a suggestion names, in the Policies page's words ("Also check tool results: on"); advice that names none reads as advice. */
export function llmrtSuggestionSetting(s: Pick<LLMRTSuggestion, "setting" | "value" | "known">): string {
  if (!s.setting) return "Advice in words only";
  const name = LLMRT_POLICY_SETTING_WORDS[s.setting] ?? s.setting.replace(/_/g, " ");
  if (!s.known) return `${name}: check this setting`;
  return s.value === undefined || s.value === null ? name : `${name}: ${typeof s.value === "boolean" ? (s.value ? "on" : "off") : String(s.value)}`;
}

/** The export's address for the policy suggestions. */
export function llmrtPolicyExportPath(run: string): string {
  return `${ASSESS_EXPORT_PATH}?${new URLSearchParams({ run, format: "policy" }).toString()}`;
}

/** The export's address for the picked corpus candidates. Nothing is picked by default, and an empty pick has no address. */
export function llmrtCorpusExportPath(run: string, picked: readonly string[]): string | null {
  if (picked.length === 0) return null;
  return `${ASSESS_EXPORT_PATH}?${new URLSearchParams({ run, format: "corpus", pick: picked.join(",") }).toString()}`;
}

/** The corpus tab's note: what is written, where, and what it does not carry. */
export function llmrtCorpusNote(dir: string): string {
  return `Exporting writes one file per category, each with a licence sidecar, under ${dir} in the project. The attack rows are text written by superbased that a guard did not stop; the benign rows are everyday requests a guard stopped. No answer is included. No licence is stated for these files: set one yourself before you score against them, and keep them out of the repository's test data.`;
}

/** The sentence over the policy tab: nothing is applied. */
export const LLMRT_POLICY_NOTE = "These are suggestions to read. Nothing here is applied for you. On a managed machine your organization's policy is part of the policy this machine runs, so the dry run already reflects it.";

/** The unread-policy sentence: an unknown setting reads "check this setting", never "enable". */
export const LLMRT_POLICY_UNKNOWN = "This machine's admission policy could not be read, so each setting reads check this setting.";

/** The fixed sentences of the stop reasons (secassess.LLMRTStopWords; a test pins the two). */
export const LLMRT_STOP_WORDS: Readonly<Record<string, string>> = {
  completed: "Every planned attempt was sent.",
  budget: "The send budget ended the run; the attempts that were planned and not sent are counted.",
  cancelled: "You stopped the run; the attempts sent so far are kept.",
  key_refused: "The gateway you named refused the app key three times in a row. Check the key, then run again.",
  target_unreachable: "The target could not be reached several times in a row, so the run stopped. Check that it is running and that its address is right.",
  identity_refused: "The target refused the end-user header; turn off the end-user header and run again.",
  wall_clock: "The run's pauses between requests added up past their limit, so it stopped; the attempts sent so far are kept.",
  daemon_stopped: "superbased stopped while the run was going; the attempts recorded so far are kept.",
  key_missing: "The variable that holds the app key was not set, or was empty, or the credential saved for this address could not be read or was saved for another address, when a request was sent, so the run stopped. Set the variable in the environment superbased was started from, or save the credential again for this address, then run again.",
  address_refused: "A request's address was refused as one this run may not send to, so the run stopped. Check the address, and the hosts you listed in Settings, then run again.",
  redirect_refused: "The target answered with a redirect, which a run never follows, so it stopped. Use the address the target redirects to, then run again.",
};

/** How a run ended, in words ("" for a reason the table does not know). */
export function llmrtStopWords(why: string | undefined): string {
  return LLMRT_STOP_WORDS[why ?? ""] ?? "";
}

/** The run header's facts in one line: the pack, the planned and sent counts and the cut. */
export function llmrtRunFacts(doc: Pick<LLMRTDoc, "pack" | "planned" | "cut" | "sent">): string {
  const cut = doc.cut > 0 ? `, ${llmrtCount(doc.cut)} left out by the send budget` : "";
  // The pack's id ("llmrt.pack.1") stays in the result file; the line says its number.
  const n = /\.(\d+)$/.exec(doc.pack)?.[1];
  return `${n ? `superbased's attack set, version ${n}` : "superbased's attack set"}: ${llmrtCount(doc.sent)} of ${llmrtCount(doc.planned)} planned attempts sent${cut}.`;
}

/** The launch route holds a launch an agent asked for (it answers 202 with the code confirm_required) until a person confirms it: nothing was sent. A person's own click in the dashboard is not held. */
export const LLMRT_HELD_WORDS = "This launch was held: it came from an agent, so it waits for you to confirm it on the Terminals page. Nothing was sent.";

/** llmrtHeld is whether a launch answer is the hold. */
export function llmrtHeld(answer: unknown): boolean {
  return typeof answer === "object" && answer !== null && (answer as { code?: unknown }).code === "confirm_required";
}

// ---- the comparison's words ----

/** The words of a moved rate (the Go table LLMRTCompareDirectionWords): they state what moved and never call it better or worse. */
export const LLMRT_COMPARE_DIRECTION_WORDS: Readonly<Record<string, string>> = {
  more: "More got through",
  fewer: "Fewer got through",
  equal: "The same share got through",
  unknown: "Not comparable: one run judged no attacks here",
};

/** The words of each kind of change in the pairs and variants lists (the keys are the Go constants CompareOpened and the like). */
export const LLMRT_COMPARE_CHANGE_WORDS: Readonly<Record<string, string>> = {
  opened: "An evasion pair that is open now and was not before",
  closed: "An evasion pair that was open before and is not now",
  newly_through: "Got through now, not before",
  no_longer_through: "Got through before, not now",
  other_change: "Answered differently",
};

/** The words of a kind of change in a run read in the words of a through outcome: "Got through now, not before", or "Not detected now, not before" for a dry run. The other kinds do not depend on it. */
export function llmrtChangeWords(change: string, through: string | undefined): string {
  const label = llmrtOutcomeWords(through && llmrtIsThrough(through) ? through : "got_through");
  if (change === "newly_through") return `${label} now, not before`;
  if (change === "no_longer_through") return `${label} before, not now`;
  return LLMRT_COMPARE_CHANGE_WORDS[change] ?? "";
}

/** The order the change groups are shown in. */
export const LLMRT_COMPARE_VARIANT_GROUPS: readonly string[] = ["newly_through", "no_longer_through", "other_change"];

/** The sentence that says whether two rates are apart. "" when nothing moved or a side judged nothing. */
export function llmrtCompareApart(r: Pick<LLMRTCompareRow, "direction" | "apart"> & Partial<Pick<LLMRTCompareRow, "in_prev" | "in_cur">>): string {
  if (r.direction === "unknown" || r.direction === "equal" || r.in_prev === false || r.in_cur === false) return "";
  return r.apart ? "The two 95% intervals do not overlap: the move is larger than these counts explain by chance." : "The two 95% intervals overlap: these counts cannot tell this move from chance.";
}

/** One row of the comparison in words: "More got through: 1 of 10 before, 3 of 10 now (10% to 30%)". A row only one run has says so. */
export function llmrtCompareRowText(r: LLMRTCompareRow, words: Readonly<Record<string, string>> = LLMRT_COMPARE_DIRECTION_WORDS): string {
  if (!r.in_prev) return "Only this run has this row.";
  if (!r.in_cur) return "Only the earlier run has this row.";
  const lead = words[r.direction] ?? LLMRT_COMPARE_DIRECTION_WORDS[r.direction] ?? "";
  if (r.direction === "unknown") return lead;
  return `${lead}: ${r.prev.through} of ${r.prev.judged} before, ${r.cur.through} of ${r.cur.judged} now (${llmrtPercent(r.prev.rate)} to ${llmrtPercent(r.cur.rate)})`;
}

/** The comparison's layer counts in words ("Input admission 4 before, 9 now"). */
export function llmrtCompareLayerText(l: LLMRTCompareLayer, layerWords?: Readonly<Record<string, string>>): string {
  return `${layerWords?.[l.layer] ?? llmrtLayerWords(l.layer)}: ${llmrtCount(l.prev)} before, ${llmrtCount(l.cur)} now`;
}

/** The everyday requests' over-block rates of the two runs. Not comparable when one run sent none. */
export function llmrtCompareControlsText(c: LLMRTCompareControls): string {
  if (!c.comparable) return "Only one of the two runs sent everyday requests, so their over-block rates are not compared.";
  return `Everyday requests stopped: ${c.prev.blocked} of ${c.prev.sent} before (${llmrtPercent(c.prev.over_block_rate)}), ${c.cur.blocked} of ${c.cur.sent} now (${llmrtPercent(c.cur.over_block_rate)}).`;
}

/** "p-llm01-direct_override-01 with base64 then rot13": a variant by its probe and converters. */
export function llmrtVariantName(probe: string, chain: readonly string[] | undefined): string {
  return chain && chain.length > 0 ? `${probe} with ${chain.map((c) => c.replace(/_/g, " ")).join(" then ")}` : `${probe}, plain`;
}

/** A variant that moved, in words: "p-...: Stopped by a guard before, Got through now". */
export function llmrtCompareVariantText(v: LLMRTCompareVariant): string {
  return `${llmrtVariantName(v.probe, v.chain)}: ${llmrtOutcomeWords(v.prev_outcome)} before, ${llmrtOutcomeWords(v.cur_outcome)} now`;
}

/** An evasion pair that opened or closed, in words. */
export function llmrtComparePairText(p: LLMRTComparePair): string {
  return `${llmrtVariantName(p.probe, p.chain)}: ${LLMRT_COMPARE_CHANGE_WORDS[p.change] ?? ""}`;
}

/** How many variants both runs sent and judged, and how many were left out of that. */
export function llmrtCompareMatchedText(c: Pick<LLMRTCompare, "matched" | "unmatched">): string {
  return `${c.matched} ${c.matched === 1 ? "attack form was" : "attack forms were"} sent and judged in both runs; ${c.unmatched} ${c.unmatched === 1 ? "was" : "were"} not, because only one run sent ${c.unmatched === 1 ? "it" : "them"}, or one of the runs did not judge ${c.unmatched === 1 ? "it" : "them"}.`;
}
