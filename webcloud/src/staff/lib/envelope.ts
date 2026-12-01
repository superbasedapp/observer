// The availability envelope's staff inputs (plan 06 18.3.5; the signed body
// is internal/platformcontract/availability.go). Staff write one input per
// (section, key) through PUT /staff/api/availability/{section}/{key}; the
// server stores the value as an opaque JSON object (staffauth
// ValidateAvailabilityInput) and keeps the reason and author on the row. The
// envelope composer (M6.3) turns each row into one body row, adding the
// row's reason and author. These models build and check the value the
// composer will read, with the body's own rules (platformcontract Validate),
// so a staff member cannot store an input that the signer would refuse.
//
// Key conventions (this console's; the composer reads the same):
//   components     key = the catalog component id
//   release_flags  key = the release flag id
//   org_controls   key = the org's UUID, or PLATFORM_KEY for the
//                  platform-wide row. The value carries "org" (the org id,
//                  or "*") so the composer never infers it from the key: the
//                  stored key may not be "*" (the key CHECK).
//   assistant      key = PLATFORM_KEY, the one platform-wide row: the free
//                  setup assistant's settings (provider, model, harness,
//                  effort, caps) and its kill switch (enabled false). Every
//                  field is optional; an absent field keeps each host's
//                  [platform.assistant] config value. It never carries a
//                  credential: each provider's key is a file on each host,
//                  and the model is priced from the product's price list
//                  by the composer and by every host.
// Pure: no fetch, no React.

export type Section = "components" | "org_controls" | "release_flags" | "assistant";

export const SECTIONS: readonly Section[] = ["org_controls", "components", "release_flags", "assistant"];

/** PLATFORM_KEY is the org_controls key of the platform-wide row. */
export const PLATFORM_KEY = "platform";
/** ALL_ORGS is platformcontract.AllOrgs. */
export const ALL_ORGS = "*";

/** KEY_RE is the availability_inputs.key CHECK. */
export const KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// ---- reach (components, release_flags) ------------------------------------

export type Reach = "off" | "named" | "cohort" | "stage-default" | "except";
export const REACHES: readonly Reach[] = ["stage-default", "off", "named", "cohort", "except"];

export interface ReachValue {
  reach: Reach;
  orgs?: string[];
  cohort?: string;
}

/** reachRules mirrors platformcontract's reach table: what each reach must
 *  and must not carry. "except" is the stage default minus the listed orgs
 *  (the per-org deny list of a component on by default), components only. */
const reachRules: { reach: Reach; needOrgs: boolean; needCohort: boolean; componentsOnly: boolean }[] = [
  { reach: "off", needOrgs: false, needCohort: false, componentsOnly: false },
  { reach: "named", needOrgs: true, needCohort: false, componentsOnly: false },
  { reach: "cohort", needOrgs: false, needCohort: true, componentsOnly: false },
  { reach: "stage-default", needOrgs: false, needCohort: false, componentsOnly: false },
  { reach: "except", needOrgs: true, needCohort: false, componentsOnly: true },
];

/** reachNeedsOrgs reports whether a reach carries an org list. */
export function reachNeedsOrgs(r: Reach): boolean {
  return reachRules.some((x) => x.reach === r && x.needOrgs);
}

export interface ReachDraft {
  reach: Reach;
  /** orgsText is the named orgs, one per line or comma separated. */
  orgsText: string;
  cohort: string;
}

export function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
}

/** buildReach turns a draft into the stored value and the errors the body's
 *  rules would raise (empty when it is valid); section is the input's
 *  section (a release flag may not carry a components-only reach). */
export function buildReach(d: ReachDraft, section: Section = "components"): { value: ReachValue; errors: string[] } {
  const rule = reachRules.find((r) => r.reach === d.reach);
  if (!rule) return { value: { reach: d.reach }, errors: [`unknown reach "${d.reach}"`] };
  const orgs = splitList(d.orgsText);
  const cohort = d.cohort.trim();
  const errors: string[] = [];
  const value: ReachValue = { reach: d.reach };
  if (rule.componentsOnly && section !== "components") errors.push(`The ${d.reach} reach is for components only.`);
  if (rule.needOrgs) {
    if (orgs.length === 0) errors.push(d.reach === "except" ? "Except reach needs at least one org id." : "Named reach needs at least one org id.");
    errors.push(...orgListErrors(orgs));
    value.orgs = orgs;
  }
  if (rule.needCohort) {
    if (cohort === "") errors.push("Cohort reach needs a cohort name.");
    value.cohort = cohort;
  }
  return { value, errors };
}

function orgListErrors(orgs: string[]): string[] {
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const o of orgs) {
    if (!UUID_RE.test(o)) errors.push(`"${o}" is not an org id (a UUID).`);
    if (seen.has(o)) errors.push(`"${o}" is listed twice.`);
    seen.add(o);
  }
  return errors;
}

/** unknownOrgWarnings names the org ids of a named or except draft that are
 *  not in the org registry (known; null when the registry could not be
 *  read). A warning, not an error: a typo in an except list silently leaves
 *  the intended org on, and one in a named list leaves it off. */
export function unknownOrgWarnings(d: ReachDraft, known: ReadonlySet<string> | null): string[] {
  if (!known || !reachNeedsOrgs(d.reach)) return [];
  const unknown = splitList(d.orgsText).filter((o) => UUID_RE.test(o) && !known.has(o));
  if (unknown.length === 0) return [];
  const what = d.reach === "except" ? "this list turns nothing off for it" : "this list turns nothing on for it";
  return unknown.map((o) => `"${o}" is not an org in the registry: ${what}. Check the id.`);
}

/** reachDraftFrom reads a stored value back into a draft (unknown shapes fall
 *  back to the stage default). */
export function reachDraftFrom(value: unknown): ReachDraft {
  const v = (value ?? {}) as Partial<ReachValue>;
  const reach = REACHES.includes(v.reach as Reach) ? (v.reach as Reach) : "stage-default";
  return { reach, orgsText: (v.orgs ?? []).join("\n"), cohort: v.cohort ?? "" };
}

/** describeReach is one line for a list row. */
export function describeReach(value: unknown): string {
  const v = (value ?? {}) as Partial<ReachValue>;
  switch (v.reach) {
    case "off":
      return "Off everywhere";
    case "named":
      return `Only ${v.orgs?.length ?? 0} named org${v.orgs?.length === 1 ? "" : "s"}`;
    case "cohort":
      return `Cohort ${v.cohort ?? "?"}`;
    case "stage-default":
      return "Stage default";
    case "except":
      return `Stage default, off for ${v.orgs?.length ?? 0} org${v.orgs?.length === 1 ? "" : "s"}`;
    default:
      return "Unrecognized value";
  }
}

// ---- org_controls ----------------------------------------------------------

export type IngestMode = "pause" | "throttle";
export type InferenceState = "on" | "paused" | "off";
export const INFERENCE_STATES: readonly InferenceState[] = ["on", "paused", "off"];

export interface InferenceControl {
  route?: string;
  admission: InferenceState;
  dispatch: InferenceState;
}

export interface OrgControlValue {
  org: string;
  ingest?: { mode: IngestMode; rate_per_minute?: number };
  inference?: InferenceControl[];
}

export interface InferenceDraft {
  route: string;
  admission: InferenceState;
  dispatch: InferenceState;
}

export interface OrgControlDraft {
  /** key is the org id, or PLATFORM_KEY. */
  key: string;
  ingest: "none" | IngestMode;
  rateText: string;
  inference: InferenceDraft[];
}

/** orgForKey is the body's org for a stored key. */
export function orgForKey(key: string): string {
  return key === PLATFORM_KEY ? ALL_ORGS : key;
}

/** buildOrgControl turns a draft into the stored value and the errors the
 *  body's org_controls rules would raise: the key is an org id or the
 *  platform row; the row carries a control; ingest is never platform-wide;
 *  throttle has a positive whole rate and pause none; at most one inference
 *  row per route. */
export function buildOrgControl(d: OrgControlDraft): { value: OrgControlValue; errors: string[] } {
  const errors: string[] = [];
  const key = d.key.trim();
  const platform = key === PLATFORM_KEY;
  if (!platform && !UUID_RE.test(key)) errors.push("The org must be an org id (a UUID), or the platform-wide row.");
  const value: OrgControlValue = { org: orgForKey(key) };
  if (d.ingest !== "none") {
    if (platform) errors.push("Ingest can only be paused or throttled per org, never platform-wide.");
    if (d.ingest === "throttle") {
      const rate = Number(d.rateText.trim());
      if (!Number.isInteger(rate) || rate <= 0) errors.push("A throttle needs a whole rate per minute above zero.");
      value.ingest = { mode: "throttle", rate_per_minute: rate };
    } else {
      value.ingest = { mode: "pause" };
    }
  }
  const routes = new Set<string>();
  const inference: InferenceControl[] = [];
  for (const row of d.inference) {
    const route = row.route.trim();
    if (routes.has(route)) errors.push(route === "" ? "Two rows cover every route." : `Route "${route}" has two rows.`);
    routes.add(route);
    if (route !== "" && !KEY_RE.test(route)) errors.push(`Route "${route}" has characters a route id never has.`);
    if (!INFERENCE_STATES.includes(row.admission) || !INFERENCE_STATES.includes(row.dispatch)) {
      errors.push("Admission and dispatch are each on, paused or off.");
    }
    const c: InferenceControl = { admission: row.admission, dispatch: row.dispatch };
    if (route !== "") c.route = route;
    inference.push(c);
  }
  if (inference.length > 0) value.inference = inference;
  if (!value.ingest && inference.length === 0) errors.push("The row carries no control: add an ingest or an inference control, or remove the row.");
  return { value, errors };
}

/** orgControlDraftFrom reads a stored row back into a draft. */
export function orgControlDraftFrom(key: string, value: unknown): OrgControlDraft {
  const v = (value ?? {}) as Partial<OrgControlValue>;
  const ingest = v.ingest?.mode === "pause" || v.ingest?.mode === "throttle" ? v.ingest.mode : "none";
  return {
    key,
    ingest,
    rateText: v.ingest?.rate_per_minute ? String(v.ingest.rate_per_minute) : "",
    inference: (v.inference ?? []).map((r) => ({
      route: r.route ?? "",
      admission: INFERENCE_STATES.includes(r.admission) ? r.admission : "on",
      dispatch: INFERENCE_STATES.includes(r.dispatch) ? r.dispatch : "on",
    })),
  };
}

/** emptyOrgControlDraft is a new row's draft. */
export function emptyOrgControlDraft(key: string): OrgControlDraft {
  return { key, ingest: "none", rateText: "", inference: [] };
}

/** describeOrgControl is the row's controls in plain lines. */
export function describeOrgControl(value: unknown): string[] {
  const v = (value ?? {}) as Partial<OrgControlValue>;
  const out: string[] = [];
  if (v.ingest?.mode === "pause") out.push("Ingest paused");
  if (v.ingest?.mode === "throttle") out.push(`Ingest throttled to ${v.ingest.rate_per_minute ?? "?"} pushes a minute`);
  for (const r of v.inference ?? []) {
    out.push(`Inference ${r.route ? `route ${r.route}` : "(every route)"}: admission ${r.admission}, dispatch ${r.dispatch}`);
  }
  return out.length > 0 ? out : ["No control"];
}

export type ControlTone = "danger" | "warn" | "info" | "neutral";

/** orgControlTone is how severe a row is: anything off is danger, paused is
 *  warn, a throttle alone is info. */
export function orgControlTone(value: unknown): ControlTone {
  const v = (value ?? {}) as Partial<OrgControlValue>;
  const states = (v.inference ?? []).flatMap((r) => [r.admission, r.dispatch]);
  if (states.includes("off")) return "danger";
  if (v.ingest?.mode === "pause" || states.includes("paused")) return "warn";
  if (v.ingest?.mode === "throttle") return "info";
  return "neutral";
}

// ---- assistant (wave 4, W4-ASSIST-B; staff model and harness control) ----

/** ASSISTANT_EFFORTS mirrors platformcontract.AssistantEfforts. */
export const ASSISTANT_EFFORTS = ["low", "medium", "high", "xhigh", "max"] as const;
/** The defaults of ruling R-FB-4 (platformassistant.Defaults): what a blank
 *  field keeps unless a host's config says otherwise. */
export const ASSISTANT_DEFAULTS = {
  provider: "anthropic",
  model: "claude-haiku-5-5",
  effort: "high",
  harness: "pi",
  questions_per_month: 20,
  org_daily_usd: 0.5,
  global_daily_usd: 20,
  turns_in_flight: 1,
  max_output_tokens: 4096,
  max_rounds: 8,
} as const;

/** AssistantPrice is what the worst case needs of a model's price entry. */
export interface AssistantPrice {
  inPerMTok: number;
  outPerMTok: number;
  cacheWritePerMTok: number;
  promptBound: number;
}

/** The default model's price entry: the worst case is checked with it when
 *  the row names no model (each host keeps its config model, the default
 *  unless a host set its own). */
const DEFAULT_PRICE: AssistantPrice = { inPerMTok: 0.1, outPerMTok: 0.5, cacheWritePerMTok: 0.125, promptBound: 100000 };

/** worstCaseUSD mirrors platformassistant.EstimateUSD: rounds+1 calls, each
 *  at the prompt bound (the dearer of input and a cache write) plus the whole
 *  output cap, at the chosen model's prices. */
export function worstCaseUSD(rounds: number, maxOutputTokens: number, price: AssistantPrice = DEFAULT_PRICE): number {
  const inPrice = Math.max(price.inPerMTok, price.cacheWritePerMTok);
  return ((rounds + 1) * (price.promptBound * inPrice + maxOutputTokens * price.outPerMTok)) / 1_000_000;
}

/** The staff BFF read GET /staff/api/assistant (staffassistant.go): the
 *  provider presets, the harness menu and the price list, each marked by
 *  every pooled host's newest fresh report. The console keeps no copy of
 *  any of them. */
export interface AssistantProviderView {
  id: string;
  kind: string;
  label: string;
  base_url: string;
  usable_hosts: number;
  reasons: Record<string, string>;
  /** warning is shown when staff choose the provider; it never blocks a
   *  save (the server's words: for a provider other than Anthropic, the
   *  company and location the member-facing disclosure names, operator
   *  ruling 2026-12-01). */
  warning?: string;
}
export interface AssistantHarnessView {
  id: string;
  label: string;
  usable_hosts: number;
  provider_kinds: string[];
  efforts: string[];
  /** providers are the presets the harness calls on the platform key (empty:
   *  no host reported a list, and provider_kinds decide). */
  providers?: string[];
  reasons: Record<string, string>;
  /** warning is shown when staff choose the harness; it never blocks a save
   *  (the server's words: the claude-code key warning, operator ruling
   *  2026-11-30). */
  warning?: string;
}
export interface AssistantModelView {
  id: string;
  in_per_mtok: number;
  out_per_mtok: number;
  cache_write_per_mtok: number;
  prompt_bound: number;
  worst_case_usd: number;
  usable: boolean;
  reason?: string;
  long_context_tier?: boolean;
}
export interface AssistantProbeView {
  Provider: string;
  Model: string;
  Served: boolean;
  Reason: string;
  At: string;
}
export interface AssistantHostView {
  host_id: string;
  reported_at: string;
  fresh: boolean;
  digest: string;
  report: {
    envelope_version: number;
    config_enabled: boolean;
    in_force: { enabled: boolean; provider: string; model: string; effort: string; harness: string };
    in_force_usable: boolean;
    in_force_reason?: string;
    pricing_feed_version: number;
  };
  in_force_words?: string;
  probe: AssistantProbeView | null;
  probe_words?: string;
}
export interface AssistantCatalog {
  providers: AssistantProviderView[];
  harnesses: AssistantHarnessView[];
  efforts: string[];
  models: AssistantModelView[];
  hosts: AssistantHostView[];
  fresh_hosts: number;
  fresh_window_seconds: number;
  pricing_feed_version: number;
  staged: AssistantValue | null;
  staged_problems: string[];
}

/** priceOf is a model view's price entry. */
export function priceOf(m: AssistantModelView): AssistantPrice {
  return { inPerMTok: m.in_per_mtok, outPerMTok: m.out_per_mtok, cacheWritePerMTok: m.cache_write_per_mtok, promptBound: m.prompt_bound };
}

/** hostCount words "usable on N of M hosts". */
export function hostCount(usable: number, fresh: number): string {
  return fresh === 0 ? "no host has reported" : `usable on ${usable} of ${fresh} host${fresh === 1 ? "" : "s"}`;
}

/** hostReasons joins the per-host reasons into one plain sentence. */
export function hostReasons(reasons: Record<string, string>): string {
  return Object.entries(reasons)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([host, why]) => `${host}: ${why}`)
    .join("; ");
}

export interface AssistantValue {
  enabled?: boolean;
  provider?: string;
  model?: string;
  effort?: string;
  harness?: string;
  /** The older name of harness, still read. */
  default_agent?: string;
  questions_per_month?: number;
  org_daily_usd?: number;
  global_daily_usd?: number;
  turns_in_flight?: number;
  max_output_tokens?: number;
  max_rounds?: number;
}

/** AssistantNumberField names the numeric settings. */
export type AssistantNumberField =
  | "questions_per_month"
  | "org_daily_usd"
  | "global_daily_usd"
  | "turns_in_flight"
  | "max_output_tokens"
  | "max_rounds";

/** AssistantDraft is the editor's state: every field a string, "" keeps the
 *  host's config value. state "off" is the kill switch. */
export interface AssistantDraft {
  state: "config" | "off";
  provider: string;
  model: string;
  effort: string;
  harness: string;
  questions_per_month: string;
  org_daily_usd: string;
  global_daily_usd: string;
  turns_in_flight: string;
  max_output_tokens: string;
  max_rounds: string;
}

/** ASSISTANT_NUMBER_RULES mirrors platformcontract's assistantRules for the
 *  numbers: one row per field, walked in order. */
export const ASSISTANT_NUMBER_RULES: readonly { field: AssistantNumberField; label: string; integer: boolean; min: number; max: number }[] = [
  { field: "questions_per_month", label: "Questions per org per month", integer: true, min: 0, max: 1e9 },
  { field: "org_daily_usd", label: "Dollars per org per day", integer: false, min: 0, max: 1e9 },
  { field: "global_daily_usd", label: "Dollars per day across every org", integer: false, min: 0, max: 1e9 },
  { field: "turns_in_flight", label: "Turns at once per org", integer: true, min: 1, max: 1e9 },
  { field: "max_output_tokens", label: "Output tokens per call", integer: true, min: 1, max: 128000 },
  { field: "max_rounds", label: "Tool rounds per question", integer: true, min: 1, max: 64 },
];

/** The id shapes of platformcontract (ValidProviderID, ValidModelID). */
const PROVIDER_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._\-/:@+]{0,127}$/;
const HARNESS_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

export function emptyAssistantDraft(): AssistantDraft {
  return {
    state: "config",
    provider: "",
    model: "",
    effort: "",
    harness: "",
    questions_per_month: "",
    org_daily_usd: "",
    global_daily_usd: "",
    turns_in_flight: "",
    max_output_tokens: "",
    max_rounds: "",
  };
}

/** assistantDraftFrom loads a stored value into the editor (an older row's
 *  default_agent becomes the harness). */
export function assistantDraftFrom(value: unknown): AssistantDraft {
  const v = (value ?? {}) as AssistantValue;
  const d = emptyAssistantDraft();
  d.state = v.enabled === false ? "off" : "config";
  d.provider = v.provider ?? "";
  d.model = v.model ?? "";
  d.effort = v.effort ?? "";
  d.harness = v.harness ?? v.default_agent ?? "";
  for (const r of ASSISTANT_NUMBER_RULES) {
    const n = v[r.field];
    d[r.field] = typeof n === "number" ? String(n) : "";
  }
  return d;
}

/** harnessWarning is the warning of the harness the draft chooses ("" when
 *  it keeps the host's, or the harness has none). A warning, not an error:
 *  the save still goes through. */
export function harnessWarning(d: AssistantDraft, c?: AssistantCatalog | null): string {
  if (!c || d.harness === "") return "";
  return c.harnesses.find((h) => h.id === d.harness)?.warning ?? "";
}

/** providerWarning is the warning of the provider the draft chooses ("" when
 *  it keeps the host's, or the provider has none). A warning, not an error. */
export function providerWarning(d: AssistantDraft, c?: AssistantCatalog | null): string {
  if (!c || d.provider === "") return "";
  return c.providers.find((p) => p.id === d.provider)?.warning ?? "";
}

/** choiceErrors checks the provider, model, harness and effort against the
 *  hosts' reports (operator ruling Q4: a choice must be usable on every host
 *  with a fresh report; the server checks again on save). The kill switch
 *  is never refused. */
function choiceErrors(d: AssistantDraft, c: AssistantCatalog): string[] {
  if (d.state === "off") return [];
  const errors: string[] = [];
  const provider = d.provider === "" ? undefined : c.providers.find((p) => p.id === d.provider);
  const harness = d.harness === "" ? undefined : c.harnesses.find((h) => h.id === d.harness);
  if (d.provider !== "" && !provider) errors.push(`The provider ${d.provider} is not one the platform can call.`);
  if (provider && c.fresh_hosts > 0 && provider.usable_hosts < c.fresh_hosts) {
    errors.push(`${provider.label} is ${hostCount(provider.usable_hosts, c.fresh_hosts)}: ${hostReasons(provider.reasons)}.`);
  }
  if (d.harness !== "" && !harness) errors.push(`The harness ${d.harness} is not one the staff console offers.`);
  if (harness && c.fresh_hosts > 0 && harness.usable_hosts < c.fresh_hosts) {
    errors.push(`${harness.label} is ${hostCount(harness.usable_hosts, c.fresh_hosts)}: ${hostReasons(harness.reasons)}.`);
  }
  const callable = harness?.providers ?? [];
  if (provider && harness && harness.provider_kinds.length > 0 && !harness.provider_kinds.includes(provider.kind)) {
    errors.push(`${harness.label} does not speak ${provider.label}'s API (${provider.kind}).`);
  } else if (provider && harness && callable.length > 0 && !callable.includes(provider.id)) {
    // A kind is not enough: codex speaks only the Responses API.
    errors.push(`${harness.label} cannot call ${provider.label} (it does not speak that provider's API; it calls ${callable.join(", ")}).`);
  }
  if (harness && d.effort !== "" && harness.efforts.length > 0 && !harness.efforts.includes(d.effort)) {
    errors.push(`${harness.label} does not take the effort ${d.effort}.`);
  }
  if (d.model !== "" && !c.models.some((m) => m.id === d.model)) {
    errors.push(`The model ${d.model} is not in the price list, so a question's worst case cannot be bounded.`);
  }
  return errors;
}

/** buildAssistant turns a draft into the stored value and the reasons it
 *  cannot be stored: the body's rules (platformcontract assistantRules), the
 *  composer's cost check at the chosen model's prices, and, given the hosts'
 *  catalog, whether every fresh host can serve the choice. */
export function buildAssistant(d: AssistantDraft, catalog?: AssistantCatalog | null): { value: AssistantValue; errors: string[] } {
  const value: AssistantValue = {};
  const errors: string[] = [];
  if (d.state === "off") value.enabled = false;
  if (d.provider !== "") {
    if (!PROVIDER_ID_RE.test(d.provider)) errors.push("The provider id is lowercase letters, digits, - and _.");
    if (d.model === "") errors.push("Pick a model for the provider: a host's config model may not be served by another provider.");
    value.provider = d.provider;
  }
  if (d.model !== "") {
    if (!MODEL_ID_RE.test(d.model)) errors.push("The model id has characters a model id never has.");
    value.model = d.model;
  }
  if (d.effort !== "") {
    if (!(ASSISTANT_EFFORTS as readonly string[]).includes(d.effort)) errors.push("The effort is one of low, medium, high, xhigh or max.");
    value.effort = d.effort;
  }
  if (d.harness !== "") {
    if (!HARNESS_ID_RE.test(d.harness)) errors.push("The harness id is lowercase letters, digits, - and _.");
    value.harness = d.harness;
  }
  for (const r of ASSISTANT_NUMBER_RULES) {
    const text = d[r.field].trim();
    if (text === "") continue;
    const n = Number(text);
    if (!Number.isFinite(n) || (r.integer && !Number.isInteger(n)) || n < r.min || n > r.max) {
      errors.push(`${r.label} must be ${r.integer ? "a whole number" : "an amount"} from ${r.min} to ${r.max}.`);
      continue;
    }
    value[r.field] = n;
  }
  const org = value.org_daily_usd ?? ASSISTANT_DEFAULTS.org_daily_usd;
  const global = value.global_daily_usd ?? ASSISTANT_DEFAULTS.global_daily_usd;
  if (org > global) errors.push("Dollars per org per day may not exceed dollars per day across every org.");
  const model = value.model && catalog ? catalog.models.find((m) => m.id === value.model) : undefined;
  const price = model && model.in_per_mtok > 0 ? priceOf(model) : DEFAULT_PRICE;
  const worst = worstCaseUSD(value.max_rounds ?? ASSISTANT_DEFAULTS.max_rounds, value.max_output_tokens ?? ASSISTANT_DEFAULTS.max_output_tokens, price);
  if (org > 0 && worst > org) {
    errors.push(
      `One question's worst case on ${value.model ?? ASSISTANT_DEFAULTS.model} ($${worst.toFixed(2)}) exceeds the dollars per org per day: lower the rounds or the output cap, or raise the cap.`,
    );
  }
  if (catalog) errors.push(...choiceErrors(d, catalog));
  if (Object.keys(value).length === 0) errors.push("Set at least one field, or switch the assistant off.");
  return { value, errors };
}

/** assistantWorstCase is the editor's live line: one question's worst case
 *  at the draft's caps and model, against the org daily cap. */
export function assistantWorstCase(d: AssistantDraft, catalog?: AssistantCatalog | null): string {
  const num = (s: string, dflt: number) => (s.trim() !== "" && Number.isFinite(Number(s)) ? Number(s) : dflt);
  const model = d.model !== "" ? d.model : ASSISTANT_DEFAULTS.model;
  const view = catalog?.models.find((m) => m.id === model);
  const price = view && view.in_per_mtok > 0 ? priceOf(view) : DEFAULT_PRICE;
  const rounds = num(d.max_rounds, ASSISTANT_DEFAULTS.max_rounds);
  const worst = worstCaseUSD(rounds, num(d.max_output_tokens, ASSISTANT_DEFAULTS.max_output_tokens), price);
  const org = num(d.org_daily_usd, ASSISTANT_DEFAULTS.org_daily_usd);
  return `One question on ${model} costs at most $${worst.toFixed(4)} (${rounds} rounds) against an org daily cap of $${org.toFixed(2)}.`;
}

/** describeAssistant is one line per setting for a list row. */
export function describeAssistant(value: unknown): string[] {
  const v = (value ?? {}) as AssistantValue;
  const out: string[] = [];
  if (v.enabled === false) out.push("Switched off on every host");
  if (v.provider) out.push(`Provider ${v.provider}`);
  if (v.model) out.push(`Model ${v.model}`);
  if (v.harness ?? v.default_agent) out.push(`Harness ${v.harness ?? v.default_agent}`);
  if (v.effort) out.push(`Effort ${v.effort}`);
  if (typeof v.questions_per_month === "number") out.push(`${v.questions_per_month} questions per org per month`);
  if (typeof v.org_daily_usd === "number") out.push(`$${v.org_daily_usd} per org per day`);
  if (typeof v.global_daily_usd === "number") out.push(`$${v.global_daily_usd} per day, every org`);
  if (typeof v.turns_in_flight === "number") out.push(`${v.turns_in_flight} turn${v.turns_in_flight === 1 ? "" : "s"} at once per org`);
  if (typeof v.max_output_tokens === "number") out.push(`${v.max_output_tokens} output tokens per call`);
  if (typeof v.max_rounds === "number") out.push(`${v.max_rounds} tool rounds per question`);
  return out.length > 0 ? out : ["Unrecognized value"];
}
