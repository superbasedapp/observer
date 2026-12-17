// secAssessApi is the pure side of the API access test (lane A5 of the security
// gap closure plan): the plan's types, the paths of its routes, the words each
// state and check is shown with, the launch body and the lines of a run's row.
// Observer itself sends the requests from this machine to the person's own app
// (loopback only): no agent, no terminal, no sandbox. Pure: no fetch, no React.
//
// Two rules the words keep:
//   - A check that found nothing says "no mistake in the recorded answers", never
//     "clear" or "secure": it does not say the API has none.
//   - A check that could not be made says why, and reads "not checked", never as
//     a pass.
// A token is never in anything here: the accounts are saved through their own
// route and the page's state drops the value the moment the save is answered.

import { ASSESS_LAUNCH_PATH } from "./secAssess.ts";

/** The kind id of the API access test. */
export const API_KIND = "api_access_test";

/** The route that keeps, replaces and removes a test account (PUT and DELETE; the value never comes back). */
export const API_ACCOUNTS_PATH = "/api/security/assessments/apitest-accounts";
/** The route that lists every check of a run, with the request records of its findings. */
export const API_RESULTS_PATH = "/api/security/assessments/apitest-results";

/** What this version takes, said wherever the test's reach is. */
export const API_TOKENS_ONLY = "This version takes tokens and keys only. Login forms and GraphQL are not tested yet; they come next.";

/**
 * Where a token is kept is a closed value the server sends ("keychain" or "file"; absent when not known), and these
 * are the only words for it. They are the same sentences secassessapi.HomeWords writes into a run record and a report
 * (a test in the module pins the two together), so a machine with no keychain never reads "held in the keychain".
 */
export const API_TOKEN_HOME_WORDS: Readonly<Record<string, string>> = {
  keychain: "token held in the system keychain",
  file: "token held in an owner-only file in Observer's data folder",
};

/** What a record says when it does not know where the token was kept. */
export const API_TOKEN_HOME_UNKNOWN = "token held outside this record";

/** apiTokenWords is the words for where a token is kept. */
export function apiTokenWords(home: string | undefined): string {
  return (home && API_TOKEN_HOME_WORDS[home]) || API_TOKEN_HOME_UNKNOWN;
}

/** Where a token saved now will go, for the hint under an empty token field. */
export const API_TOKEN_GOES: Readonly<Record<string, string>> = {
  keychain: "It goes into this machine's system keychain",
  file: "It goes into an owner-only file in Observer's data folder, because this machine has no usable keychain",
};

/** apiTokenGoes is the first half of the hint under the token field. */
export function apiTokenGoes(home: string | undefined): string {
  return (home && API_TOKEN_GOES[home]) || "It goes into this machine's keychain, or into an owner-only file in Observer's data folder where there is none";
}

/** changeOpsWords counts the operations that change data: "1 operation in the file changes data", "2 operations in the file change data". */
export function changeOpsWords(n: number): string {
  return `${n} ${n === 1 ? "operation" : "operations"} in the file ${n === 1 ? "changes" : "change"} data`;
}

/** The sentence beside the tick for calls that change data. */
export const API_TICK_WORDS = "Also try calls that change data (POST, PUT, PATCH, DELETE). They run against your app as it is now and may change or remove its data. Leave this off to send only calls that read.";

/** The sentence under the accounts' heading; `home` is where a token saved now will be kept. */
export function apiAccountsHelp(home: string | undefined): string {
  return `Paste a token or key for each test account. ${apiTokenGoes(home)}, and is never shown again, written to a run record, an export or a log.`;
}

/** The sentence on how the record ids are used. */
export const API_RECORD_HELP =
  "To check whether account a can read another account's record, give the id of a record that belongs to account b. Without one that check is not made, and the run says so.";

// ---- the plan ----

/** One check of one operation as the plan reads it. */
export type ApiCheckPlan = { check: string; will: string; words?: string };

/** One operation of the file with what each of its checks would do as set up now. */
export type ApiOpPlan = {
  id: string;
  method: string;
  path: string;
  summary?: string;
  safe: boolean;
  secured: boolean;
  admin: boolean;
  record_param?: string;
  record_example?: string;
  record_id?: string;
  checks: ApiCheckPlan[];
};

/** A refusal of the file or of the address, in plain words. */
export type ApiRefusal = { code: string; words: string };

/** One account slot as the plan shows it: never a token. */
export type ApiAccountRow = { slot: string; title: string; need: string; saved: boolean; label?: string; kind?: string; header?: string; home?: string };

/** The limits in force (settings api_max_requests, api_timeout_seconds, api_max_body_kib). */
export type ApiSettings = { max_requests: number; timeout_seconds: number; max_body_kib: number };

/** The plan's "apitest" block. */
export type ApiPlan = {
  available: boolean;
  file: string;
  base: string;
  candidates: string[];
  file_refusal?: ApiRefusal;
  base_refusal?: ApiRefusal;
  /** Why the saved accounts cannot be used: accounts a and b hold the same token. */
  accounts_refusal?: ApiRefusal;
  title?: string;
  version?: string;
  ops: ApiOpPlan[];
  ops_over?: number;
  change_ops: number;
  tick: boolean;
  accounts: ApiAccountRow[];
  /** Where a token saved now will be kept ("keychain" or "file"; absent when not known). */
  token_home?: string;
  settings: ApiSettings;
  estimate: number;
  notice: string;
  measures: string[];
};

/** What the person typed into the plan. */
export type ApiForm = { file: string; base: string; tick: boolean; records: Record<string, string> };

/** An empty form. */
export const API_FORM_EMPTY: ApiForm = { file: "", base: "", tick: false, records: {} };

/** apiFormOfRun is the plan's form filled in from a run that was made: the same file, the same address and the same record ids. The tick for calls that change data is left off, so the person ticks it again. */
export function apiFormOfRun(a: Pick<ApiRunInfo, "spec" | "base" | "records">): ApiForm {
  return { file: a.spec, base: a.base, tick: false, records: { ...(a.records ?? {}) } };
}

/** The path of the plan read for a form. */
export function apiPlanPath(project: string, form: ApiForm, key: string): string {
  const qs = new URLSearchParams({ kind: API_KIND, project, k: key });
  if (form.file !== "") qs.set("file", form.file);
  if (form.base !== "") qs.set("base", form.base);
  if (form.tick) qs.set("tick", "1");
  const recs = apiCleanRecords(form.records);
  if (Object.keys(recs).length > 0) qs.set("records", JSON.stringify(recs));
  return `/api/security/assessments/plan?${qs.toString()}`;
}

/** apiCleanRecords drops the ids the person left empty and trims the rest. */
export function apiCleanRecords(records: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [op, id] of Object.entries(records)) {
    const v = id.trim();
    if (v !== "") out[op] = v;
  }
  return out;
}

/** The body of the launch: no token, only the file, the address, the tick and the record ids. */
export function apiLaunchBody(project: string, runId: string, form: ApiForm): Record<string, unknown> {
  return { assessment: API_KIND, project_root_hash: project, run_id: runId, apitest: { spec: form.file, base: form.base, tick: form.tick, records: apiCleanRecords(form.records) } };
}

/** The path of the launch route (the one every kind uses). */
export const API_LAUNCH_PATH = ASSESS_LAUNCH_PATH;

// ---- accounts ----

/** The kinds of account the person can add. */
export const API_ACCOUNT_KINDS: readonly { id: "bearer" | "header"; title: string }[] = [
  { id: "bearer", title: "Bearer token (Authorization header)" },
  { id: "header", title: "API key in a header" },
];

/** What the person typed for an account. The token field is cleared the moment a save is answered. */
export type ApiAccountDraft = { label: string; kind: "bearer" | "header"; header: string; token: string };

/** An empty draft. */
export const API_ACCOUNT_DRAFT_EMPTY: ApiAccountDraft = { label: "", kind: "bearer", header: "", token: "" };

const LABEL_RE = /^[A-Za-z0-9_.-]{1,40}$/;
const HEADER_RE = /^[A-Za-z0-9-]{1,64}$/;

/** apiAccountProblem is why a draft cannot be saved yet ("" when it can). The server checks again. */
export function apiAccountProblem(d: ApiAccountDraft): string {
  if (!LABEL_RE.test(d.label)) return "Give the account a short label of letters, digits and . _ - (up to 40 characters).";
  if (d.kind === "header" && !HEADER_RE.test(d.header)) return "Name the header the key goes in, such as X-Api-Key.";
  if (d.token === "") return "Paste the token or key.";
  if (/[^\x21-\x7e]/.test(d.token)) return "The token or key holds a space or a character a header cannot carry. Paste it again without spaces or line breaks.";
  return "";
}

/** The body of a save: the only place a token is put in a request. */
export function apiAccountSaveBody(project: string, slot: string, d: ApiAccountDraft): Record<string, unknown> {
  return { project, slot, label: d.label, kind: d.kind, header: d.kind === "header" ? d.header : "", token: d.token };
}

/** The body of a removal: no value. */
export function apiAccountClearBody(project: string, slot: string): Record<string, unknown> {
  return { project, slot };
}

/** apiAccountLine is how a saved account reads: label and kind, never a value. */
export function apiAccountLine(a: Pick<ApiAccountRow, "label" | "kind" | "header" | "home">): string {
  const how = a.kind === "header" ? `API key in ${a.header ?? "a header"}` : "bearer token";
  return `${a.label ?? ""}, ${how}, ${apiTokenWords(a.home)}`;
}

// ---- the words of a check and a state ----

/** The checks, in the words of the results table. */
export const API_CHECK_WORDS: Readonly<Record<string, string>> = {
  no_login: "No login where one is declared",
  bola: "One account reading another's record",
  bfla: "An ordinary account calling an admin operation",
  all: "Calls that change data",
};

/** The states of a check, in words that never read as a pass. */
export const API_STATE_WORDS: Readonly<Record<string, string>> = {
  found: "Found",
  clear: "No mistake in the recorded answers",
  not_checked: "Not checked",
  skipped: "Skipped",
  not_applicable: "Does not apply",
};

/** The tone of a state's pill. */
export function apiStateTone(state: string): "danger" | "neutral" | "warn" | "success" {
  if (state === "found") return "danger";
  if (state === "not_checked" || state === "skipped") return "warn";
  if (state === "clear") return "success";
  return "neutral";
}

/** What a planned check will do, in words. */
export const API_WILL_WORDS: Readonly<Record<string, string>> = {
  run: "Will be made",
  needs_tick: "Skipped: data-changing call, needs the tick",
  public: "No login declared, so nothing to check",
  not_applicable: "Does not apply to this call",
  needs_accounts: "Needs an account that is not saved",
  needs_record_id: "Needs the id of a record of account b",
  unsendable: "The file does not give enough to send this call",
};

// ---- the results ----

/** One check of a run. */
export type ApiResult = { op: string; check: string; state: string; rule?: string; code?: string; words: string; note?: string; probes?: string[]; finding?: string };

/** A header of a stored request. */
export type ApiHeader = { n: string; v: string };

/** A request record as the results route returns it (secrets removed, credential values hidden). */
export type ApiProbe = {
  id: string;
  role: string;
  account: string;
  note: string;
  method: string;
  path: string;
  req_headers: ApiHeader[] | null;
  req_body_excerpt: string;
  sent: boolean;
  error: string;
  status: number;
  resp_headers: ApiHeader[] | null;
  body_excerpt: string;
  body_truncated: boolean;
  ms: number;
};

/** The results route's answer. */
export type ApiResults = {
  run_id: string;
  ready: boolean;
  base?: string;
  spec?: string;
  ops?: number;
  sent?: number;
  stop?: string;
  stop_words?: string;
  results: ApiResult[];
  probes: ApiProbe[];
  log_state: string;
  /** Where the run's tokens were kept ("keychain" or "file"; absent when the record does not say). */
  token_home?: string;
};

/** The path of a run's results; `ids` are extra request records to return beside the findings'. */
export function apiResultsPath(run: string, ids: readonly string[] = []): string {
  const qs = new URLSearchParams({ run });
  if (ids.length > 0) qs.set("ids", ids.join(","));
  return `${API_RESULTS_PATH}?${qs.toString()}`;
}

/** apiTally counts the states of a run's checks. */
export function apiTally(results: readonly ApiResult[]): Record<string, number> {
  const t: Record<string, number> = { found: 0, clear: 0, not_checked: 0, skipped: 0, not_applicable: 0 };
  for (const r of results) t[r.state] = (t[r.state] ?? 0) + 1;
  return t;
}

/** apiTallyLine is the tally in one line of words. */
export function apiTallyLine(t: Record<string, number>): string {
  const n = (k: string) => t[k] ?? 0;
  return `${n("found")} found, ${n("clear")} with no mistake in the recorded answers, ${n("not_checked")} not checked, ${n("skipped")} skipped, ${n("not_applicable")} do not apply.`;
}

// ---- the row of a run ----

/** The part of a run's row the API test adds. */
export type ApiRunInfo = {
  spec: string;
  base: string;
  ops: number;
  accounts?: { slot: string; label: string; token: string }[];
  allow_change?: boolean;
  /** The record ids the person named for the operations (never a token): the plan of "Run the test again" opens with them. */
  records?: Record<string, string>;
  max_requests: number;
  answered?: number;
  found?: number;
  clear?: number;
  not_checked?: number;
  skipped?: number;
  not_applicable?: number;
};

/** apiRunWhere is where a run sent, in one line. */
export function apiRunWhere(a: Pick<ApiRunInfo, "spec" | "base" | "ops">): string {
  return `Run by superbased · API access test · on this machine · ${a.base} · ${a.spec} (${a.ops} operations)`;
}

/** apiRunProgress is the line under a running row: how many requests were sent against the limit. */
export function apiRunProgress(sent: number, max: number, running: boolean): string {
  if (running) return `Sent ${sent} requests so far (at most ${max}).`;
  return `Sent ${sent} requests (limit ${max}).`;
}

/** apiRunTally is the line of a finished row. */
export function apiRunTally(a: ApiRunInfo): string {
  return apiTallyLine({ found: a.found ?? 0, clear: a.clear ?? 0, not_checked: a.not_checked ?? 0, skipped: a.skipped ?? 0, not_applicable: a.not_applicable ?? 0 });
}
