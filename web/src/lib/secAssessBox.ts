// secAssessBox is the pure half of the box assessment on the Code security card
// (lane P4-BOXASSESS): the shapes of the plan's "box" block and of a box run's
// row, the request the plan builds, the confirmation the person ticks, and the
// sentences and small rules the screens use. Pure: no fetch, no React, no DOM.
//
// Nothing here decides a rule. The server's rules B0 to B10 say whether a run
// may start, which sandbox row runs it and what the box must be read back as;
// this file carries the answer and the words. The kind is Observer-run like the
// LLM red team (no agent, no terminal), but it copies a project into a box on a
// remote sandbox the person chose, so the plan names who receives the copy and a
// person ticks that the files leave this machine before anything is made.
//
// A run can make up to four boxes: the scan box (no network), a run box for the
// project's tests and an app scan (a saved profile, only the package hosts), a fetch
// box for a repository at one commit (only the git hosts) and a review box for a
// model review (only the model's host, with the person's key bound to it). Each box
// is read back before any file goes in, and each is ticked for separately.

import { ASSESS_PLAN_PATH } from "./secAssess.ts";
import type { AssessImport } from "./secAssess.ts";

/** The kind's id. */
export const BOX_KIND = "box_assessment";

/** The settings the plan names, by their config keys (the dialog links to each row). */
export const BOX_ENABLED_SETTING = "security.assessments.box_enabled";
export const BOX_ISOLATION_SETTING = "security.assessments.box_min_isolation";
export const BOX_STEPS_SETTING = "security.assessments.box_steps";
export const BOX_MINUTES_SETTING = "security.assessments.box_scan_minutes";

/** The route that creates the saved profiles a run box, a fetch box or a review box is made from (a person's action). */
export const BOX_PROFILES_PATH = "/api/security/assessments/box-profiles";

/** Where a box that could not be confirmed deleted is listed (Terminals > Settings > Hosted sandboxes). */
export const BOX_LEFTOVER_PATH = "/terminals?tab=settings";

/** Where a hosted sandbox is connected or changed: the same place, the same link text everywhere a sentence sends a person there. */
export const BOX_SANDBOXES_PATH = BOX_LEFTOVER_PATH;
export const BOX_SANDBOXES_LINK = "Open Hosted sandboxes";

/**
 * BOX_FIX is, for each closed refusal code of the plan or of the card's own "disabled" reason that has a place to fix it, where that is:
 * the switch in Settings, the box isolation setting, or the hosted sandboxes in Terminals. A code the table does not hold has no link (the
 * reason's own words are all there is). Table-driven so a new code is one row.
 */
export const BOX_FIX: Readonly<Record<string, BoxFix>> = {
  box_off: "setting",
  box_no_sandbox: "sandboxes",
  box_not_connected: "sandboxes",
  box_sandbox_ineligible: "sandboxes",
  box_unknown_sandbox: "sandboxes",
  box_iso_below_min: "isolation",
};

/** Where a refusal is fixed. */
export type BoxFix = "setting" | "isolation" | "sandboxes";

/** boxFixFor is where a plan's or a card's refusal code is fixed: "setting", "isolation", "sandboxes", or "" when it has no place of its own. */
export function boxFixFor(code: string | undefined): BoxFix | "" {
  return (code ? BOX_FIX[code] : undefined) ?? "";
}

/** boxCanPlanAgain is whether a box run's row offers "Plan another run": a step of it ended with the server's advice (a smaller folder cures it). A run with no results, or only answered steps, offers nothing. */
export function boxCanPlanAgain(b: Pick<BoxRun, "results"> | undefined): boolean {
  return (b?.results ?? []).some((r) => !!r.advice);
}

// ---- the plan's block ----

/** One step of the plan (secassess.BoxSteps). `where` is scan_box (inside the box) or daemon (on this machine). */
export type BoxStepRow = {
  id: string;
  title: string;
  /** The program that does the work ("" for Observer's own code). */
  engine?: string;
  where: string;
  words: string;
  /** What the step's result is worth: scan (trusted tools read untrusted data), observed (the project's code ran) or model (a model's opinion). */
  trust?: string;
  /** The plan has the step. */
  selected: boolean;
  /** The step will run. */
  runs: boolean;
  /** Why a selected step will not run. */
  reason?: string;
  /** The guided install that would put the step's program on this machine (opengrep, trivy, nuclei, osv-scanner), when one applies. */
  install?: string;
};

/** One sandbox row the plan weighed. */
export type BoxRowChoice = {
  id: string;
  label: string;
  /** The row can run the kind; `code` and `reason` are why not. */
  eligible: boolean;
  code?: string;
  reason?: string;
  connected: boolean;
  /** The box-minutes the row's limits leave today, when the row has a limit. */
  minutes?: number;
  /** The rules chose this row for the plan. */
  chosen: boolean;
};

/** What the plan was asked about; the consent and the scope key travel only in the launch body. */
export type BoxRequest = {
  steps?: string[];
  subdir?: string;
  sandbox?: string;
  consent?: boolean;
  confirm?: string;
  /** The tests step's command, and the app scan's start command, port and first path. */
  test_command?: string;
  app_start?: string;
  app_port?: number;
  app_path?: string;
  /** The ticks: the project's code runs in a box, and the app scan is an active scan. */
  run_confirm?: boolean;
  dast_accept?: boolean;
  /** A repository source: an https address and a full commit (it replaces the project's folder). */
  repo_url?: string;
  commit?: string;
  /** The review step's model as "provider:model", and the tick that the selected files go to its provider. */
  review_model?: string;
  review_confirm?: boolean;
  /** Leaves the extra hosts (Go modules, GitLab, Bitbucket) out of every box of this run. */
  no_extra_hosts?: boolean;
};

export type BoxSettings = {
  min_isolation: string;
  steps: string[];
  scan_minutes: number;
};

/** A saved profile a box is made from, as the chosen sandbox reports it. `known` is false when no step of the plan needs it (it was not read): that is "not read", never "missing". */
export type BoxProfile = { name: string; known?: boolean; exists: boolean; network?: string; memory_mib?: number; hosts?: string[]; words: string };

/** What the plan says about the extra hosts: the ones this run's boxes may reach and why, or that they are off. */
export type BoxExtraHosts = {
  on: boolean;
  off_by_setting?: boolean;
  allowed: BoxExtraHost[];
  withheld?: BoxExtraHost[];
  missing?: BoxExtraHost[];
  /** A repository run: the Go module hosts are named only if the fetched repository turns out to be a Go project. */
  repo_unknown?: boolean;
  words: string;
};

/** One model a provider suggests. */
export type BoxReviewModel = { id: string; label: string };

/** One review provider as the picker shows it: where its key stands on the node, never a key. */
export type BoxReviewProvider = {
  id: string;
  title: string;
  host: string;
  secret?: string;
  free?: boolean;
  models: BoxReviewModel[];
  /** "ready", "missing", "plain", "wrong_host", "unsupported" or "unread". */
  key: string;
  key_words: string;
  profile: BoxProfile;
  can_offer_profile: boolean;
};

/** The plan's review block: the choice as the server read it, what it sends and what it costs. */
export type BoxReviewPlan = {
  model?: string;
  provider?: string;
  host?: string;
  model_id?: string;
  words?: string;
  cost_words?: string;
  paid?: boolean;
  free?: boolean;
  priced?: boolean;
  max_usd?: number;
  providers: BoxReviewProvider[];
  limits: string[];
};

/** The plan's "box" block (GET /api/security/assessments/plan for the kind). */
export type BoxPlan = {
  enabled: boolean;
  /** This dashboard has the runner a run needs. */
  available: boolean;
  steps: BoxStepRow[];
  rows: BoxRowChoice[];
  request: BoxRequest;
  /** The label of the sandbox row the run would use: the party the project copy goes to. */
  provider?: string;
  upload: { files: number; bytes: number; excluded: number; refused?: string };
  /** The key the launch must send back; the run refuses to copy a different scope. */
  scope?: string;
  /** The box lifetime after the box-minute limits, summed over every box the run makes, with today's limit and use on the chosen sandbox. */
  minutes?: number;
  daily_minutes?: number;
  used_minutes?: number;
  /** Which boxes the run makes (a plan the rules refuse makes none). */
  scan_box?: boolean;
  run_box?: boolean;
  fetch_box?: boolean;
  review_box?: boolean;
  /** The saved profiles the run and fetch boxes are made from, and whether one is missing and the sandbox can make it (a person's action). */
  run?: BoxProfile;
  fetch?: BoxProfile;
  can_offer_profiles?: boolean;
  /** The model review's block (always present, so the dialog can offer the choice) and the extra hosts. */
  review?: BoxReviewPlan;
  extra_hosts?: BoxExtraHosts;
  /** The settings let a box fetch a repository at all. */
  remote_clone_allowed?: boolean;
  /** The app scan's start command and port guessed from the project's own files (absent when none was found). */
  app?: BoxAppSuggestion;
  /** The sentences the person ticks (present only for a plan the rules accept). */
  consent: string[];
  settings: BoxSettings;
  /** What a scan does not show. */
  limits: string[];
  /** The closed sentences of the ways a run ends. */
  stop_words: string[];
};

/** What the person chose in the plan (everything else is the setting's value). The fields after `sandbox` are the run box's, the repository's, the review's and the extra hosts'; one a chosen step does not use is never sent. */
export type BoxForm = {
  /** null: the steps the setting names. */
  steps: string[] | null;
  /** A folder inside the project ("" is the whole project). */
  subdir: string;
  /** A sandbox row id ("" lets the rules choose when exactly one can). */
  sandbox: string;
  /** Whether the files come from the project's folder or from a repository at one commit. */
  source?: "folder" | "repo";
  testCommand?: string;
  appStart?: string;
  appPort?: string;
  appPath?: string;
  runConfirm?: boolean;
  dastAccept?: boolean;
  repoUrl?: string;
  commit?: string;
  /** The review: the provider's id, the model id and the tick that the selected files go to that provider. */
  reviewProvider?: string;
  reviewModel?: string;
  reviewConfirm?: boolean;
  /** The person's choice to leave the extra hosts out of this run. */
  noExtraHosts?: boolean;
};

export const BOX_FORM_EMPTY: BoxForm = { steps: null, subdir: "", sandbox: "" };

/** A guessed start command and port, and where they came from in words. */
export type BoxAppSuggestion = { start?: string; port?: number; from?: string };

/**
 * boxAppPrefill is what to put in the app scan's two fields from the plan's guess: a field the person has not typed in (still empty,
 * or still the value an earlier guess put there) takes the new guess; a field they typed in is left alone. null when nothing changes.
 */
export function boxAppPrefill(
  form: Pick<BoxForm, "appStart" | "appPort">,
  app: BoxAppSuggestion | undefined,
  last: BoxAppSuggestion | undefined,
): Partial<BoxForm> | null {
  if (!app) return null;
  const out: Partial<BoxForm> = {};
  const start = (app.start ?? "").trim();
  const port = app.port ? String(app.port) : "";
  const lastPort = last?.port ? String(last.port) : "";
  const untouched = (v: string | undefined, prev: string) => (v ?? "").trim() === "" || (prev !== "" && v === prev);
  if (start !== "" && form.appStart !== start && untouched(form.appStart, (last?.start ?? "").trim())) out.appStart = start;
  if (port !== "" && form.appPort !== port && untouched(form.appPort, lastPort)) out.appPort = port;
  return Object.keys(out).length > 0 ? out : null;
}

/** The model review step's id. */
export const BOX_REVIEW_STEP = "review";

/** The steps that start the project's own code (they need a run box and a tick). */
export const BOX_RUN_STEPS: readonly string[] = ["tests", "dast"];

/** boxStepIds is the steps a form names ("" steps when the person left them to the setting: the plan's own selection then speaks). */
function formSteps(form: Pick<BoxForm, "steps">, plan?: Pick<BoxPlan, "steps" | "request">): readonly string[] {
  if (form.steps !== null) return form.steps;
  return plan ? plan.steps.filter((s) => s.selected).map((s) => s.id) : [];
}

/** boxRunsCode is whether the steps start the project's own code in a run box. */
export function boxRunsCode(steps: readonly string[]): boolean {
  return steps.some((s) => BOX_RUN_STEPS.includes(s));
}

/** boxReviews is whether the steps ask for the model review. */
export function boxReviews(steps: readonly string[]): boolean {
  return steps.includes(BOX_REVIEW_STEP);
}

/** boxReviewModelParam is the model the form names as the server reads it ("provider:model"); "" until both are typed. */
export function boxReviewModelParam(form: Pick<BoxForm, "reviewProvider" | "reviewModel">): string {
  const p = (form.reviewProvider ?? "").trim();
  const m = (form.reviewModel ?? "").trim();
  return p && m ? `${p}:${m}` : "";
}

// ---- a box run's row ----

/** What the sandbox reported for the box and whether the rule accepted it. */
export type BoxPosture = {
  /** Which box this reading is of ("run", "fetch" or "review"; absent for the scan box). */
  box?: string;
  network?: string;
  isolation?: string;
  hosts?: string[];
  accepted: boolean;
  code?: string;
  reason?: string;
  described?: string;
};

/** One judged step on the run row: closed words and counts, never a finding or a path. */
export type BoxStepResult = {
  step: string;
  status: string;
  reason?: string;
  findings?: number;
  ignored?: number;
  engine?: string;
  version?: string;
  seconds?: number;
  /** How many of the files the step was given it read. */
  files?: number;
  /** How many files the step was given (absent when it did not say). When `files` is fewer, the server's `words` say "in N of M files" beside the status. */
  files_given?: number;
  /** How many of the project's files were copied into the box for the step (absent when it did not say; the code-rules step says). The server's `words` put it beside the status ("the program read 41 files, 120 were copied"); a file in a language the rules do not cover is copied and not read. */
  copied?: number;
  /** How many files the step did not read, by closed reason (a key of BOX_SKIP_WORDS; a reason the table does not hold reads as itself). */
  skipped?: Record<string, number>;
  /** Findings the box reported that were refused as malformed or as citing a place the daemon's own copy of the files does not have (`ignored` is the ones a failed self-test left unused). Neither is in `findings`. */
  dropped?: number;
  /** The tests and app scan: the exit code of the project's command (read with `has_exit`). */
  exit?: number;
  has_exit?: boolean;
  /** The review step's: the model, how many model comments were kept (never findings) and what the call cost, in words (a dollar figure only when the cost display shows dollars). */
  model?: string;
  comments?: number;
  cost_words?: string;
  /** What the model's host said when it refused the request: its status and a short excerpt of its error (never the key). */
  host_words?: string;
  /** The step's title and the sentence of its status, worded by the server. */
  title: string;
  words: string;
  /** What a person can do about the step's reason, worded by the server ("" or absent when the reason has no advice of its own): "Plan a run on a smaller folder." for a step the program could not finish. It is a sentence apart from `words`, so the line can end the status and then say what to do. */
  advice?: string;
};

/** A box run's part of the runs list. */
export type BoxRun = {
  /** running | ended | interrupted. */
  phase: string;
  provider?: string;
  planned: string[];
  done: number;
  current?: string;
  /** `done` is the job's own count, read while it is going. */
  live: boolean;
  subdir?: string;
  /** "folder" or "repository" ("" in a run made before repositories were a source: a folder); `repo` and `commit` name a repository. */
  source?: string;
  repo?: string;
  commit?: string;
  /** The review step's model as "provider:model" ("" for a run without one). */
  review_model?: string;
  files: number;
  bytes: number;
  excluded: number;
  /** The most files any scanning step read: the true count of a run whose steps ran on this machine (`files`, the copy into a box, is then 0). */
  scanned?: number;
  minutes?: number;
  posture?: BoxPosture;
  /** The readings of the run, fetch and review boxes (`posture` is the scan box's), each naming its box. */
  more?: BoxPosture[];
  /** The extra hosts the run's boxes were allowed to reach, and whether they were switched off for the run. */
  extra_hosts?: BoxExtraHost[];
  extra_hosts_off?: boolean;
  results?: BoxStepResult[];
  stop_why?: string;
  stop_words?: string;
  /** Every box the run made is confirmed deleted. */
  boxes_gone: boolean;
  /** A box could not be confirmed deleted: it is in the leftover list. */
  box_leftover: boolean;
  findings: number;
  unwritable?: number;
  checkpoint_lost?: boolean;
  /** Set when files of a fetched repository were not unpacked: the assessment is incomplete. */
  unscanned?: BoxUnscanned;
  started_at: string;
  ended_at?: string;
};

/** One file of a fetched repository that was not unpacked: its name, spelled out by the server (never raw), and why in words. */
export type BoxUnscannedFile = { name: string; why: string };

/**
 * The files of a fetched repository that were not unpacked because of their names, so no step read them. `total` is every one;
 * `files` the first ones by name; `words` the sentence that says the assessment is incomplete; `note` says when the list holds fewer than `total`.
 */
export type BoxUnscanned = { total: number; words: string; note?: string; files: BoxUnscannedFile[] };

/** boxUnscannedOf is the run's incomplete-assessment part, or null for a run with none (nothing is shown for it). */
export function boxUnscannedOf(b: Pick<BoxRun, "unscanned">): BoxUnscanned | null {
  const u = b.unscanned;
  return u && u.total > 0 ? u : null;
}

// ---- the plan's request ----

/** boxPlanPath is the plan's address for a form: the project, the steps (when the person changed them), the folder and the sandbox, then what the chosen steps use (a test command, an app to start, a repository, a review model, the ticks). A field a chosen step does not use is not sent. The nonce makes each open read its own plan (the plan mints the run id).
 *  A choice of no step at all is never sent: the server reads an empty list as "the setting's own steps" and would answer both steps ticked, so the page says "Choose at least one step." itself and keeps the plan it last read. */
export function boxPlanPath(projectHash: string, form: BoxForm, nonce: string): string {
  const q = new URLSearchParams({ kind: BOX_KIND, project: projectHash });
  if (form.steps !== null && form.steps.length > 0) q.set("steps", form.steps.join(","));
  if (form.subdir.trim() !== "") q.set("subdir", form.subdir.trim());
  if (form.sandbox !== "") q.set("sandbox", form.sandbox);
  // A form the person has not changed the steps of leaves them to the setting (null): what the steps use is then sent whenever it is typed, and the plan's own rules say which of it a step takes.
  const steps = form.steps;
  const uses = (id: string) => steps === null || steps.includes(id);
  const named = (v: string | undefined) => (v ?? "").trim();
  if (uses("tests") && named(form.testCommand) !== "") q.set("test_command", named(form.testCommand));
  if (uses("dast")) {
    if (named(form.appStart) !== "") q.set("app_start", named(form.appStart));
    if (named(form.appPort) !== "") q.set("app_port", named(form.appPort));
    if (named(form.appPath) !== "") q.set("app_path", named(form.appPath));
  }
  if ((steps === null || boxRunsCode(steps)) && form.runConfirm) q.set("run_confirm", "1");
  if (uses("dast") && form.dastAccept) q.set("dast_accept", "1");
  if (form.source === "repo") {
    if (named(form.repoUrl) !== "") q.set("repo_url", named(form.repoUrl));
    if (named(form.commit) !== "") q.set("commit", named(form.commit));
  }
  if (steps === null || boxReviews(steps)) {
    const m = boxReviewModelParam(form);
    if (m !== "") q.set("review_model", m);
    if (m !== "" && form.reviewConfirm) q.set("review_confirm", "1");
  }
  if (form.noExtraHosts) q.set("no_extra_hosts", "1");
  q.set("n", nonce);
  return `${ASSESS_PLAN_PATH}?${q.toString()}`;
}

/** boxChosenRow is the row the rules chose for the plan, or undefined. */
export function boxChosenRow(plan: Pick<BoxPlan, "rows"> | undefined): BoxRowChoice | undefined {
  return plan?.rows.find((r) => r.chosen);
}

/** boxLaunchBody is the launch request: the plan's own request echoed back with the consent and the scope key the plan showed. A run that would copy a different scope is refused by the server. */
export function boxLaunchBody(projectHash: string, runId: string, plan: BoxPlan): Record<string, unknown> {
  const row = boxChosenRow(plan);
  const box: Record<string, unknown> = { consent: true, confirm: plan.scope ?? "" };
  const rq = plan.request;
  if (rq.steps && rq.steps.length > 0) box.steps = rq.steps;
  if (rq.subdir) box.subdir = rq.subdir;
  // What the chosen steps use travels back as the plan echoed it: the server compares nothing the person did not read.
  if (rq.test_command) box.test_command = rq.test_command;
  if (rq.app_start) box.app_start = rq.app_start;
  if (rq.app_port) box.app_port = rq.app_port;
  if (rq.app_path) box.app_path = rq.app_path;
  if (rq.run_confirm) box.run_confirm = true;
  if (rq.dast_accept) box.dast_accept = true;
  if (rq.repo_url) box.repo_url = rq.repo_url;
  if (rq.commit) box.commit = rq.commit;
  if (rq.review_model) box.review_model = rq.review_model;
  if (rq.review_confirm) box.review_confirm = true;
  if (rq.no_extra_hosts) box.no_extra_hosts = true;
  if (row) box.sandbox = row.id;
  return { assessment: BOX_KIND, project_root_hash: projectHash, run_id: runId, box };
}

/** boxConfirmKey is what the ticked confirmation is bound to: the project, the sandbox provider, the scope and the steps. A change to any of them clears the tick, so the person never consents to a plan they did not read. */
export function boxConfirmKey(projectHash: string, plan: Pick<BoxPlan, "provider" | "scope" | "request" | "minutes"> | undefined): string {
  if (!plan || !plan.scope) return "";
  const rq = plan.request;
  return [
    projectHash,
    plan.provider ?? "",
    plan.scope,
    (rq.steps ?? []).join(","),
    rq.subdir ?? "",
    String(plan.minutes ?? 0),
    rq.repo_url ?? "",
    rq.commit ?? "",
    rq.review_model ?? "",
    rq.test_command ?? "",
    rq.app_start ?? "",
    rq.no_extra_hosts ? "no-extra" : "",
  ].join("|");
}

// ---- held ----

/** The sentence when an agent's launch was held for a person. */
export const BOX_HELD_WORDS = "This launch was held: it came from an agent, so it waits for you to confirm it on the Terminals page. No box was made and nothing was copied.";

/** boxHeld is whether a launch answer is the hold. */
export function boxHeld(answer: unknown): boolean {
  return typeof answer === "object" && answer !== null && (answer as { code?: unknown }).code === "confirm_required";
}

// ---- words ----

const NUM = new Intl.NumberFormat("en-US");

/** boxCount is a count with thousands separators. Findings are never capped, so the page prints the whole count. */
export function boxCount(n: number): string {
  return NUM.format(Math.max(0, Math.trunc(n)));
}

/** boxBytes is a size in binary units. */
export function boxBytes(n: number): string {
  const v = Math.max(0, n);
  if (v < 1024) return `${boxCount(v)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x >= 100 ? Math.round(x) : x.toFixed(1)} ${units[i]}`;
}

function plural(n: number, one: string, many: string): string {
  return n === 1 ? one : many;
}

/** boxUploadLine is the size of the copy, in the words the consent uses. */
export function boxUploadLine(u: BoxPlan["upload"]): string {
  const base = `${boxCount(u.files)} ${plural(u.files, "file", "files")}, ${boxBytes(u.bytes)}`;
  return u.excluded > 0 ? `${base}; ${boxCount(u.excluded)} ${plural(u.excluded, "file", "files")} left out` : base;
}

/** The isolation tiers' words (the Settings row's option labels; a test pins the two). */
export const BOX_ISOLATION_WORDS: Readonly<Record<string, string>> = {
  container: "Container",
  userspace_kernel: "User-space kernel",
  hw_vm: "Hardware virtual machine",
};

/** boxIsolationWords is an isolation tier in words; a tier the table does not hold reads as itself. */
export function boxIsolationWords(tier: string): string {
  return BOX_ISOLATION_WORDS[tier] ?? tier;
}

/**
 * boxStepChoices is the plan's steps for the checkboxes, in the plan's order. `chosen` is what the person has ticked (null until they
 * change one): a box follows the click at once, and the plan's own selection speaks only before the first choice, so a click never waits
 * for the plan to be read again and a step the person unticked never comes back ticked.
 */
export function boxStepChoices(plan: Pick<BoxPlan, "steps"> | undefined, chosen: readonly string[] | null = null): { id: string; title: string; words: string; checked: boolean; why: string }[] {
  return (plan?.steps ?? []).map((s) => {
    const checked = chosen === null ? s.selected : chosen.includes(s.id);
    return { id: s.id, title: s.title, words: s.words, checked, why: checked && s.selected && !s.runs ? (s.reason ?? "") : "" };
  });
}

/** boxStepsAfterToggle is the steps a person has after ticking or unticking one, in the plan's order. `chosen` is what they had ticked (null: the plan's own selection). */
export function boxStepsAfterToggle(plan: Pick<BoxPlan, "steps">, chosen: readonly string[] | null, id: string, on: boolean): string[] {
  return plan.steps.filter((s) => (s.id === id ? on : chosen === null ? s.selected : chosen.includes(s.id))).map((s) => s.id);
}

/** The sentence of a dashboard that has no box runner, when the plan carries none of its own. */
export const BOX_UNAVAILABLE_FALLBACK = "This dashboard cannot run a box assessment.";

/** boxStartBlocked is the one reason Start waits, said beside the button ("" when it does not). The server's sentence is the reason for a refused plan; this only orders the cases. */
export function boxStartBlocked(input: { hasProject: boolean; plan: BoxPlan | undefined; planOk: boolean; planReason?: string; reading: boolean; confirmed: boolean; noSteps: boolean; waitingFor?: string }): string {
  const { plan } = input;
  if (!input.hasProject) return "No project with a folder on this machine is known yet.";
  if (!plan) return "Reading the plan";
  if (!plan.available) return input.planReason || BOX_UNAVAILABLE_FALLBACK;
  if (!plan.enabled) return "The box assessment is off. Turn it on in Settings first.";
  if (input.noSteps) return "Choose at least one step.";
  if (input.reading) return "Reading the plan";
  if (!input.planOk) return input.planReason || "The plan cannot start here.";
  // What a chosen step still needs from the person (a command, a tick, a model): said before the general confirmation.
  if (input.waitingFor) return input.waitingFor;
  if (!input.confirmed) return "Tick the confirmation to start.";
  return "";
}

/** boxSentence starts a sentence the server worded in the middle of another (the first consent line reads "a copy of the project ... leaves this machine") with a capital, so a list of them reads as one. */
export function boxSentence(s: string): string {
  return s === "" ? s : s.charAt(0).toUpperCase() + s.slice(1);
}

/**
 * BOX_ISOLATION_LOWER is, for each floor that has a weaker one, the floors a person may lower it to,
 * nearest first. The floor ladder is the setting's own (container, userspace_kernel, hw_vm); the weakest
 * has nothing to lower to, so it has no row and no hint.
 */
const BOX_ISOLATION_LOWER: Readonly<Record<string, readonly string[]>> = {
  hw_vm: ["userspace_kernel", "container"],
  userspace_kernel: ["container"],
};

/**
 * boxIsolationHint is the one sentence that says the floor in force may need a plan or tier the sandbox
 * does not give every user, what then happens, and where to lower it ("" for the weakest floor or one the
 * table does not hold). It says "may need": the tier rules are the sandbox's, and Observer only reads back
 * what a box really got. It names the floors in words and points at the setting links under the list; it
 * carries no config key and no command (the copy rules).
 */
export function boxIsolationHint(minIsolation: string): string {
  const lower = BOX_ISOLATION_LOWER[minIsolation];
  if (!lower) return "";
  return (
    `${boxIsolationWords(minIsolation)} boxes may need a plan or tier on the sandbox that offers them, and if yours does not the run ends before any file is copied; ` +
    `to accept a box with less, open the setting below and lower it to ${lower.map(boxIsolationWords).join(" or ")}.`
  );
}

/**
 * BOX_STEP_TITLE is the title of each step a box run can hold, mirrored from the Go step table (internal/secassess/box.go). A running row
 * has only the step ids (the plan is not read there), and an id is a code word, so the row reads the title. A test pins this table to the Go
 * one in both directions.
 */
export const BOX_STEP_TITLE: Readonly<Record<string, string>> = {
  sast: "Code rules",
  sca: "Dependencies",
  iac: "Infrastructure code",
  secrets: "Secrets in files",
  tests: "Tests",
  dast: "App scan",
  review: "Model review",
};

/** boxStepTitle is one step by its title: the plan's own, else the table's, else (a step this build does not know) its id. */
export function boxStepTitle(id: string, steps?: readonly Pick<BoxStepRow, "id" | "title">[]): string {
  return steps?.find((s) => s.id === id)?.title ?? BOX_STEP_TITLE[id] ?? id;
}

/** boxStepTitles is the steps a setting names, by the titles the plan gives them ("Code rules and Secrets in files"); a step the plan does not list reads as its table title, else its id. */
export function boxStepTitles(ids: readonly string[], steps: readonly Pick<BoxStepRow, "id" | "title">[] | undefined): string {
  const titles = ids.map((id) => boxStepTitle(id, steps));
  return titles.length === 0 ? "no steps" : titles.join(" and ");
}

/** boxSettingsLines is the settings in force, one sentence each. `steps` is the plan's own list, so a step reads as its title and never as its id. */
export function boxSettingsLines(s: BoxSettings, steps?: readonly Pick<BoxStepRow, "id" | "title">[]): string[] {
  const named = boxStepTitles(s.steps, steps);
  const hint = boxIsolationHint(s.min_isolation);
  return [
    `The box must be at least as isolated as: ${boxIsolationWords(s.min_isolation)}. A box that got less is deleted before any file is copied.`,
    ...(hint === "" ? [] : [hint]),
    `A run that names no steps does: ${named}.`,
    `The box asks to live ${s.scan_minutes} ${plural(s.scan_minutes, "minute", "minutes")}; the box-minute limits may shorten that.`,
  ];
}

/** boxRowLine is one sandbox row in the picker: short, because a closed picker shows nothing past it. The reason a row cannot run it is said in the page (boxRowNote), beside the picker. */
export function boxRowLine(r: BoxRowChoice): string {
  if (!r.eligible) return `${r.label}: cannot run this`;
  const mins = r.minutes && r.minutes > 0 ? `, ${r.minutes} box-${plural(r.minutes, "minute", "minutes")} left today` : "";
  return `${r.label}${r.connected ? "" : " (not connected)"}${mins}`;
}

/** boxRowNote is why a sandbox row cannot run the kind, or is not connected, in one sentence of the page ("" for a row that can run it and is connected). The server's reason names the row, so the label is not added. */
export function boxRowNote(r: BoxRowChoice): string {
  if (!r.eligible) return r.reason ? r.reason : `${r.label} cannot run this.`;
  return r.connected ? "" : `${r.label} is not connected on this machine.`;
}

// ---- a run's row ----

/** boxAnswered is how many of a run's steps gave an answer: a step that reported findings or reported none. A step that is unknown or did not run gave no answer, whatever the run did after it. */
export function boxAnswered(results: readonly Pick<BoxStepResult, "status">[] | undefined): number {
  return (results ?? []).filter((r) => r.status === "found" || r.status === "none_reported").length;
}

/**
 * boxProgress is the count of a box job. While it goes: the step going and how many steps are done. Once it ended and its steps are
 * known: how many of them gave an answer, because "2 of 2 steps done" over a step that did not run reads as a measurement it is not.
 */
export function boxProgress(b: Pick<BoxRun, "planned" | "done" | "current" | "phase"> & { results?: readonly Pick<BoxStepResult, "status">[] }): { pct: number; text: string } {
  const planned = Math.max(0, b.planned.length);
  const running = b.phase === "running";
  if (!running && b.results && b.results.length > 0) {
    const answered = Math.min(boxAnswered(b.results), planned);
    return { pct: planned > 0 ? Math.round((answered / planned) * 100) : 0, text: `${answered} of ${planned} ${plural(planned, "step", "steps")} answered` };
  }
  const done = Math.max(0, Math.min(b.done, planned));
  const pct = planned > 0 ? Math.min(100, Math.round((done / planned) * 100)) : 0;
  const now = b.current ? `; now ${boxStepTitle(b.current)}` : "";
  return { pct, text: `${done} of ${planned} ${plural(planned, "step", "steps")} done${running ? now : ""}` };
}

/** boxRunWhere is the run's one line of where it ran: Observer-run, in a box, on whose sandbox. */
export function boxRunWhere(b: Pick<BoxRun, "provider" | "subdir"> & Partial<Pick<BoxRun, "source" | "repo">>): string {
  const parts = ["Run by superbased", `in a box on ${b.provider ? b.provider : "a sandbox"}`];
  if (b.source === "repository" && b.repo) parts.push(`repository ${b.repo}`);
  else if (b.subdir) parts.push(`folder ${b.subdir}`);
  return parts.join(" · ");
}

/** boxSourceLine says where the files came from, for a repository run ("" for a folder): the address and the commit, as the person typed them. */
export function boxSourceLine(b: Pick<BoxRun, "source" | "repo" | "commit">): string {
  if (b.source !== "repository") return "";
  const commit = b.commit ? ` at commit ${b.commit.slice(0, 12)}` : "";
  return `Files fetched from ${b.repo || "a repository"}${commit}, in a box that reached only the git hosts.`;
}

/** boxCopyLine is what was copied for the run. */
export function boxCopyLine(b: Pick<BoxRun, "files" | "bytes" | "excluded"> & Partial<Pick<BoxRun, "scanned">>): string {
  if (b.files === 0 && b.bytes === 0) {
    // A run whose steps ran on this machine read files that were never copied: say how many were read, so "none copied" never reads as "none scanned".
    if (b.scanned && b.scanned > 0) return `No file was copied to a box; ${boxCount(b.scanned)} ${plural(b.scanned, "file was", "files were")} read on this machine.`;
    return "No file was copied to the box.";
  }
  return `Copied ${boxUploadLine({ files: b.files, bytes: b.bytes, excluded: b.excluded })}.`;
}

/** boxPostureLine is what the box was read back as and the rule's verdict, in the run row's words. */
export function boxPostureLine(p: BoxPosture | undefined): { text: string; tone: "neutral" | "warn" | "danger" } | null {
  if (!p) return null;
  const said: string[] = [];
  if (p.network) said.push(`network ${p.network}`);
  if (p.isolation) said.push(`isolation ${boxIsolationWords(p.isolation)}`);
  if (p.hosts && p.hosts.length > 0) said.push(`hosts ${p.hosts.join(", ")}`);
  const read = said.length > 0 ? `The sandbox reported the box as: ${said.join(", ")}.` : "The sandbox did not describe the box.";
  if (p.accepted) return { text: `${read} The box was accepted.`, tone: "neutral" };
  return { text: `${read} The box was refused${p.reason ? `: ${p.reason}` : ""}`, tone: "danger" };
}

/** boxMorePostureLines are the readings of the run, fetch and review boxes, one line each, naming the box. */
export function boxMorePostureLines(more: readonly BoxPosture[] | undefined): { text: string; tone: "neutral" | "warn" | "danger" }[] {
  const out: { text: string; tone: "neutral" | "warn" | "danger" }[] = [];
  for (const m of more ?? []) {
    const l = boxPostureLine(m);
    if (l) out.push({ text: `${boxKindWords(m.box)} ${l.text.charAt(0).toLowerCase()}${l.text.slice(1)}`, tone: l.tone });
  }
  return out;
}

/** The closed names of the boxes a run makes (secassess.BoxPostureRecord.Box). */
const BOX_KIND_WORDS: Readonly<Record<string, string>> = { run: "Run box:", fetch: "Fetch box:", review: "Review box:" };

function boxKindWords(box: string | undefined): string {
  return (box ? BOX_KIND_WORDS[box] : undefined) ?? "Scan box:";
}

/** boxCleanupLine is where the box ended up: deleted, or a leftover the person must look at. */
export function boxCleanupLine(b: Pick<BoxRun, "phase" | "boxes_gone" | "box_leftover"> & Partial<Pick<BoxRun, "more">>): { text: string; tone: "neutral" | "warn" } | null {
  if (b.box_leftover) return { text: "A box was not reported deleted by the sandbox. It is listed under leftovers in Terminals > Settings > Hosted sandboxes, where you can delete it.", tone: "warn" };
  if (b.phase === "running") return null;
  if (b.boxes_gone) return { text: (b.more?.length ?? 0) > 0 ? "Every box was deleted." : "The box was deleted.", tone: "neutral" };
  return null;
}

/**
 * boxFoundLine is what the steps reported, said only as far as they answered. When every step answered the count is the run's; when a step
 * is unknown or did not run, the count is of the steps that answered and the line says how many gave no answer, and when none answered it
 * shows no count at all: an unmeasured count never reads as zero.
 */
export function boxFoundLine(b: Pick<BoxRun, "planned" | "findings" | "results">): string {
  const rs = b.results ?? [];
  const total = Math.max(b.planned.length, rs.length);
  const answered = boxAnswered(rs);
  const plain = `${boxCount(b.findings)} ${plural(b.findings, "finding", "findings")} reported.`;
  const none = "No step gave an answer, so no count of findings is shown.";
  if (total === 0) return plain;
  // A run whose steps are not recorded still counts what it reported; it never reads zero for steps nobody saw answer.
  if (rs.length === 0) return b.findings > 0 ? plain : none;
  if (answered === total) return plain;
  if (answered === 0) return none;
  const silent = total - answered;
  const head = b.findings > 0 ? `${boxCount(b.findings)} ${plural(b.findings, "finding", "findings")} reported` : "None reported";
  return `${head} by the ${answered} ${plural(answered, "step", "steps")} that answered; ${silent} ${plural(silent, "step gave", "steps gave")} no answer.`;
}

/** boxEndLine is how a run ended and what it found, for the sentence under the row. */
export function boxEndLine(b: BoxRun): string {
  if (b.phase === "running") return "superbased is scanning in the box now. Stop ends the run, deletes the box and keeps what was found so far.";
  const why = b.stop_words && b.stop_words !== "" ? `The run ended because ${b.stop_words}.` : "The run ended.";
  const found = boxFoundLine(b);
  const tail = b.unwritable && b.unwritable > 0 ? ` ${boxCount(b.unwritable)} could not be written to the result files.` : "";
  const lost = b.checkpoint_lost ? " The checkpoint was too large to keep, so a daemon that stopped mid-run could not have reported the steps already done." : "";
  const incomplete = boxUnscannedOf(b) ? " The assessment is incomplete." : "";
  return `${why} ${found}${tail}${lost}${incomplete}`;
}

/** The closed words of a step's status for its pill (secassess.BoxStatus; a test pins the two). */
export const BOX_STATUS_LABELS: Readonly<Record<string, string>> = {
  found: "reported",
  none_reported: "none reported",
  unknown: "unknown",
  not_run: "not run",
  observed: "observed",
};

/** boxStatusLabel is a step status in words; a status the table does not hold reads as itself. */
export function boxStatusLabel(status: string): string {
  return BOX_STATUS_LABELS[status] ?? status;
}

/** The tone a step's status takes: findings are a flag, an unknown or skipped step is a caution (never read as nothing found), none reported is neutral. */
export function boxStatusTone(status: string): "neutral" | "warn" {
  return status === "unknown" || status === "not_run" || status === "found" ? "warn" : "neutral";
}

/** The closed reasons a step did not read a file, as a phrase that follows a count (secassess.BoxSkip*; a test pins the ids). A reason the table does not hold reads as itself, with its underscores as spaces. */
export const BOX_SKIP_WORDS: Readonly<Record<string, string>> = {
  too_large: "over the size limit",
  binary: "binary",
  unreadable: "not plain files, or changed while read",
  partially_parsed: "not parsed in full by the program",
};

/** boxSkippedLine says how many files a step did not read and why ("3 files were not read in full (2 over the size limit, 1 binary)"), or "" when it read every one. It is the same fact the status carries as "in N of M files", with the reasons; a count is shown whatever it is. */
export function boxSkippedLine(skipped: Record<string, number> | undefined): string {
  const parts = Object.entries(skipped ?? {})
    .map(([reason, n]) => [reason, Math.trunc(Number(n))] as [string, number])
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  if (parts.length === 0) return "";
  const total = parts.reduce((a, [, n]) => a + n, 0);
  const named = parts.map(([reason, n]) => `${boxCount(n)} ${BOX_SKIP_WORDS[reason] ?? reason.replace(/_/g, " ")}`);
  return `${boxCount(total)} ${plural(total, "file was", "files were")} not read in full (${named.join(", ")})`;
}

/** boxStepLine is one judged step: its title and the status in the server's words (which carry "in N of M files" when the step read fewer files than it was given), then how many files it did not read and why, then how many reported findings were not used (a self-test that did not come back, a place the files do not have), so a file or a finding left out of the step is never left out of the line, and last the server's advice for the reason ("Plan a run on a smaller folder.") as a sentence of its own. */
export function boxStepLine(r: Pick<BoxStepResult, "title" | "words" | "engine" | "version" | "seconds" | "ignored" | "dropped" | "skipped" | "advice"> & Partial<Pick<BoxStepResult, "model" | "cost_words" | "host_words">>): string {
  const prog = r.engine ? ` (${r.engine}${r.version ? ` ${r.version}` : ""})` : "";
  const took = r.seconds && r.seconds > 0 ? `, ${r.seconds} s` : "";
  const skipped = boxSkippedLine(r.skipped);
  const files = skipped ? `, ${skipped}` : "";
  const unused = Math.max(0, r.ignored ?? 0) + Math.max(0, r.dropped ?? 0);
  const left = unused > 0 ? `, ${boxCount(unused)} reported ${unused === 1 ? "finding was" : "findings were"} not used (the report says why)` : "";
  const advice = r.advice ? `. ${r.advice}` : "";
  const model = r.model ? ` (model ${r.model})` : "";
  const cost = r.cost_words ? ` ${r.cost_words}` : "";
  const host = r.host_words ? ` ${r.host_words}` : "";
  return `${r.title}${prog}${model}: ${r.words}${took}${files}${left}${advice}${cost}${host}`;
}

// ---- what the import left out ----

/** The closed reasons a result of the findings file is not imported, as a phrase that follows a count: the preparation's own refusals (secassess.PrepareSARIF) and the import's location refusals. A reason the table does not hold reads as itself, with its underscores as spaces. */
export const BOX_LEFT_OUT_REASONS: Readonly<Record<string, string>> = {
  duplicate: "repeated another result's rule, file and line",
  no_rule_id: "had no usable rule id",
  bad_rule_id: "had a rule id the import does not take",
  no_location: "had no place in the code",
  foreign_base_id: "named a place outside the project",
  outside_project_root: "named a place outside the project",
  empty_uri: "named no file",
  empty: "named no file",
  uri_too_long: "named a path that is too long",
  path_too_long: "named a path that is too long",
  control_character: "named a path with a control or hidden character",
  bad_characters: "named a path with a control or hidden character",
  query_or_fragment: "named a path with a ? or a #",
  absolute_or_remote: "named an absolute or remote path",
  absolute_without_scheme: "named an absolute or remote path",
  remote_uri: "named an absolute or remote path",
  parent_segment: "named a path with ..",
  path_traversal: "named a path with ..",
  backslash: "named a path with a backslash",
  bad_encoding: "named a path that is not valid text",
  line_out_of_range: "named a line number out of range",
};

function leftOutWords(reason: string): string {
  return BOX_LEFT_OUT_REASONS[reason] ?? reason.replace(/_/g, " ");
}

function sumCounts(m: Record<string, number> | undefined): number {
  return Object.values(m ?? {}).reduce((a, n) => a + Math.max(0, n), 0);
}

function sortedCounts(m: Record<string, number> | undefined): [string, number][] {
  return Object.entries(m ?? {})
    .filter(([, n]) => n > 0)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

/** boxLeftOutLine says, for an imported box run, how many results of its findings file were not imported and why, or "" when every one was. The file holds every finding the report holds (findings are never capped), so what is left is only what cannot be recorded as a finding: a result repeating another's rule, file and line, one with no usable place, one the parse could not read. The count is shown whatever it is; nothing is left out silently. A run whose import failed or was not made says so in its own line. */
export function boxLeftOutLine(imp: Pick<AssessImport, "outcome" | "prepared" | "prep_refused" | "dropped" | "findings" | "refused"> | null | undefined): string {
  if (!imp || imp.outcome !== "imported") return "";
  const dropped = Math.max(0, imp.dropped ?? 0);
  const total = Math.max(0, imp.prepared) + sumCounts(imp.prep_refused) + dropped;
  const left = total - Math.max(0, imp.findings);
  if (left <= 0) return "";
  const parts: string[] = [];
  for (const [reason, n] of sortedCounts(imp.prep_refused)) parts.push(`${boxCount(n)} ${leftOutWords(reason)}`);
  if (dropped > 0) parts.push(`${boxCount(dropped)} could not be read`);
  for (const [reason, n] of sortedCounts(imp.refused)) parts.push(`${boxCount(n)} ${leftOutWords(reason)} when recorded`);
  const named = sumCounts(imp.prep_refused) + dropped + sumCounts(imp.refused);
  if (left > named) parts.push(`${boxCount(left - named)} past a limit of the import`);
  return `The findings file held ${boxCount(total)} ${plural(total, "result", "results")}; ${boxCount(imp.findings)} ${plural(imp.findings, "was", "were")} imported. ${boxCount(left)} ${plural(left, "was", "were")} not: ${parts.join(", ")}.`;
}

// ---- extra hosts ----

/** One host beyond a box's strict list, the box it is for and why (internal/secassess/box_hosts.go). */
export type BoxExtraHost = { host: string; box: string; group: string; why: string };

/** The extra hosts, as internal/secassess/box_hosts.go names them (a test reads that file). */
export const BOX_EXTRA_HOSTS: readonly string[] = ["proxy.golang.org", "sum.golang.org", "gitlab.com", "bitbucket.org"];

/** Why each extra host is there, as internal/secassess/box_hosts.go says it. */
export const BOX_EXTRA_HOST_WHY: Readonly<Record<string, string>> = {
  "proxy.golang.org": "Go modules for your tests",
  "sum.golang.org": "Go modules for your tests",
  "gitlab.com": "to fetch your repository from GitLab",
  "bitbucket.org": "to fetch your repository from Bitbucket",
};

/** The setting that switches the extra hosts off for every run. */
export const BOX_EXTRA_HOSTS_SETTING = "security.assessments.box_extra_hosts";

/** Whether h is one of the extra hosts. */
export function boxIsExtraHost(h: string): boolean {
  return BOX_EXTRA_HOSTS.includes(h.trim().toLowerCase());
}

/**
 * The profile editor's note on a list of hosts that holds extra hosts: which ones and why, and how to
 * switch them off. "" when the list holds none.
 */
export function boxExtraHostsNote(hosts: readonly string[] | undefined): string {
  const order: string[] = [];
  const by: Record<string, string[]> = {};
  for (const raw of hosts ?? []) {
    const h = raw.trim().toLowerCase();
    const why = BOX_EXTRA_HOST_WHY[h];
    if (!why) continue;
    if (!by[why]) {
      by[why] = [];
      order.push(why);
    }
    if (!by[why].includes(h)) by[why].push(h);
  }
  if (order.length === 0) return "";
  const parts = order.map((why) => `${by[why].join(", ")} (${why})`).join("; ");
  return `Allowed: ${parts}. A box assessment uses each only where it applies; switch them off for one run in its plan, or for every run in Settings, Code security.`;
}

/** boxReachedHosts is the hosts a box of the plan reaches: its profile's, without the extra hosts this run does not allow it. */
export function boxReachedHosts(box: Pick<BoxPlan, "extra_hosts">, which: "run" | "fetch", profileHosts: readonly string[] | undefined): string[] {
  const allowed = (box.extra_hosts?.allowed ?? []).filter((e) => e.box === which).map((e) => e.host);
  return (profileHosts ?? []).filter((h) => !boxIsExtraHost(h) || allowed.includes(h.trim().toLowerCase()));
}

/** boxExtraHostsWords is the plan's sentence on the extra hosts ("" when it says none). */
export function boxExtraHostsWords(box: Pick<BoxPlan, "extra_hosts">): string {
  return box.extra_hosts?.words ?? "";
}

/** boxExtraHostsReportLine is what a run's row says of the extra hosts its boxes reached ("" for a run with a single box and none to say). */
export function boxExtraHostsRunLine(b: Pick<BoxRun, "extra_hosts" | "extra_hosts_off"> & Partial<Pick<BoxRun, "more">>): string {
  const hosts = b.extra_hosts ?? [];
  if (hosts.length > 0) return `Extra hosts beyond the strict list that this run allowed: ${hosts.map((h) => `${h.host} (${h.why})`).join(", ")}.`;
  if (b.extra_hosts_off && (b.more?.length ?? 0) > 0) return "Extra hosts were switched off for this run: every box reached only its strict list.";
  return "";
}

// ---- the profiles, the repository and the review ----

/** boxProfilesMissing is the saved profiles this plan's boxes are made from that are not on the sandbox yet, in the order the page lists them (only a profile the plan read: one it did not need is not missing). */
export function boxProfilesMissing(box: Pick<BoxPlan, "run" | "fetch" | "run_box" | "fetch_box">): BoxProfile[] {
  const out: BoxProfile[] = [];
  if (box.run_box && box.run && box.run.known !== false && !box.run.exists) out.push(box.run);
  if (box.fetch_box && box.fetch && box.fetch.known !== false && !box.fetch.exists) out.push(box.fetch);
  return out;
}

/** boxReviewProvider is the provider the form picked, as the plan lists it (undefined until one is picked). */
export function boxReviewProvider(box: Pick<BoxPlan, "review">, form: Pick<BoxForm, "reviewProvider">): BoxReviewProvider | undefined {
  return (box.review?.providers ?? []).find((p) => p.id === form.reviewProvider);
}

/** boxReviewChoices is the providers a review box can call: a provider whose models answer only its own client is listed by the server and never offered. */
export function boxReviewChoices(box: Pick<BoxPlan, "review">): BoxReviewProvider[] {
  return (box.review?.providers ?? []).filter((p) => !p.free);
}

/** boxReviewProfileOffer is the picked provider when its review profile is missing and the sandbox can make it now (the key is bound to its host). */
export function boxReviewProfileOffer(box: Pick<BoxPlan, "review">, form: Pick<BoxForm, "reviewProvider" | "steps">): BoxReviewProvider | undefined {
  if (!boxReviews(form.steps ?? [])) return undefined;
  const p = boxReviewProvider(box, form);
  return p && p.can_offer_profile ? p : undefined;
}

/** boxWaitingFor is what the steps the form chose still need from the person, in one sentence ("" when nothing is missing). The server's rules say the same with their own codes; this orders the sentences beside the button. */
export function boxWaitingFor(box: Pick<BoxPlan, "steps" | "review" | "request"> | undefined, form: BoxForm): string {
  if (!box) return "";
  const steps = formSteps(form, box);
  if (steps.includes("tests") && (form.testCommand ?? "").trim() === "") return "Type the test command.";
  if (steps.includes("dast") && ((form.appStart ?? "").trim() === "" || (form.appPort ?? "").trim() === "")) return "Type how to start the app and its port.";
  if (boxRunsCode(steps) && !form.runConfirm) return "Tick that your project's code runs in a box.";
  if (steps.includes("dast") && !form.dastAccept) return "Tick that you accept an active scan of the app inside the box.";
  if (form.source === "repo" && ((form.repoUrl ?? "").trim() === "" || (form.commit ?? "").trim() === "")) return "Type the repository address and the full commit.";
  if (boxReviews(steps)) {
    if (!form.reviewProvider) return "Choose the provider of the model that writes the review.";
    if ((form.reviewModel ?? "").trim() === "") return "Choose or type the model that writes the review.";
    const p = boxReviewProvider(box, form);
    if (p && !form.reviewConfirm) return `Tick that the selected files go to ${p.host}.`;
  }
  return "";
}

/** One profile the sandbox made, found or could not make (the answer of the profile offer). */
export type BoxProfileOffer = { name: string; created?: boolean; existed?: boolean; problem?: string; left?: string[]; added?: string[]; updated?: boolean };

/** boxProfileOfferWords is what creating the profiles did, in one paragraph: a profile made without the hosts the organization's network list does not allow says which, so the plan's hosts are no surprise. */
export function boxProfileOfferWords(profiles: BoxProfileOffer[] | null | undefined): string {
  return (profiles ?? [])
    .map((p) => {
      if (p.problem) return `${p.name}: ${p.problem}`;
      if (p.created && p.left && p.left.length > 0) return `${p.name}: created without ${p.left.join(", ")}, which your organization's network list does not allow. A box from it reaches only the other hosts.`;
      if (p.updated && p.added && p.added.length > 0) {
        const left = p.left && p.left.length > 0 ? ` Left out ${p.left.join(", ")}, which your organization's network list does not allow.` : "";
        return `${p.name}: was already there; added ${p.added.join(", ")}. A run uses each only where it applies, and you can switch them off.${left}`;
      }
      if (p.left && p.left.length > 0) return `${p.name}: was already there; it does not reach ${p.left.join(", ")}, which your organization's network list does not allow.`;
      return p.created ? `${p.name}: created.` : `${p.name}: was already there.`;
    })
    .join(" ");
}

/** boxFetchWords is the sentence under the repository inputs: what the fetch does and which hosts it reaches. */
export function boxFetchWords(box: Pick<BoxPlan, "fetch" | "extra_hosts">): string {
  const hosts = boxReachedHosts(box, "fetch", box.fetch?.hosts);
  const reach = hosts.length > 0 ? `a box that reaches only ${hosts.join(", ")}` : "a box that reaches only the git hosts you listed";
  return `Observer fetches that commit in ${reach}, brings the files back, deletes that box, then copies them into the scan box, which has no network. None of the repository's code runs in the fetch box.`;
}

/** boxRunReachWords is the sentence about what the run box can reach: the network the sandbox derives for its profile, so a host added to the profile is a host the box reaches. */
export function boxRunReachWords(box: Pick<BoxPlan, "run" | "extra_hosts">): string {
  const hosts = boxReachedHosts(box, "run", box.run?.hosts);
  if (box.run?.network === "open") return "The run box reaches the whole internet, because its profile allows it.";
  if (hosts.length === 0) return "The run box reaches no host.";
  return `The run box reaches only ${hosts.join(", ")}.`;
}
