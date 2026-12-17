// secAssess is the Code security Overview's "Security assessments" card model
// (plan of record docs/plans/security-assessments-module-plan-2026-11-13.md,
// sections 4 and 6): the shapes of GET /api/security/assessments, /plan, the
// task the New terminal dialog is opened with, and the words of a run's
// state, import outcome and cloud boundary. Pure: no fetch, no React.
//
// Nothing here decides a rule. The server's own rules (E1 to E10) say whether
// a launch may start; this file only carries the answer and the sentences.

import type { NewTerminalTask, TaskLaunchResponse, TaskNotice } from "./terminalTask.ts";
import type { Tone } from "../../../shared/lib/tone.ts";
import { CODE_SECURITY_SETTINGS } from "./codeSecuritySettings.ts";
import { fixRowOf } from "./secAssessFixes.ts";
import { PLACES } from "./settingsPlaces.ts";
import type { ErrorNote } from "./needsSetting.ts";
import { pickerProjects, type PickerSourceRow } from "./codeSecurity.ts";
import type { BoxPlan, BoxRun } from "./secAssessBox.ts";
import type { ApiPlan, ApiRunInfo } from "./secAssessApi.ts";
import type { LLMRTPlan, LLMRTRunner } from "./secAssessLLMRT.ts";

export const ASSESS_LIST_PATH = "/api/security/assessments";
export const ASSESS_PLAN_PATH = "/api/security/assessments/plan";
export const ASSESS_LAUNCH_PATH = "/api/security/assessments/launch";
export const ASSESS_REPORT_PATH = "/api/security/assessments/report";
export const ASSESS_IMPORT_PATH = "/api/security/assessments/import";
export const ASSESS_REQUEST_PATH = "/api/security/assessments/request";
export const ASSESS_CANCEL_PATH = "/api/security/assessments/cancel";
export const ASSESS_STOP_PATH = "/api/security/assessments/stop";
export const ASSESS_DELETE_DATA_PATH = "/api/security/assessments/delete-data";
export const ASSESS_VALIDATE_PATH = "/api/security/assessments/validate";
export const ASSESS_MODEL_PATH = "/api/security/assessments/model";
export const ASSESS_FIX_PATH = "/api/security/assessments/fix";
export const ASSESS_REPLAY_PATH = "/api/security/assessments/replay";
/** The route a person's click on "Run a second pass" posts to (the pen test's second pass). */
export const ASSESS_SECOND_PASS_PATH = "/api/security/assessments/second-pass";

/** The route a person's click on "Not reproduced by one replay" posts to (lane A6). */
export const ASSESS_CLOSE_PATH = "/api/security/assessments/close";
/** ASSESS_REOPEN_PATH opens a finding again that a replay closed (a person's click, same confirm token as the close). */
export const ASSESS_REOPEN_PATH = "/api/security/assessments/reopen";
export const ASSESS_EXPORT_PATH = "/api/security/assessments/export";

/** The reference tally of a validation (what Observer found when it looked at each reference). */
export type AssessRefTally = {
  found: number;
  exists: number;
  claimed_not_found: number;
  missing: number;
  invalid: number;
  unchecked: number;
};

/** The outcome of the last validation of a run's assessment.json. */
export type AssessValidation = {
  /** valid | partial | invalid. */
  state: string;
  at: string;
  /** The closed reason code of a refused file. */
  fatal?: string;
  /** Validated before the run ended. */
  anyway?: boolean;
  /** assessment.json changed after this validation. */
  stale?: boolean;
  refs: AssessRefTally;
  /** The match window the references were checked under (setting ref_match_window_lines); absent for a check that predates it. */
  ref_window_lines?: number;
  /** References whose quoted text hiding secrets changed, and that did not read found. */
  ref_text_hidden?: number;
  issues?: number;
  refused?: number;
};

/** The time box, deadline action and git check in force for a run (the plan's
 *  "settings in force"; docs/plans/security-assessments-depth-plan-2026-11-14.md W0). */
export type AssessLimits = {
  time_box_minutes: number;
  /** stop_button | auto_close. */
  time_box_action: string;
  boundary_audit: boolean;
  /** How this kind's git check reads a change (strict, untracked_reported, not_audited). */
  audit_policy: string;
  /** What the git check cannot see, in a sentence. */
  audit_limits: string;
  /** Set when the time box is longer than the relaxation window. */
  relaxation_note?: string;
  /** Pen test and red team: the most requests the agent is told to send (depth plan W4.6). */
  request_budget?: number;
  /** Pen test and red team: the most requests a second the agent is told to send. */
  pace_rps?: number;
};

/** One kind of assessment (the server's kind table row). */
export type AssessKind = {
  id: string;
  /** The kind has guardrails a run may ask to lift (docs/plans/security-assessments-module-plan-2026-11-13.md section 13). */
  relaxable?: boolean;
  title: string;
  summary: string;
  /** The badge words ("Read-only", "Sandboxed", "Your cloud session", "Partial", "Not agent-shaped"). */
  mode: string;
  /** false: there is no agent-shaped launch (reason and pointer say why and where to look). */
  launchable: boolean;
  reason?: string;
  pointer?: string;
  /** "optional" | "required" | "na". */
  sandbox: string;
  /** "none" | "required". */
  target: string;
  files: string[];
  note?: string;
  /** Why a launch of this kind cannot start on this machine right now ("" when nothing blocks it). */
  blocked?: string;
  blocked_code?: string;
  /** The red team: the kind asks for an objective and a chain of steps. */
  exercise?: boolean;
  /** The retest: started from an earlier run's findings in its model view, never from the card. */
  from_run?: boolean;
  /** Observer runs the kind itself (the LLM red team): no agent, no terminal and no sandbox. */
  runner?: boolean;
  /** Why a runner kind cannot be planned now ("" or absent when it can). */
  disabled?: string;
  /** The box assessment's closed refusal code for `disabled` (box_off, box_no_sandbox ...), so the card links the reason to its fix. */
  disabled_code?: string;
  /** Observer runs the kind itself in a box on a remote sandbox the person chose (the box assessment): no agent and no terminal either. */
  box?: boolean;
  /** Observer sends the API access test's requests itself, from this machine, to the person's own app: no agent, no terminal, no sandbox. */
  apitest?: boolean;
  /** The target is an app lane the run starts nothing behind (the agent-driven LLM red team). */
  endpoint?: boolean;
  /** The id of the kind whose dialog offers this one as a mode; the card does not list such a kind. */
  mode_of?: string;
  /** The kind takes up to `max_targets` local addresses of one project in one run (the pen test, beta). */
  multi_target?: boolean;
  /** The most addresses one run takes. The server's one constant: the form never writes its own number. */
  max_targets?: number;
  /** Why there is a limit, in plain words, shown where a person tries to add one more. */
  max_targets_why?: string;
  /** The kind has a switch for letting the agent use its own sub-agents (the pen test, beta). Off by default, every run. */
  sub_agents?: boolean;
  /** Why the switch is off, in plain words: the benchmark that would show whether sub-agents help has not been run. The server's words. */
  sub_agents_off_why?: string;
  /** What has not been tested yet about sub-agents, beside the beta mark. The server's words. */
  sub_agents_beta?: string;
  /** The sentence the confirmation gains when the switch is ticked. The server's words. */
  sub_agents_confirm?: string;
};

/** One address of a run of several, as the plan and the runs list show it: the name the person gave it (or the default for its position), its normalized URL and its port. */
export type AssessAddress = { name: string; url: string; port: number };

/** One further address of the form: what the person typed, and the start choice for it ("" lets Observer pick the plan that listens on its port, ASSESS_NONE says none, anything else is a plan's choice or a typed command). */
export type AssessMoreAddress = { name: string; url: string; start?: string };

/** The beta mark of the several-addresses control and the one sentence about what has not been tested yet. Beta loosens no rule: every address keeps the local-only rules and the guard. */
export const ASSESS_SEVERAL_BETA = "beta";
export const ASSESS_SEVERAL_BETA_WORDS =
  "A pen test against several addresses has not yet been run with a real model, only with the scripted stand-in agent. Every safety rule applies to each address as it does to one.";

/** The beta mark and the label of the sub-agents switch (lane A7, step 2). The longer words, the reason it is off and what has not been tested, are the server's (`kind.sub_agents_off_why`, `kind.sub_agents_beta`). */
export const ASSESS_SUB_AGENTS_BETA = "beta";
export const ASSESS_SUB_AGENTS_LABEL = "Let the agent use its own sub-agents";

/** assessSubAgentsRunLine is the line a run's details, its findings' context and its exports carry when the person let the agent use its own sub-agents (a beta choice); "" for a run that did not. */
export function assessSubAgentsRunLine(run: { sub_agents?: boolean } | null | undefined): string {
  return run?.sub_agents === true ? "Sub-agents: allowed for this run (beta). Each had to send its requests through the same request helper, so the budget, the pace and the log are the run's own." : "";
}

/** What the derivation of a model's findings did: how many candidates it
 *  considered, how many it kept, and why each of the others was not imported. */
export type AssessDerived = {
  considered: number;
  kept: number;
  no_location?: number;
  under_min_band?: number;
  duplicate?: number;
  over_cap?: number;
  over_ceiling?: number;
  /** The settings the derivation ran under. */
  min_band?: string;
  cap?: number;
  dedup?: boolean;
};

export type AssessImport = {
  at: string;
  /** "imported" | "no_findings" | "failed" | "unavailable". */
  outcome: string;
  reason?: string;
  prepared: number;
  prep_refused?: Record<string, number>;
  dropped?: number;
  findings: number;
  new: number;
  with_lineage: number;
  refused?: Record<string, number>;
  truncated?: boolean;
  /** A box run's dependency and infrastructure findings left out because a scan on this machine already holds them. */
  known?: number;
  /** Set for the import of a checked model. */
  derived?: AssessDerived;
};

/** What the agent's cloud command list held, by class. */
export type AssessCloud = {
  read_only: number;
  secret_material: number;
  mutating: number;
  unknown: number;
};

/** The consent route of one relaxation row, decided by the server's table. */
export type AssessRoute = "self" | "org_request" | "not_needed" | "refused";

/** One guardrail row of the plan (the server's relaxation table plus the route it decided). */
export type AssessRelaxRow = {
  /** The guard rule id ("R-179"), or "tier" for the sandbox network row. */
  key: string;
  /** "rule" | "tier". */
  type: string;
  title: string;
  /** What lifting it allows, in words. */
  lifts: string;
  /** Why this kind may ask. */
  why: string;
  route: AssessRoute;
  /** The consent-table row that decided ("C3", "T2"). */
  row: string;
  /** The refusal code of a row that is not offered. */
  code?: string;
  /** The sentence that says who consents, or why the row is not offered. */
  reason: string;
  /** For a row that is not offered because a switch is off: the Code security setting to turn on (a config key the settings table holds). */
  setting?: string;
  ticked: boolean;
};

/** The relaxations part of the plan. */
export type AssessRelaxPlan = {
  /** "managed" | "individual" | "unresolved". */
  tenancy: string;
  /** "session" | "project" | "org". */
  scope: string;
  scope_words: string;
  /** The hard cap of one run's approval, in minutes. */
  minutes: number;
  /** The run writes audit rows to the org rail. */
  reported: boolean;
  report_row: string;
  enrolled: boolean;
  tier_live: string;
  tier_hosts: string[];
  rows: AssessRelaxRow[];
  /** The boundary lines the prompt gains with the ticked rows. */
  lines: string[];
};

/** One rule of a held run and where the organization's answer stands. */
export type AssessHeldRule = {
  rule: string;
  /** waiting | approved | narrower | declined | lapsed | queued. */
  state: string;
  grant_id?: number;
  request_id?: number;
  why?: string;
};

/** A held run's live answer, read from the node's verified grant cache. */
export type AssessHeld = {
  at: string;
  /** Every rule has a grant in force that covers the run. */
  ready: boolean;
  rules: AssessHeldRule[];
};

/** One relaxation recorded on a run. */
export type AssessRunRelax = {
  key: string;
  type: string;
  route: string;
  /** pending_bind | active | org_grant | not_bound | existing | lost | failed | ended | tier. */
  state: string;
  scope?: string;
  approval_id?: number;
  grant_id?: number;
  expires_at?: string;
  end_reason?: string;
  note?: string;
  hosts?: string[];
};

export type AssessRun = {
  id: string;
  created_at: string;
  kind: string;
  kind_title: string;
  tool: string;
  project_root_hash: string;
  project_name: string;
  handle?: string;
  /** When the agent was started (the launch was confirmed); with ended_at it says how long the run lasted. */
  started_at?: string;
  /** The session Observer recorded from an agent run that ended with no result, when one began inside the run's own window. */
  session_id?: string;
  /** Observer looked for that session and could read its own record: with no session_id, none was recorded. */
  session_checked?: boolean;
  seeded: boolean;
  sandboxed: boolean;
  backend?: string;
  tier?: string;
  target?: string;
  /** A run of several addresses names every one, the main one first; absent for one address. */
  targets?: AssessAddress[];
  /** The developer let the agent use its own sub-agents on this run (a beta choice); absent means no. */
  sub_agents?: boolean;
  /** started | ended_empty | report_ready | model_ready | validated | invalid | findings_ready | imported | no_findings | import_failed | import_unavailable. */
  state: string;
  files: { report: boolean; sarif: boolean; commands: boolean; model?: boolean };
  /** The result contract the run was launched under; absent is the SARIF contract. */
  contract?: string;
  /** The last validation of the run's assessment.json. */
  validation?: AssessValidation;
  report_bytes: number;
  cloud?: AssessCloud;
  boundary_crossed?: boolean;
  import?: AssessImport;
  project_gone?: boolean;
  /** held (waiting for the organization), started or cancelled. */
  phase?: string;
  /** The held run's live answer. */
  held?: AssessHeld;
  relax?: AssessRunRelax[];
  relax_minutes?: number;
  /** The run writes audit rows to the org rail. */
  reported?: boolean;
  tenancy?: string;
  ended_at?: string;
  /** Verdicts the run's relaxations changed: exact for a local approval, approx for an org grant. */
  relaxed?: { exact: number; approx: number };
  /** The time box recorded at launch, in minutes (absent on a run recorded before time boxes). */
  time_box_minutes?: number;
  /** stop_button | auto_close, as recorded at launch. */
  time_box_action?: string;
  deadline?: string;
  /** The run is (or ended) past its deadline. */
  over_time_box?: boolean;
  /** The run has a terminal that has not ended: Stop applies. */
  can_stop?: boolean;
  /** Pen test: what the run's second pass is doing or did, in the server's words; absent for a kind with none. */
  second_pass?: AssessSecondPassRun;
  /** terminal_gone | time_box | stopped. */
  end_why?: string;
  /** The git check: no_change | changed | partly_checked | could_not_check | not_audited | not_checked | pending | unrecorded.
   *  partly_checked: nothing changed in the files that could be compared, but some changed files could not be
   *  (more than 400 paths changed, or a file could not be read in time, is a folder or is over 32 MiB). */
  audit?: string;
  audit_words?: string;
  audit_at?: string;
  /** What the git check cannot see. */
  audit_limits?: string;
  /** The run has stored evidence that Delete removes. */
  has_data?: boolean;
  /** Threat model: the places the run was scoped to and the developer's note (absent: the whole project). */
  scope?: { paths: string[]; note?: string };
  /** Threat model: the earlier checked run the new model is compared with once it is checked. */
  previous_run?: string;
  /** How that comparison went, once the model was checked: ok | previous_missing (the earlier run's
   *  checked copy is gone, was too large to keep or is not a threat model) | too_large (the comparison
   *  did not fit the stored copy). Absent until the model has been checked. */
  compare_state?: string;
  /** The run has a stored, checked copy of its model to open. The server leaves the key out when there is none (a
   *  validation stays on the row after Delete evidence), so only true means there is one. */
  has_model?: boolean;
  /** Pen test and red team: the environment-files mode that was in force for the run (mask reads warn where the
   *  run's sandbox could not hide files), and the closed reason when it did (ASSESS_MASK_DOWNGRADE). */
  secret_mode?: string;
  secret_mode_why?: string;
  /** What the workspace secret mask covered once the box had started; absent when the launch did not ask for it. */
  secret_mask?: AssessMask;
  /** Red team: the developer's own objective, as it was cleaned for the task. Text, never markup. */
  objective?: string;
  /** Retest: the earlier run it replays, and the findings it was asked to replay. */
  retest_of?: string;
  retest_findings?: string[];
  /** An Observer-run job (the LLM red team): the target in closed words, the plan's size and the live count. */
  runner?: LLMRTRunner;
  /** A box assessment: the sandbox it ran on, the steps and what each said, what the box was read back as and whether it was deleted. */
  box?: BoxRun;
  /** An API access test: the file, the address, the accounts' labels (each token is in the keychain) and the counts. It is also a runner run. */
  api?: ApiRunInfo;
};

/** What the sandbox's workspace secret mask covered for a run: counts and closed reasons, never a path.
 *  `partial` says some environment or key files may still be readable inside the box (some places could not be
 *  covered, or nothing was reported); `words` is the server's sentence for it (decision D32). */
export type AssessMask = {
  reported: boolean;
  masked: number;
  complete: boolean;
  gaps: number;
  reasons?: { id: string; count: number; words: string }[];
  words: string;
  partial: boolean;
};

/** GET /api/security/assessments. */
export type AssessList = {
  kinds: AssessKind[];
  runs: AssessRun[];
  /** The SARIF import is selected on this node. */
  import_available: boolean;
  /** This dashboard can start a terminal at all. */
  launch: boolean;
  /** The run record exists but cannot be read: the empty list is not "no runs". */
  runs_unreadable?: boolean;
  /** The closed reason code of an unreadable record (run_record_unreadable). */
  runs_error?: string;
  /** The path of the run record, given while it cannot be read. */
  runs_file?: string;
};

export type AssessCandidate = {
  url: string;
  name?: string;
  /** Where the address was read from (a project file), when the server says. */
  source?: string;
};

/** A typed scope path the server refused, with its plain reason. */
export type AssessScopeRefusal = { path: string; reason: string };

/** The threat model's scope (depth plan W3.3): the project's top-level
 *  directories to pick from, and the scope the server accepted. */
export type AssessScope = {
  /** The project's top-level directories, the picker's choices. */
  dirs: string[];
  /** The effective validated paths (the subset the server accepted). */
  paths: string[];
  /** The effective, cleaned note. */
  note: string;
  refused?: AssessScopeRefusal[];
  max_paths: number;
  max_note: number;
};

/** What the task carries about the project (depth plan W3.2): the digest's
 *  setting, the sections it holds and its size. */
export type AssessGrounding = {
  /** full | without_findings | off. */
  mode: string;
  /** The section ids rendered (languages, manifests, infra, spec, dependencies, ai, start, findings). */
  sections: string[];
  /** The digest's size inside the task, in bytes. */
  bytes: number;
  /** Strings left out (characters the task does not accept, or the size cap). */
  dropped: number;
  /** The project shows signs of being an AI application. */
  ai_app: boolean;
};

/** One earlier checked threat model of this project the new one can be compared with. */
export type AssessPreviousOption = { id: string; created_at: string; scope?: string[] };

/** The comparison with an earlier run (depth plan W3.4). Observer puts nothing
 *  from the earlier run in the task; the task asks the agent not to open other
 *  runs' folders, which is a request and not a barrier. */
export type AssessPrevious = {
  /** Checked threat models of this project, newest first. */
  options: AssessPreviousOption[];
  /** The run id chosen ("" is none). */
  selected: string;
  /** The server's own default pick ("" is none). */
  default_run: string;
  /** One sentence on what the earlier run's files mean for the agent (see ASSESS_PREVIOUS_NOTE). */
  note: string;
};

/** One way the project says its development server starts (depth plan W4.1). */
export type AssessStartPlan = {
  command: string;
  /** What the dialog sends back as `start` to pick this plan. It equals `command` when `cwd` is
   *  empty; a plan that runs in a subfolder has its own choice string. Absent on an older server:
   *  then the command is the choice. */
  choice?: string;
  /** The folder, relative to the project, the command runs in ("" or absent: the project's own). */
  cwd?: string;
  port?: number;
  /** Where the command was read from. */
  source: string;
  /** Declared steps that run first (a migrate or seed). They run only when the developer opts in
   *  (AssessStart.prepare), because they can change local data in the project. */
  prepare?: string[];
  /** Services the application names that the sandbox cannot start. */
  needs?: string[];
};

/** The start command part of a pen test or red team plan. */
export type AssessStart = {
  /** Most likely first. */
  plans: AssessStartPlan[];
  /** The choice string in force ("" is none): a plan's `choice` (its `command` when it has none), or
   *  the command the developer typed. */
  selected_command: string;
  /** The text for the input (the effective command). */
  edit: string;
  /** The developer typed it. */
  edited: boolean;
  /** The developer opted in to the selected plan's preparation steps (default false). */
  prepare?: boolean;
  /** Why a typed command was refused, in plain words. */
  error?: string;
  /** No plan could be read from the project's files. */
  none_found: boolean;
  /** The project names start commands but none was chosen for the developer (the likeliest one is no well-known program), so the dialog asks. */
  not_preselected?: boolean;
  /** A run of several addresses: the start choice in force for each, the main one first (the fields above are the main one's). */
  addresses?: AssessAddressStart[];
};

/** The start choice in force for one address of a run of several. */
export type AssessAddressStart = {
  name: string;
  port: number;
  selected_command: string;
  edit: string;
  edited: boolean;
  error?: string;
  not_preselected?: boolean;
};

/** A fact noticed before the run starts: advice, never a refusal. */
export type AssessPreflightNote = { id: string; level: "likely_fails" | "warn" | "info" | string; text: string };

/** One tool the task may use inside the sandbox. */
export type AssessToolRow = {
  id: string;
  purpose: string;
  command: string;
  /** null: Observer could not tell. */
  present: boolean | null;
  /** Rule R-179 may ask the developer before it runs. */
  guarded: boolean;
  /** What the agent does without it. */
  fallback: string;
};

/** The environment files in the project folder (depth plan W4.4). */
export type AssessEnv = {
  /** File names only, never contents. */
  files: string[];
  count: number;
  /** The setting's value and the value in force (they can differ). */
  configured: string;
  effective: string;
  /** Why a configured mask acts as a warning (a closed word, see ASSESS_MASK_DOWNGRADE); absent when it does not. */
  downgrade?: string;
  /** The sentence to show ("" when there is nothing to say). */
  line: string;
};

/** One rule of the safety table and where it is held (depth plan W4.6). */
export type AssessSafetyRow = {
  id: string;
  rule: string;
  /** The rule is written in the task. */
  prompt: boolean;
  /** What the request helper does about it; "-" where it does nothing. */
  helper: string;
  /** What Observer itself checks; "-" where it checks nothing. */
  observer: string;
  /** What that check does: prevents (it holds the rule outside the task), detects (it looks afterwards and
   *  prevents nothing) or stops (you can stop the run, but the limit itself is advisory); "" when the
   *  observer cell is "-". A value Observer has no words for is treated as a plain note. */
  observer_kind?: "prevents" | "detects" | "stops" | "" | string;
  /** Nothing but the task holds it. */
  prompt_only: boolean;
};

/** The request helper of a pen test or red team plan (depth plan W5b): whether Observer writes it into the run folder, and with what limits. */
export type AssessProbePlan = {
  /** on: the two files are written; off: the setting is off; withheld: left out because python3 was not seen in the sandbox's standard folders. */
  state: "on" | "off" | "withheld";
  /** The files written into the run folder when the state is on (probe.py and probe.json). */
  files?: string[];
  /** The run folder, relative to the project: .observer/assessments/<run id>. */
  dir: string;
  /** The server's sentence for a helper left out. */
  withheld_reason?: string;
  /** The most requests the helper sends. */
  budget: number;
  /** The most requests a second it sends. */
  pace_rps: number;
};

export type AssessPlanProject = {
  project_root_hash: string;
  name: string;
  root_path: string;
  on_disk: boolean;
};

/** AssessRecordingPlan is the plan's word on the live recording (Go: securityAssessRecordPlanJS). */
export type AssessRecordingPlan = {
  /** on, off, refused or unavailable. */
  mode: string;
  /** The closed reason code of a mode that is not on (the key of its fix). */
  code?: string;
  /** One line: "Cannot be recorded here: <reason>", "Not recorded: <reason>", or what is recorded. */
  words: string;
  /** The launch is refused unless the person chooses to run without a recording. */
  choice: boolean;
  /** The words of that choice ("Run without recording"). */
  option?: string;
};

/** GET /api/security/assessments/plan. */
export type AssessPlan = {
  confirm_token: string;
  run_id: string;
  kind: AssessKind;
  project: AssessPlanProject;
  /** true: a launch of this kind could start now (with the agent chosen next). */
  ok: boolean;
  rule?: string;
  code?: string;
  reason?: string;
  /** The normalized target the prompt names ("" until one is chosen). */
  target?: string;
  /** The caller named the target (false: a placeholder stood in for the checks). */
  target_typed: boolean;
  /** A pen test of several addresses names every one by name, the main one first; absent for one address. */
  targets?: AssessAddress[];
  /** The one line the person confirms for several addresses, listing each by name; absent for one address (whose confirmation is the target itself). */
  confirm_text?: string;
  candidates: AssessCandidate[];
  boundary: string[];
  prompt?: string;
  backend?: string;
  tier?: string;
  /** This run's box starts on proxy only while the machine's sandbox network setting is wider and stays as it is (the run narrows itself); `tier` then reads proxy_only. */
  tier_narrowed?: boolean;
  /** The one line that says so: the server's own words, shown as they are. */
  tier_note?: string;
  /** Agents that can run a confined kind; null means any agent. */
  allowed_tools: string[] | null;
  seeds: Record<string, string>;
  residual?: string;
  /** The guardrails a run may ask to lift, with the route the server decided for each. */
  relax?: AssessRelaxPlan;
  /** The answer for the held run this plan replays. */
  held?: AssessHeld;
  /** The time box, deadline action and git check this run would start under. */
  limits?: AssessLimits;
  /** The digest of `prompt`: the launch sends it back so a task that changed
   *  after the developer read it is refused (plan_changed) instead of started. */
  prompt_sha256?: string;
  /** The model contract's settings in force; absent for a kind without one. */
  model?: AssessModelSettings;
  /** Threat model: the scope choices (depth plan W3.3). */
  scope?: AssessScope;
  /** Threat model, pen test and red team: what the task carries about the project (W3.2). */
  grounding?: AssessGrounding;
  /** Threat model: the earlier run to compare with (W3.4). */
  previous?: AssessPrevious;
  /** Pen test and red team: how the application starts (W4.1). */
  start?: AssessStart;
  /** Pen test and red team: facts noticed before the run starts (W4.2). */
  preflight?: AssessPreflightNote[];
  /** Pen test and red team: the tools in the sandbox (W4.3). */
  tools?: AssessToolRow[];
  /** Pen test and red team: the environment files in the folder (W4.4). */
  env?: AssessEnv;
  /** Pen test and red team: where each safety rule is held (W4.6). */
  safety?: AssessSafetyRow[];
  /** Pen test and red team: the request helper written into the run folder, or why not (W5b). */
  probe?: AssessProbePlan;
  /** Red team: the objective in force (cleaned by the server) and its bound in characters. */
  objective?: AssessObjective;
  /** Retest: the earlier run, the findings it can replay and the ones this plan replays. */
  retest?: AssessRetestPlan;
  /** The LLM red team: the target facts, the L-table verdict's context, the bound and the settings in force. */
  llmrt?: LLMRTPlan;
  /** The box assessment: the sandbox rows, the steps, the size of the copy, the consent sentences and the settings in force. */
  box?: BoxPlan;
  /** The API access test: the file's operations and what each check needs, the accounts and the limits. */
  apitest?: ApiPlan;
  /** Whether the run will be recorded and, when it cannot be, why and the choice to run without a recording (lane A3); absent for a kind that is not recorded. */
  recording?: AssessRecordingPlan;
  /** The sub-agents choice in force for this plan, as the server read it; absent means off. */
  sub_agents?: boolean;
  /** Pen test: the second pass line of the confirmation (on or off, its cost and the setting), absent for a kind with none. */
  second_pass?: AssessSecondPassPlan;
};

/** The red team's objective block of the plan: `text` is the objective in force, cleaned (no line breaks, no backticks), `max` its bound in characters. */
export type AssessObjective = { text: string; max: number };

/** One finding of the earlier run that a retest can replay: what the earlier run's checked model stored for it. */
export type AssessRetestFinding = {
  id: string;
  title: string;
  category?: string;
  /** How many stored requests the finding has. */
  steps: number;
  /** A response condition was stored for it (without one no label can be backed by the log). */
  has_condition: boolean;
  condition?: string;
  /** A stored request had a value hidden when it was kept, so the replay may differ from the original request. */
  hidden?: boolean;
};

/** A finding the retest cannot replay, with the closed word for why (unknown_finding | no_request | too_many | duplicate). */
export type AssessRetestRefused = { finding: string; code: string };

/** The retest block of the plan. `of_target` is the address the earlier run confirmed, offered as a suggestion only. */
export type AssessRetestPlan = {
  of_run: string;
  of_kind?: string;
  of_target?: string;
  findings: AssessRetestFinding[];
  selected: string[];
  max: number;
  refused?: AssessRetestRefused[];
};

/** The model contract's part of the plan's settings in force. */
export type AssessModelSettings = {
  prompt_version: string;
  /** Preset ids of the settings (a threat model has frameworks and method extras, a pen test its categories). */
  frameworks?: string;
  method_extras?: string;
  categories?: string;
  self_check: boolean;
  import_min_band: string;
  findings_cap: number;
  rerun_dedup: boolean;
  /** The project-facts setting (full, without_findings, off). */
  grounding?: string;
  /** The environment-files setting as chosen, and the value in force (the sandbox may not be able to do what was chosen). */
  secret_mode?: string;
  secret_mode_effective?: string;
  /** Why the chosen mask acts as a warning (ASSESS_MASK_DOWNGRADE); absent when it does not. */
  secret_mode_downgrade?: string;
  /** Pen test and red team: the request limits (also on `limits`). */
  request_budget?: number;
  pace_rps?: number;
};

/** The kinds' words on the plan dialog's sandbox line. */
export const ASSESS_SANDBOX_WORDS: Readonly<Record<string, string>> = {
  required: "Runs in a sandbox that Observer chooses; it refuses to start without one",
  optional: "Your choice of sandbox in the next step",
  na: "No launch",
};

/** assessSandboxWords is a kind's sandbox policy in words. */
export function assessSandboxWords(sandbox: string): string {
  return ASSESS_SANDBOX_WORDS[sandbox] ?? sandbox;
}

/** The folders an AI tool keeps its own records in, as runs of path segments (matched anywhere in a project's root, any
 *  separator, any case). A tool's transcript folder is named like a project and has a "folder on this machine", but it holds
 *  session files, not code: the picker never starts on one while another project can be used. A run of segments, not one name,
 *  so a repository's own `.claude/worktrees` checkout (which is code) is not taken for one. */
const AGENT_HOME_PATHS: readonly (readonly string[])[] = [
  [".claude", "projects"],
  [".claude", "todos"],
  [".claude", "plugins"],
  [".codex"],
  [".cursor"],
  [".gemini"],
  [".factory"],
  [".openclaw"],
  [".kiro"],
  [".qwen"],
  [".commandcode"],
  [".prime"],
  [".copilot"],
  [".cline"],
  [".kimi"],
  [".observer"],
];

/** assessAgentHomePath says whether a project root lies in an AI tool's own record folder (AGENT_HOME_PATHS), not in code. */
export function assessAgentHomePath(root: string | undefined): boolean {
  if (!root) return false;
  const seg = root.replace(/\\/g, "/").toLowerCase().split("/").filter(Boolean);
  return AGENT_HOME_PATHS.some((run) => seg.some((_, i) => run.every((name, k) => seg[i + k] === name)));
}

/** What the picker's choice reads of a project: the status read's own row (the shape every Code security picker takes). */
export type AssessStartCandidate = PickerSourceRow;

/** assessDefaultProject is the project the plan dialog opens on. The Code security page is not scoped to one project, so the
 *  project "in context" is the one the developer last assessed: the project of the newest run in the list that is still among
 *  the options. With no run to go by it is the project every Code security picker opens on (defaultPickerProject, so the two
 *  tabs show the same one: outside a tool home, scanned, active, the newest scan, the newest session, then the name).
 *  `missing` is the projects whose folder is known not to be on this machine: they are passed over, so the picker never starts
 *  on one while another can be used (and starts on one only when every option is missing, so the plan can say so). So is a
 *  project rooted in an AI tool's own record folder (assessAgentHomePath): the picker starts on it only when nothing else is
 *  left. An option with no real folder path is never the project a picker opens on; the first option is the start when none
 *  has one. The developer can always pick another; this only decides where the picker starts. undefined when there is no
 *  option. */
export function assessDefaultProject<P extends AssessStartCandidate>(
  options: readonly P[],
  runs: readonly { project_root_hash: string; created_at: string }[] | undefined,
  missing?: ReadonlySet<string>,
): P | undefined {
  const usable = missing && missing.size > 0 ? options.filter((p) => !missing.has(p.project_root_hash)) : options;
  const here = usable.length > 0 ? usable : options;
  const code = here.filter((p) => !assessAgentHomePath(p.root_path));
  const pool = code.length > 0 ? code : here;
  let newest: { hash: string; at: number } | null = null;
  for (const r of runs ?? []) {
    const at = Date.parse(r.created_at);
    if (Number.isNaN(at) || !pool.some((p) => p.project_root_hash === r.project_root_hash)) continue;
    if (newest === null || at > newest.at) newest = { hash: r.project_root_hash, at };
  }
  const recent = newest ? pool.find((p) => p.project_root_hash === newest.hash) : undefined;
  if (recent) return recent;
  // The one default of every picker on the page; it needs a real folder path to name a project, so an option without one only
  // counts when no option has one.
  const first = pickerProjects(pool)[0];
  return (first ? pool.find((p) => p.project_root_hash === first.project_root_hash) : undefined) ?? pool[0];
}

/** The most folders the picker passes over by itself before it stays where it is: each is one plan read, so a long run of
 *  missing folders must not become a long run of reads. */
export const ASSESS_MAX_FOLDER_SKIPS = 12;

/** What assessFolderSkip reads. */
export type AssessFolderSkipInput = {
  /** The picker is on the project it chose for itself: the person picked none, and no held run or retest fixed it. */
  auto: boolean;
  /** The project the picker is on. */
  chosen: string | undefined;
  /** The project the latest plan read answered for, and whether its folder is on this machine. */
  answered: { project_root_hash: string; on_disk: boolean } | undefined;
  /** The projects whose folder is already known not to be here. */
  missing: ReadonlySet<string>;
  /** Every project the picker lists. */
  options: readonly { project_root_hash: string }[];
};

/**
 * assessFolderSkip says which project the picker must stop starting on: the one it chose for itself, when the plan read for
 * exactly that project says its folder is not on this machine, while another project is left to try and the limit is not
 * reached. null in every other case (the person picked it, the answer is for another project or says nothing about the folder,
 * it was already passed over, nothing else is left). The answer is the dialog's own plan read: nothing is read for this.
 */
export function assessFolderSkip(i: AssessFolderSkipInput): string | null {
  if (!i.auto || i.chosen === undefined) return null;
  if (i.answered === undefined || i.answered.project_root_hash !== i.chosen || i.answered.on_disk !== false) return null;
  if (i.missing.has(i.chosen) || i.missing.size >= ASSESS_MAX_FOLDER_SKIPS) return null;
  if (!i.options.some((p) => p.project_root_hash !== i.chosen && !i.missing.has(p.project_root_hash))) return null;
  return i.chosen;
}

/** assessModeTone is a kind's badge tone: sandboxed and read-only kinds are
 *  calm, a kind that uses the developer's own cloud session or is partial is
 *  a caution, and one with no launch is neutral. */
export function assessModeTone(k: Pick<AssessKind, "launchable" | "sandbox" | "mode"> & Partial<Pick<AssessKind, "runner" | "box" | "apitest">>): Tone {
  if (!k.launchable) return "neutral";
  // An Observer-run kind has no sandbox to speak of: it is information about who sends the requests, not a calm word.
  if (k.runner || k.box || k.apitest) return "info";
  if (k.sandbox === "required") return "info";
  if (k.mode === "Your cloud session" || k.mode === "Partial") return "warn";
  return "success";
}

/** The guardrails the developer ticked: rule ids and the tier row's tick. */
export type AssessTicks = { rules: string[]; tier: boolean };

/** assessNoTicks is the empty selection (a launch that names no guardrail). */
export const ASSESS_NO_TICKS: AssessTicks = { rules: [], tier: false };

/** The word that stands for "no comparison" (previous_run) and "no declared
 *  start command" (start): a choice made on purpose, as against a field left
 *  alone so that the server's own default stands. */
export const ASSESS_NONE = "none";

/** The choices a developer makes on the plan beside the guardrail ticks (depth
 *  plan W3.3, W3.4, W4.1). A field left undefined is a choice not made: the
 *  server's default stands, nothing is sent, and an untouched dialog reads and
 *  launches exactly what it always did. The plan read and the launch carry the
 *  same choices, so the task the developer read is the task that starts. */
export type AssessChoices = {
  /** Threat model: the places to model (empty or undefined: the whole project). */
  scopePaths?: string[];
  /** Threat model: a note in the developer's own words. */
  scopeNote?: string;
  /** Threat model: a run id, or ASSESS_NONE. */
  previousRun?: string;
  /** Pen test and red team: the start choice (a plan's `choice`), the typed start command, or ASSESS_NONE. */
  start?: string;
  /** Pen test and red team: run the selected plan's preparation steps first. They can change local data
   *  in the project, so only an explicit tick sets this; changing the start choice clears it. */
  prepare?: boolean;
  /** Red team: the objective in the developer's own words (at most the plan's bound, in characters). */
  objective?: string;
  /** Retest: the earlier run whose findings are replayed, and the finding ids chosen, in the order chosen. */
  ofRun?: string;
  findings?: string[];
  /** Pen test: let the agent use its own sub-agents, all through the same request helper (beta). Only an explicit tick sets this; it is off for every new plan and a run never inherits it. */
  subAgents?: boolean;
  /** Pen test of several addresses: the name of the main address (empty takes "address 1"). */
  targetName?: string;
  /** Pen test of several addresses: the further addresses, each with a name and a start choice. */
  more?: AssessMoreAddress[];
};

/** ASSESS_NO_CHOICES is the dialog before anything is chosen. */
export const ASSESS_NO_CHOICES: AssessChoices = {};

/** assessChosenScope is the choices' scope paths, trimmed, without blanks or
 *  repeats, in the order they were chosen. */
function assessChosenScope(c: AssessChoices | undefined): string[] {
  const out: string[] = [];
  for (const p of c?.scopePaths ?? []) {
    const t = p.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/** assessChosenFindings is the retest's chosen finding ids, trimmed, without blanks, in the order they were chosen. A repeat is kept: the server refuses it by name, and a choice is never changed silently. */
function assessChosenFindings(c: AssessChoices | undefined): string[] {
  return (c?.findings ?? []).map((id) => id.trim()).filter((id) => id !== "");
}

/** assessAddressList is the list of addresses a pen test of several sends: the main address (the target applied, the name and the start choice made for it) first, then each further address. null for one address, so a single-address read and launch are exactly what they always were. */
export function assessAddressList(target: string, choices: AssessChoices | undefined): { name: string; url: string; start: string }[] | null {
  const more = (choices?.more ?? []).filter((a) => a.url.trim() !== "" || a.name.trim() !== "");
  if (more.length === 0) return null;
  const first = { name: (choices?.targetName ?? "").trim(), url: target.trim(), start: (choices?.start ?? "").trim() };
  return [first, ...more.map((a) => ({ name: a.name.trim(), url: a.url.trim(), start: (a.start ?? "").trim() }))];
}

/** assessSeveralRowsOf is the further addresses as they are used: each trimmed, a row with neither a name nor an address left out. */
export function assessSeveralRowsOf(rows: readonly AssessMoreAddress[]): AssessMoreAddress[] {
  return rows
    .map((r) => ({ name: r.name.trim(), url: r.url.trim(), start: (r.start ?? "").trim() }))
    .filter((r) => r.name !== "" || r.url !== "");
}

/** assessSeveralDirty says what the form holds differs from what is in force (the main address's name, the further addresses and, when given, the main address itself), so the button waits for "Use these addresses". `main` is the main address as typed and as in force; leave it out while the form holds no further address, when the main address has its own button. */
export function assessSeveralDirty(
  draft: { name: string; more: readonly AssessMoreAddress[]; main?: string },
  applied: { name: string; more: readonly AssessMoreAddress[]; main?: string },
): boolean {
  const key = (x: { name: string; more: readonly AssessMoreAddress[]; main?: string }) =>
    JSON.stringify([x.name.trim(), assessSeveralRowsOf(x.more).map((r) => [r.name, r.url, r.start]), (x.main ?? "").trim()]);
  return key(draft) !== key(applied);
}

/** ASSESS_MAIN_EMPTY is said beside the main address field when "Use these addresses" is pressed while it is empty: the several addresses go in force together with the main one, so it has to be typed first. */
export const ASSESS_MAIN_EMPTY = 'Type the main address here first. "Use these addresses" puts it in force with the others.';

/** assessSeveralAddOutcome is what pressing "Add another address" does: `add` a row while the count is under the limit, else `limit`, which shows the server's reason for the limit at that press. The limit is the server's (`kind.max_targets`); 3 only stands in for an older answer that names none. */
export function assessSeveralAddOutcome(count: number, max: number | undefined): "add" | "limit" {
  const limit = max && max > 0 ? max : 3;
  return count >= limit ? "limit" : "add";
}

/** assessSeveral says a plan or a run holds several addresses (the main one and at least one more). */
export function assessSeveral(x: { targets?: AssessAddress[] } | null | undefined): boolean {
  return (x?.targets?.length ?? 0) > 1;
}

/** assessPlanPath is the plan read's URL for one kind, one project, an
 *  optional typed target, the ticked guardrails (so the prompt shows their
 *  lines), to replay a run held for the organization its run id and, last, the
 *  developer's other choices (scope, comparison, start command, and `prepare=yes`
 *  when they opted in to the start plan's preparation steps; absent is no). */
export function assessPlanPath(
  kind: string,
  project: string,
  target?: string,
  ticks?: AssessTicks,
  run?: string,
  choices?: AssessChoices,
): string {
  const qs = new URLSearchParams({ kind, project });
  const t = (target ?? "").trim();
  if (t) qs.set("target", t);
  // A pen test of several addresses sends the whole list (the main address first); the server reads it in place of the single target and start.
  const list = assessAddressList(t, choices);
  if (list) qs.set("targets", JSON.stringify(list));
  if (ticks && ticks.rules.length > 0) qs.set("relax", ticks.rules.join(","));
  if (ticks?.tier) qs.set("tier_relax", "1");
  if (run) qs.set("run", run);
  for (const p of assessChosenScope(choices)) qs.append("scope_path", p);
  const note = (choices?.scopeNote ?? "").trim();
  if (note) qs.set("scope_note", note);
  const prev = (choices?.previousRun ?? "").trim();
  if (prev) qs.set("previous_run", prev);
  const start = (choices?.start ?? "").trim();
  if (start) qs.set("start", start);
  // Preparation steps are opt-in: absent means no.
  if (choices?.prepare === true) qs.set("prepare", "yes");
  // Sub-agents are opt-in too: absent means no, so an untouched plan has no sentence in its prompt.
  if (choices?.subAgents === true) qs.set("sub_agents", "yes");
  const objective = (choices?.objective ?? "").trim();
  if (objective) qs.set("objective", objective);
  const ofRun = (choices?.ofRun ?? "").trim();
  if (ofRun) qs.set("of_run", ofRun);
  for (const id of assessChosenFindings(choices)) qs.append("finding", id);
  return `${ASSESS_PLAN_PATH}?${qs.toString()}`;
}

/** assessReportError is the report dialog's words for a refused read: the
 *  file's own states (not written yet, over the size cap, not a plain file) and,
 *  for a 409, the run record being unusable, which carries its own words. */
export function assessReportError(status: number, body = ""): string {
  switch (status) {
    case 404:
      return "The report is not there yet. The agent writes it when it finishes.";
    case 409:
      return assessRefusalWords({ status, body }) ?? "The report could not be read.";
    case 413:
      return "The report is over the size cap, so it is not shown here. Open the file in the project's .observer/assessments folder.";
    case 422:
      return "The report is not a plain file, so it is not shown.";
    default:
      return "The report could not be read.";
  }
}

/** assessReportPath is the report read's URL for one run. */
export function assessReportPath(run: string): string {
  return `${ASSESS_REPORT_PATH}?${new URLSearchParams({ run }).toString()}`;
}

/** assessLaunchBody is the task fields of POST /api/security/assessments/launch;
 *  the New terminal dialog adds the agent choice. The kind travels as
 *  "assessment" (the launch body's own "kind" is the launch shape). The target
 *  is sent twice by design: as typed, and as the confirmation the developer
 *  gave to the exact string the plan showed. A kind without a target sends
 *  neither. The guardrails are sent only when one is ticked, and the scope, the
 *  comparison and the start command only when one was chosen, so a launch that
 *  lifts and chooses nothing has exactly the body it always had. The scope
 *  paths are the ones the server accepted when it read the plan (a typed path it
 *  refused is not sent), so the launch rebuilds the task the developer read. */
export function assessLaunchBody(
  plan: Pick<AssessPlan, "kind" | "project" | "run_id" | "target" | "prompt_sha256" | "scope"> & Partial<Pick<AssessPlan, "targets" | "confirm_text">>,
  ticks: AssessTicks = ASSESS_NO_TICKS,
  choices: AssessChoices = ASSESS_NO_CHOICES,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    assessment: plan.kind.id,
    project_root_hash: plan.project.project_root_hash,
    run_id: plan.run_id,
  };
  if (plan.kind.target === "required") {
    body.target = plan.target ?? "";
    // One address confirms the target itself; several confirm the one line that lists each by name.
    body.confirm_target = assessSeveral(plan) ? (plan.confirm_text ?? "") : (plan.target ?? "");
    const list = assessPlanAddresses(plan, choices);
    if (list) body.targets = list;
  }
  if (ticks.rules.length > 0) body.relaxations = ticks.rules;
  if (ticks.tier) body.tier_relax = true;
  const chosen = assessChosenScope(choices);
  if (chosen.length > 0) {
    const accepted = plan.scope ? plan.scope.paths : chosen;
    if (accepted.length > 0) body.scope_paths = accepted;
  }
  const note = (choices.scopeNote ?? "").trim();
  if (note) body.scope_note = note;
  const prev = (choices.previousRun ?? "").trim();
  if (prev) body.previous_run = prev;
  const start = (choices.start ?? "").trim();
  if (start) body.start = start;
  if (choices.prepare === true) body.prepare = true;
  // Sub-agents travel only from a kind that has the switch and only when it is ticked, so no other launch gains a member.
  if (plan.kind.sub_agents === true && choices.subAgents === true) body.sub_agents = true;
  // A red team's objective and a retest's earlier run and findings are sent
  // only by the kind that takes them, so no other launch gains a member.
  const objective = (choices.objective ?? "").trim();
  if (plan.kind.exercise === true && objective) body.objective = objective;
  const ofRun = (choices.ofRun ?? "").trim();
  if (plan.kind.from_run === true && ofRun) body.of_run = ofRun;
  const findingIds = assessChosenFindings(choices);
  if (plan.kind.from_run === true && findingIds.length > 0) body.finding_ids = findingIds;
  // The digest of the task the developer read: the server refuses the launch
  // (409 plan_changed) when the task it would start is a different one.
  if (plan.prompt_sha256) body.prompt_sha256 = plan.prompt_sha256;
  return body;
}

/** assessRequestBody is the body of POST /api/security/assessments/request:
 *  the same run, project, target and ticked guardrails as the launch will
 *  send, without the agent. A start command the developer chose is sent too, with
 *  the opt-in to its preparation steps when they gave it, so the run held for the
 *  organization keeps both. */
export function assessRequestBody(
  plan: Pick<AssessPlan, "kind" | "project" | "run_id" | "target"> & Partial<Pick<AssessPlan, "targets">>,
  ticks: AssessTicks,
  choices: AssessChoices = ASSESS_NO_CHOICES,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    assessment: plan.kind.id,
    project_root_hash: plan.project.project_root_hash,
    run_id: plan.run_id,
    relaxations: ticks.rules,
  };
  if (plan.kind.target === "required") {
    body.target = plan.target ?? "";
    const list = assessPlanAddresses(plan, choices);
    if (list) body.targets = list;
  }
  const start = (choices.start ?? "").trim();
  if (start) body.start = start;
  if (choices.prepare === true) body.prepare = true;
  if (plan.kind.sub_agents === true && choices.subAgents === true) body.sub_agents = true;
  // A red team run held for the organization keeps its objective; a retest's earlier run and findings travel the same way (a retest has no guardrail to ask about, so the server answers nothing to request).
  const objective = (choices.objective ?? "").trim();
  if (plan.kind.exercise === true && objective) body.objective = objective;
  const ofRun = (choices.ofRun ?? "").trim();
  if (plan.kind.from_run === true && ofRun) body.of_run = ofRun;
  const findingIds = assessChosenFindings(choices);
  if (plan.kind.from_run === true && findingIds.length > 0) body.finding_ids = findingIds;
  return body;
}

/** assessPlanAddresses is the addresses a launch or a held request sends for a plan of several: the names and the addresses as the server normalized them, each with the start choice the form holds for it. null for one address. */
function assessPlanAddresses(plan: { targets?: AssessAddress[] }, choices: AssessChoices): { name: string; url: string; start: string }[] | null {
  if (!assessSeveral(plan)) return null;
  const ts = plan.targets ?? [];
  return ts.map((t, i) => ({
    name: t.name,
    url: t.url,
    start: ((i === 0 ? choices.start : (choices.more ?? [])[i - 1]?.start) ?? "").trim(),
  }));
}

/** assessConfirmWords is the one sentence the developer ticks before a
 *  target kind starts, naming the exact target. With the sub-agents choice on it also says that choice,
 *  in the server's words (the kind's `sub_agents_confirm`). */
export function assessConfirmWords(target: string, subAgentsWords = ""): string {
  const base = `This is my own application, running on this machine, and ${target} is the only thing the agent may test.`;
  return subAgentsWords ? `${base} ${subAgentsWords}` : base;
}

/** assessConfirmWordsSeveral is the sentence for a run of several addresses: it names every one, so the person confirms each of them and nothing else. */
export function assessConfirmWordsSeveral(targets: readonly AssessAddress[], subAgentsWords = ""): string {
  const list = targets.map((t) => `${t.name} (${t.url})`).join(", ");
  const base = `These are my own applications, running on this machine, and ${list} are the only things the agent may test.`;
  return subAgentsWords ? `${base} ${subAgentsWords}` : base;
}

/** assessReady is why the plan's Choose agent button is disabled, or null. */
export function assessReady(
  plan: Pick<AssessPlan, "ok" | "reason" | "kind" | "target" | "target_typed" | "project">,
  confirmed: boolean,
  dockReady: boolean,
  launch: boolean,
): string | null {
  if (!plan.kind.launchable) return plan.kind.reason ?? "This assessment has no launch";
  if (!launch) return "This dashboard cannot start a terminal";
  if (!plan.project.on_disk) return "This project's folder is not on this machine";
  if (!plan.ok) return plan.reason ?? "This assessment cannot start on this machine";
  if (plan.kind.target === "required") {
    if (!plan.target_typed || !plan.target) return "Choose the target first";
    if (!confirmed) return "Confirm the target first";
  }
  if (!dockReady) return "The terminal dock is not available on this page";
  return null;
}

/** assessLaunchRefusal is the sentence for a launch the server refused with a
 *  409: the task changed after the developer read it (plan_changed), the run
 *  record cannot be used, a rule of the plan no longer holds. Every code has
 *  its words (ASSESS_REFUSALS), and a code without a row reads as the server's
 *  own sentence. null for any other status, which shows the server's text as
 *  the dialog always has (the org terminal gate's 403, say). */
export function assessLaunchRefusal(e: unknown): string | null {
  return (e as { status?: unknown } | null)?.status === 409 ? assessRefusalWords(e) : null;
}

/** assessRefusalCode is the closed code a refused assess request carries
 *  ("" when the error has none): the key the table of fixes
 *  (lib/secAssessFixes.ts) is read with. */
export function assessRefusalCode(e: unknown): string {
  const body = (e as { body?: unknown } | null)?.body;
  if (typeof body !== "string") return "";
  const code = refusalBody(body)?.code;
  return typeof code === "string" ? code : "";
}

/** assessLaunchRefusalNote is assessLaunchRefusal with the fix attached: a
 *  refusal whose row in the table of fixes (family launch, then family start)
 *  names a Code security setting or a place reads as that sentence plus the link, so the
 *  New terminal dialog never ends in "turn it on" with nowhere to go. Any other
 *  refusal reads as assessLaunchRefusal does. */
export function assessLaunchRefusalNote(e: unknown): string | ErrorNote | null {
  const words = assessLaunchRefusal(e);
  if (words === null) return null;
  const code = assessRefusalCode(e);
  // A launch refusal row first, then the row of why an assessment cannot start (family start): the first link either names.
  for (const key of [`launch_${code}`, `start_${code}`]) {
    for (const act of fixRowOf(key)?.actions ?? []) {
      if (act.kind === "setting") {
        const label = CODE_SECURITY_SETTINGS.find((r) => r.key === act.key)?.label;
        if (!label) continue;
        return { text: words, settings: { href: `${PLACES.guard_settings.href}#${act.key}`, label: `Settings > Guard > Code security > ${label}`, command: null, component: null, componentState: null } };
      }
      if (act.kind === "place") return { text: words, settings: { href: PLACES[act.place].href, label: PLACES[act.place].label, command: null, component: null, componentState: null } };
    }
  }
  return words;
}

/** The launch body member the person's choice to run without a recording sets. */
export const ASSESS_RUN_WITHOUT_RECORDING = "run_without_recording";

/** assessRecordingNotice is the line the dialog shows about the recording, and the choice it asks for when the box cannot be recorded. A run that will be recorded, and one whose recording the person switched off, say nothing here; one that starts unrecorded whatever they choose (a machine that is not Linux) says so without a tick. */
export function assessRecordingNotice(rec: AssessRecordingPlan | undefined): TaskNotice | undefined {
  if (!rec || rec.mode === "on" || rec.mode === "off" || rec.words === "") return undefined;
  return {
    text: rec.words,
    fix: rec.code || undefined,
    choice: rec.choice ? { field: ASSESS_RUN_WITHOUT_RECORDING, label: rec.option || "Run without recording" } : undefined,
  };
}

/** assessLaunchRefusalNotice reads a launch refused because the box cannot be recorded (the plan said it could; the machine said otherwise at launch) as the notice and choice the dialog then shows. null for any other refusal. */
export function assessLaunchRefusalNotice(e: unknown): TaskNotice | null {
  if ((e as { status?: unknown } | null)?.status !== 409 || assessRefusalCode(e) !== "record_refused") return null;
  const body = (e as { body?: unknown } | null)?.body;
  const j = typeof body === "string" ? refusalBody(body) : null;
  const why = typeof j?.record_why === "string" ? j.record_why.trim() : "";
  const code = typeof j?.record_code === "string" ? j.record_code : "";
  const text = why ? `Nothing was started. Cannot be recorded here: ${why}` : (assessRefusalWords(e) ?? "Nothing was started. This box cannot be recorded.");
  return { text, fix: code || "launch_record_refused", choice: { field: ASSESS_RUN_WITHOUT_RECORDING, label: "Run without recording" } };
}

/** assessTaskFor is the task the New terminal dialog is opened with. */
export function assessTaskFor(
  plan: AssessPlan,
  onStarted?: (r: TaskLaunchResponse) => void,
  ticks: AssessTicks = ASSESS_NO_TICKS,
  choices: AssessChoices = ASSESS_NO_CHOICES,
): NewTerminalTask {
  const confined = plan.kind.sandbox === "required";
  const where = plan.kind.target === "required" && plan.target ? ` against ${plan.target}` : "";
  const hosts = plan.relax?.tier_hosts ?? [];
  return {
    title: plan.kind.title,
    summary: `In ${plan.project.name || plan.project.root_path}${where}. The agent gets the task and writes its report into .observer/assessments/${plan.run_id}/.`,
    projectRoot: plan.project.root_path,
    launchPath: ASSESS_LAUNCH_PATH,
    launchBody: assessLaunchBody(plan, ticks, choices),
    seeds: plan.seeds,
    confirmToken: plan.confirm_token,
    allowedTools: confined ? (plan.allowed_tools ?? []) : undefined,
    refusalText: assessLaunchRefusalNote,
    notice: assessRecordingNotice(plan.recording),
    refusalNotice: assessLaunchRefusalNotice,
    serverSandbox: confined
      ? ticks.tier
        ? `This assessment runs in a sandbox${plan.backend ? ` (${plan.backend})` : ""} that Observer sets up for it. Its network is wider than usual for this run: besides the model connection it can reach only ${hosts.length > 0 ? hosts.join(", ") : "the hosts you listed"}. If the sandbox cannot be built the launch is refused, never run unsandboxed.`
        : `This assessment runs in a sandbox${plan.backend ? ` (${plan.backend})` : ""} that Observer sets up for it. The agent's only route out is Observer's model connection. If the sandbox cannot be built the launch is refused, never run unsandboxed.`
      : undefined,
    onStarted,
  };
}

/** The words and tone of each run state. */
export const ASSESS_STATE: Readonly<Record<string, { label: string; tone: Tone; next: string }>> = {
  started: {
    label: "running",
    tone: "info",
    next: "Waiting for the agent to write its report into the run folder.",
  },
  // The run's terminal ended and the agent wrote no report, model or findings
  // file (the server derives this: secassess.StateEndedEmpty). assessRunState
  // adds how it ended.
  ended_empty: {
    label: "ended without a result",
    tone: "warn",
    next: "The run ended and the agent wrote nothing into the run folder, so there is nothing to read or check.",
  },
  report_ready: {
    label: "report ready",
    tone: "success",
    next: "Read the report. The agent has not written a findings file yet.",
  },
  model_ready: {
    label: "model written",
    tone: "info",
    next: "The agent wrote its model. Validate it to check its structure and file references.",
  },
  validated: {
    label: "validated",
    tone: "success",
    next: "Observer checked the model's structure and file references. It does not check that the agent's reasoning is right.",
  },
  invalid: {
    label: "model refused",
    tone: "danger",
    next: "The model file was refused. The report is still readable.",
  },
  no_findings: {
    label: "nothing to import",
    tone: "neutral",
    next: "Nothing was derived to import from this model. That says nothing about the project: only a missing mitigation or a reported weakness with a location in the code becomes a finding.",
  },
  findings_ready: {
    label: "findings ready",
    tone: "warn",
    next: "Import the findings to see them on the Findings tab.",
  },
  imported: {
    label: "imported",
    tone: "success",
    next: "The findings are on the Findings tab, tagged with this run.",
  },
  import_failed: {
    label: "import failed",
    tone: "danger",
    next: "The findings file was refused. The report is still readable.",
  },
  import_unavailable: {
    label: "import off",
    tone: "neutral",
    next: "The SARIF import is not turned on here. The report is still readable.",
  },
  // An Observer-run job (the LLM red team): derived from the run record's runner
  // phase, never from a file (secassess.StateRunning, StateInterrupted).
  running: {
    label: "sending attacks",
    tone: "info",
    next: "superbased is sending the attacks now. Stop ends the run and keeps what was sent.",
  },
  interrupted: {
    label: "interrupted",
    tone: "warn",
    next: "superbased stopped while this run was going, so the result was built from the attempts recorded before that. The counts cover those attempts only.",
  },
  held: {
    label: "waiting for your organization",
    tone: "warn",
    next: "Observer asked your organization to lift the ticked guardrail. The run starts when its grant is in force.",
  },
  cancelled: {
    label: "cancelled",
    tone: "neutral",
    next: "The request was withdrawn. Nothing started.",
  },
};

/**
 * The words of the states a box run reads differently from an agent's run and from the LLM red team. A box run has no agent and no terminal,
 * so no state says an agent wrote or did not write something, and none says "ready" in a success colour for a run that may have scanned nothing:
 * the step lines under the row say what each step could and could not answer.
 *
 *  - running and interrupted: it scans in a box, and an interrupted run had its box deleted when the daemon came back;
 *  - report_ready: Observer wrote the report and no findings file (nothing to import); the tone is neutral because a run whose steps all
 *    gave no answer ends in the same state as one that read every file;
 *  - ended_empty: the report and the findings file are gone from the run folder (Delete evidence removes them), so there is nothing to read.
 */
const ASSESS_BOX_STATE: Readonly<Record<string, { label: string; tone: Tone; next: string }>> = {
  running: {
    label: "scanning in a box",
    tone: "info",
    next: "superbased is scanning in a box now. Stop ends the run, deletes the box and keeps what was found so far.",
  },
  interrupted: {
    label: "interrupted",
    tone: "warn",
    next: "superbased stopped while this run was going. Its box was deleted when superbased came back, or is in the leftover list, and the result covers the steps done before that.",
  },
  report_ready: {
    label: "report written",
    tone: "neutral",
    next: "Read the report: it says, step by step, what ran and what could not give an answer. No findings file was written, so there is nothing to import.",
  },
  ended_empty: {
    label: "result files gone",
    tone: "neutral",
    next: "This run's report and findings file are no longer in the project's run folder (Delete evidence removes them). The step results above stay; findings already imported stay on the Findings tab.",
  },
};

/** assessState is a run state's words; an unknown state reads as itself. */
export function assessState(state: string): { label: string; tone: Tone; next: string } {
  return ASSESS_STATE[state] ?? { label: state.replace(/_/g, " ") || "unknown", tone: "neutral", next: "" };
}

/** The import failure and unavailable reasons, in words. */
export const ASSESS_IMPORT_REASONS: Readonly<Record<string, string>> = {
  not_sarif: "The findings file is not a SARIF file.",
  too_large: "The findings file is over the size cap.",
  too_deep: "The findings file is nested too deeply to read.",
  no_usable_result: "The findings file held no result the import could use.",
  unreadable: "The findings file could not be read.",
  import_refused: "The import refused the file.",
  node_error: "The node could not record the findings.",
  component_not_selected: "The SARIF import is not turned on. Turn it on under Code security > Scanners > SARIF import, then import again.",
  import_not_in_build: "This build has no SARIF import.",
  model_unavailable: "The stored copy of the checked model is gone. Check the model again, then import.",
  model_too_large_to_keep:
    "The checked model is too large to keep, so no findings can be derived from it. Checking it again will not change that: have the agent write a smaller assessment.json, then check that.",
};

/** The count format of the sentences of a run row (thousands separators). */
const ASSESS_COUNT = new Intl.NumberFormat("en-US");

/** assessImportLine is a run's last import outcome in one sentence, or "" when
 *  none was recorded. */
export function assessImportLine(imp: AssessImport | null | undefined): string {
  if (!imp) return "";
  if (imp.outcome === "imported") {
    const n = imp.findings;
    const fresh = imp.new;
    // The counts read with the thousands separators the rest of the row uses (a box run's "1,500 findings reported" is followed by "1,500 findings imported").
    const base = `${ASSESS_COUNT.format(n)} ${n === 1 ? "finding" : "findings"} imported (${ASSESS_COUNT.format(fresh)} new)`;
    const left = assessDerivedLine(imp.derived);
    const held = imp.known && imp.known > 0 ? ` ${ASSESS_COUNT.format(imp.known)} ${imp.known === 1 ? "finding was" : "findings were"} left out because a scan on this machine already holds ${imp.known === 1 ? "it" : "them"}.` : "";
    if (!imp.truncated && !left && !held) return base;
    return `${base}.${imp.truncated ? " The file held more than the import keeps." : ""}${left ? ` ${left}` : ""}${held}`;
  }
  if (imp.outcome === "no_findings") {
    const d = imp.derived;
    if (!d || d.considered === 0) return "Nothing was derived to import: the model listed no missing mitigation or reported weakness.";
    return `Nothing was derived to import from ${d.considered} ${d.considered === 1 ? "candidate" : "candidates"}. ${assessDerivedLine(d)}`.trim();
  }
  return ASSESS_IMPORT_REASONS[imp.reason ?? ""] ?? (imp.outcome === "unavailable" ? "The import is not available." : "The import failed.");
}

/** assessImportConflict is the sentence for a 409 from the import route: a run
 *  under a model contract whose model has not been checked (or changed since)
 *  has nothing to derive findings from (not_validated), the run record cannot
 *  be used (run_record_*), and the old route's plain-text refusal is a run with
 *  no findings file yet. An answer with no words at all reads as that last one. */
export function assessImportConflict(body: string): string {
  return assessRefusalWords({ status: 409, body }) ?? "The run has no findings file to import yet.";
}

/** assessImportLabel is the Import button's label for a run's state. */
export function assessImportLabel(state: string): string {
  return state === "import_failed" || state === "import_unavailable" || state === "no_findings" ? "Import again" : "Import findings";
}

/** assessDerivedLine says, in one sentence, how many candidates of a model were
 *  not imported and why, or "" when every one was. Nothing is left out silently:
 *  each reason with a count shows, the import's own 1000-result ceiling included. */
export function assessDerivedLine(d: AssessDerived | null | undefined): string {
  if (!d) return "";
  const left = d.considered - d.kept;
  if (left <= 0) return "";
  const parts: string[] = [];
  if ((d.no_location ?? 0) > 0) parts.push(`${d.no_location} with no location in the code`);
  if ((d.under_min_band ?? 0) > 0) parts.push(`${d.under_min_band} under your minimum band${d.min_band ? ` (${d.min_band})` : ""}`);
  if ((d.duplicate ?? 0) > 0) parts.push(`${d.duplicate} repeating another`);
  if ((d.over_cap ?? 0) > 0) parts.push(`${d.over_cap} past your cap of ${d.cap ?? 0}`);
  if ((d.over_ceiling ?? 0) > 0) parts.push(`${d.over_ceiling} past the import's own 1000-result ceiling`);
  return `${left} of ${d.considered} not imported: ${parts.join(", ")}.`;
}

/** assessCloudLine is a cloud run's command list in words, or "" for a run
 *  without one. It is the agent's own list, classified by verb: a check of
 *  the boundary, not a trace of what ran. */
export function assessCloudLine(c: AssessCloud | null | undefined): string {
  if (!c) return "";
  const total = c.read_only + c.secret_material + c.mutating + c.unknown;
  if (total === 0) return "The agent listed no cloud commands.";
  const parts = [`${c.read_only} read-only`];
  if (c.mutating > 0) parts.push(`${c.mutating} that change something`);
  if (c.secret_material > 0) parts.push(`${c.secret_material} that return secret material`);
  if (c.unknown > 0) parts.push(`${c.unknown} Observer cannot classify`);
  return `The agent listed ${total} cloud ${total === 1 ? "command" : "commands"}: ${parts.join(", ")}.`;
}

/** assessCrossed is whether a cloud list holds a command outside the
 *  read-only boundary (the run is shown as having crossed it). */
export function assessCrossed(c: AssessCloud | null | undefined): boolean {
  return !!c && (c.mutating > 0 || c.secret_material > 0);
}

/** ASSESS_BACKEND_UNRECORDED is what a sandboxed run's row says when its record names no sandbox: a run launched before the launcher reported the backend it built kept none, and the row says so instead of leaving the reader to wonder whether it was left out. The backend is never guessed from today's settings. */
export const ASSESS_BACKEND_UNRECORDED = "backend not recorded for this run";

/** assessRunTarget is a run's one line of where it ran. */
export function assessRunWhere(r: Pick<AssessRun, "sandboxed" | "backend" | "target"> & Partial<Pick<AssessRun, "targets">>): string {
  if ((r as Pick<AssessRun, "runner" | "box">).runner || (r as Pick<AssessRun, "runner" | "box">).box) return "";
  const parts: string[] = [];
  // A run of several addresses names each one, so the row says which addresses were tested and by what name.
  if (assessSeveral(r)) parts.push((r.targets ?? []).map((t) => `${t.name} ${t.url}`).join(", "));
  else if (r.target) parts.push(r.target);
  parts.push(r.sandboxed ? `in a sandbox (${r.backend ? r.backend : ASSESS_BACKEND_UNRECORDED})` : "not sandboxed");
  return parts.join(" · ");
}

/** ASSESS_COMPARED_KIND is how an earlier run in the comparison is named: only a
 *  threat model is ever compared with another. */
export const ASSESS_COMPARED_KIND = "Threat model";

/** assessRunLabel is how a run is named wherever one is chosen or mentioned (the
 *  run row's comparison line, the plan's comparison picker, the model view's
 *  compare select): what it is and when it ran, in the app's date format, and
 *  how it stands when the place that names it knows that. A run is named, never
 *  identified by its id: a person asks "which run", and two runs of the same
 *  hour read differently by their minute. */
export function assessRunLabel(kindTitle: string | undefined, createdAt: string | undefined, fmtDate?: (iso: string) => string, state?: string): string {
  // The kind's own title carries a clarifier in parentheses ("Penetration test (your own app, local)"); inside the parentheses a sentence puts around a run's name it read as "(Penetration test (your own app, local), Nov 15, 2026, 09:00)". The words before it name the kind, and the date tells two runs apart.
  const kind = (kindTitle ?? "").replace(/\s*\([^()]*\)\s*$/, "").trim() || ASSESS_COMPARED_KIND;
  const at = (createdAt ?? "").trim();
  const when = at ? (fmtDate ? fmtDate(at) : at.slice(0, 10)) : "";
  const st = (state ?? "").trim();
  return [kind, when, st].filter((x) => x !== "").join(", ");
}

/** assessEarlierWords is how the comparison names the earlier run: by its label
 *  when the run list still holds it, otherwise as an earlier run the list no
 *  longer holds (the list is capped, and the run's data may be deleted). */
function assessEarlierWords(label: string | undefined): string {
  const l = (label ?? "").trim();
  return l ? `the earlier run (${l})` : "an earlier run that is no longer in the list";
}

/** assessCompareLine is the second small line of a threat model run: which
 *  earlier run it is compared with and how that went. `earlier` is that run's
 *  label (assessRunLabel), found by the caller in the run list; "" when the list
 *  no longer holds it. Nothing is compared until the new model has been
 *  checked, so a run with no outcome yet says the comparison is still to come.
 *  When the earlier run's checked copy is gone (or was too large to keep, or is
 *  not a threat model) the line says no comparison was made, never that there
 *  was one. A state Observer has no words for says only that the run was chosen.
 *  "" when no earlier run was chosen. */
export function assessCompareLine(r: Pick<AssessRun, "previous_run" | "compare_state">, earlier?: string): string {
  const id = (r.previous_run ?? "").trim();
  if (!id) return "";
  const who = assessEarlierWords(earlier);
  switch ((r.compare_state ?? "").trim()) {
    case "":
      return `Compared with ${who}: shown once the model is checked`;
    case "ok":
      return `Compared with ${who}`;
    case "previous_missing":
      return `Not compared with ${who}: Observer no longer has a usable checked copy of it`;
    case "too_large":
      return `Compared with ${who}, but the comparison was too large to keep`;
    default:
      return `${who.charAt(0).toUpperCase()}${who.slice(1)} was chosen for comparison; how it went is not shown here`;
  }
}

/** assessRunScopeLines are a threat model run's two small lines about what it
 *  was scoped to and what it is compared with, each "" when the run has none
 *  (the whole project, no comparison). The scope line carries the developer's
 *  note whether or not places were chosen: the task carries it either way. */
export function assessRunScopeLines(r: Pick<AssessRun, "scope" | "previous_run" | "compare_state">, earlier?: string): { scope: string; previous: string } {
  const paths = r.scope?.paths ?? [];
  const note = (r.scope?.note ?? "").trim();
  const scope = paths.length > 0 ? `Scope: ${paths.join(", ")}${note ? `. Note: ${note}` : ""}` : note ? `Note: ${note}` : "";
  return { scope, previous: assessCompareLine(r, earlier) };
}

/** assessRunMaskLine is the line a run row carries about the environment files of a pen test or red team:
 *  what the workspace secret mask covered (a warning when some files may still be readable inside the box,
 *  with the server's counts), or why a chosen mask acted as a warning. null for a run that asked for neither. */
export function assessRunMaskLine(r: Pick<AssessRun, "secret_mode" | "secret_mode_why" | "secret_mask">): AssessLine | null {
  if (r.secret_mask) return { text: `Environment files: ${r.secret_mask.words}`, tone: r.secret_mask.partial ? "warn" : "neutral" };
  if (r.secret_mode_why) {
    return { text: `Environment files: ${secretModeShort("mask")} was chosen, but ${maskDowngradeWords(r.secret_mode_why)}, so it acted as a warning.`, tone: "warn" };
  }
  return null;
}

/** assessPolling is whether the runs list keeps refreshing: while any run may
 *  still receive a result file, is waiting for the organization or holds a
 *  guardrail still in force (its state can move without the dashboard doing
 *  anything). */
export function assessPolling(l: Pick<AssessList, "runs"> | null | undefined): boolean {
  return (l?.runs ?? []).some(
    (r) =>
      r.state === "started" ||
      r.state === "report_ready" ||
      r.state === "findings_ready" ||
      r.phase === "held" ||
      assessRelaxOpen(r) ||
      r.can_stop === true ||
      r.runner?.phase === "running" ||
      r.box?.phase === "running" ||
      r.audit === "pending",
  );
}

/** ASSESS_IMPORT_COMPONENT is the component that is the SARIF import: it runs only when a components block names it, and the Scanners tab of Code security shows it as the switch named SARIF import. */
export const ASSESS_IMPORT_COMPONENT = "security.scan.sarif-import";

/** assessImportable is whether the run's Import button is offered: a findings
 *  file exists and the import is not already done. */
export function assessImportable(r: Pick<AssessRun, "state" | "files" | "contract">): boolean {
  // A retest has no findings of its own to import: its labels are shown on the findings of the run it replayed.
  if (r.contract === "retest.v1" || r.contract === "llmrt.v1") return false;
  // A run under a model contract imports what Observer derives from its checked
  // model: offered once the model is validated (and again after a failure or an
  // import that derived nothing, since a setting may have changed). The
  // agent's own findings file plays no part.
  if (r.contract && r.contract !== "sarif") {
    return ["validated", "import_failed", "import_unavailable", "no_findings"].includes(r.state);
  }
  return r.files.sarif && r.state !== "imported";
}


// --- Guardrails for one run (plan section 13) ------------------------------
//
// The server decides every row's route and every run's relaxation state; the
// functions below only choose the sentences and the one button the dialog
// offers.

/** The relaxation rows the developer ticked, in plan order. */
export function assessTickedRows(relax: AssessRelaxPlan | null | undefined, ticks: AssessTicks): AssessRelaxRow[] {
  return (relax?.rows ?? []).filter((r) => (r.type === "tier" ? ticks.tier : ticks.rules.includes(r.key)));
}

/** assessRowOffered is whether a row can be ticked: the developer's own tick
 *  is the consent (self), or the organization approves and Observer asks. */
export function assessRowOffered(row: Pick<AssessRelaxRow, "route">): boolean {
  return row.route === "self" || row.route === "org_request";
}

/** The consent words of a route, shown beside a row's tick. */
export const ASSESS_ROUTE_WORDS: Readonly<Record<AssessRoute, string>> = {
  self: "You approve this",
  org_request: "Your organization approves this",
  not_needed: "Nothing to lift",
  refused: "Not offered",
};

/** assessRouteWords is a route's label; an unknown route reads as refused. */
export function assessRouteWords(route: string): string {
  return ASSESS_ROUTE_WORDS[route as AssessRoute] ?? ASSESS_ROUTE_WORDS.refused;
}

/** assessScopeLine says what a ticked guardrail covers, how long it lasts and
 *  what it does not cover, from the plan's own facts. "" when nothing is
 *  ticked. */
export function assessScopeLine(relax: AssessRelaxPlan | null | undefined, ticks: AssessTicks): string {
  const ticked = assessTickedRows(relax, ticks);
  if (!relax || ticked.length === 0) return "";
  const parts: string[] = [];
  if (ticked.some((r) => r.type === "rule" && r.route === "self")) {
    parts.push(
      relax.scope === "project"
        ? `Your approval covers every session in this project, including one you start outside the box, until the run ends, and never longer than ${relax.minutes} minutes.`
        : `Your approval covers this terminal's session only, ends when the terminal closes, and never lasts longer than ${relax.minutes} minutes. Until Observer has identified the session the guard asks as usual.`,
    );
  }
  if (ticked.some((r) => r.type === "rule" && r.route === "org_request")) {
    parts.push(
      `Your organization's grant covers this project on this machine and ends at its own expiry, which is not the end of the run (you ask for up to ${relax.minutes} minutes). Observer cannot revoke it.`,
    );
  }
  if (ticked.some((r) => r.type === "tier")) {
    parts.push("The wider network is the one you already configured: the run is let start under it, and the scope is held by the task text and your word.");
  }
  return parts.join(" ");
}

/** assessReportLine says whether the run is reported to the organization. */
export function assessReportLine(relax: AssessRelaxPlan | null | undefined): string {
  if (!relax) return "";
  if (relax.reported) {
    return relax.tenancy === "individual"
      ? "This run is reported to your organization (you turned that on): when it started, ended and was imported."
      : "Runs on a node your organization manages are reported to it: when each started, ended and was imported, with the guardrails lifted.";
  }
  return "This run is not reported to your organization.";
}

/** The one action the plan's primary button takes. */
export type AssessAction = "start" | "ask" | "wait";

/** assessPrimary is the plan's primary button: Choose agent when nothing the
 *  organization must approve is ticked, Ask my organization when something is
 *  and no request was filed, a disabled wait while a held run is not approved,
 *  and Approved: start once it is. block is why the button is disabled. */
export function assessPrimary(
  plan: Pick<AssessPlan, "ok" | "reason" | "kind" | "target" | "target_typed" | "project" | "relax" | "held">,
  ticks: AssessTicks,
  confirmed: boolean,
  dockReady: boolean,
  launch: boolean,
): { action: AssessAction; label: string; block: string | null } {
  const org = assessTickedRows(plan.relax, ticks).filter((r) => r.route === "org_request");
  if (org.length === 0) return { action: "start", label: "Choose agent", block: assessReady(plan, confirmed, dockReady, launch) };
  if (plan.held?.ready) return { action: "start", label: "Approved: start", block: assessReady(plan, confirmed, dockReady, launch) };
  if (plan.held) {
    return { action: "wait", label: "Waiting for your organization", block: "Your organization has not approved this yet. This page updates when it does." };
  }
  // Asking starts nothing, so the terminal dock is not needed here.
  return { action: "ask", label: "Ask my organization", block: assessReady(plan, confirmed, true, true) };
}

/** assessRelaxOpen is whether a run still holds a guardrail in force or about
 *  to be bound (its state can change on its own). */
export function assessRelaxOpen(r: Pick<AssessRun, "relax" | "ended_at" | "phase">): boolean {
  if (r.phase === "cancelled" || r.ended_at) return false;
  return (r.relax ?? []).some((x) => x.state === "pending_bind" || x.state === "active" || x.state === "org_grant" || x.state === "tier");
}

/** The words of a guardrail's lifecycle state on a run. */
export const ASSESS_RELAX_STATE: Readonly<Record<string, { label: string; tone: Tone }>> = {
  pending_bind: { label: "waiting for the session", tone: "info" },
  active: { label: "in force", tone: "warn" },
  org_grant: { label: "under your organization's grant", tone: "warn" },
  not_bound: { label: "never took effect", tone: "neutral" },
  existing: { label: "your own approval covered it", tone: "neutral" },
  lost: { label: "no longer managed", tone: "neutral" },
  failed: { label: "could not be set", tone: "danger" },
  ended: { label: "ended", tone: "neutral" },
  tier: { label: "wider network for this run", tone: "warn" },
};

/** assessRelaxState is a relaxation state's label and tone; an unknown state reads as itself. */
export function assessRelaxState(state: string): { label: string; tone: Tone } {
  return ASSESS_RELAX_STATE[state] ?? { label: state.replace(/_/g, " ") || "unknown", tone: "neutral" };
}

const END_REASONS: Readonly<Record<string, string>> = {
  terminal_exit: "ended when the terminal closed",
  expired: "ended at its time limit",
  cancelled: "ended because the run was cancelled",
};

const RELAX_NOTES: Readonly<Record<string, string>> = {
  existing_row: "an approval of yours already covered this, so the run left it alone",
  create_failed: "the approval could not be created, so the guard kept asking",
  row_changed: "the approval was changed by someone else, so the run stopped managing it",
};

/** ASSESS_RULE_WORDS names each guard rule a run may lift by what it stops, not by its id: a person reads "Network and vulnerability scanner rule", and the id stays in the record (AssessRunRelax.key) for whoever needs it. */
export const ASSESS_RULE_WORDS: Readonly<Record<string, string>> = {
  "R-179": "Network and vulnerability scanner rule",
};

/** assessRuleWords is a lifted guard rule in words; a rule this table does not know reads as "A guard rule", never as its id. */
export function assessRuleWords(key: string): string {
  return ASSESS_RULE_WORDS[key] ?? "A guard rule";
}

/** assessRelaxLine is one guardrail of a run in one sentence: what it was,
 *  the state it is in, and how it ended or why it did not take effect. */
export function assessRelaxLine(x: AssessRunRelax): string {
  const name = x.type === "tier" ? "Wider sandbox network" : `${assessRuleWords(x.key)} lifted`;
  const state = assessRelaxState(x.state).label;
  const bits: string[] = [];
  if (x.type === "tier" && x.hosts && x.hosts.length > 0) bits.push(`hosts: ${x.hosts.join(", ")}`);
  if (x.grant_id) bits.push(`grant G-${x.grant_id}`);
  if (x.approval_id) bits.push(`approval #${x.approval_id}`);
  if (x.scope === "project") bits.push("whole project");
  if (x.end_reason && END_REASONS[x.end_reason]) bits.push(END_REASONS[x.end_reason]);
  if (x.note && RELAX_NOTES[x.note]) bits.push(RELAX_NOTES[x.note]);
  return `${name}: ${state}${bits.length > 0 ? ` (${bits.join("; ")})` : ""}`;
}

/** assessRelaxedLine says how many verdicts the run's guardrails changed, or
 *  "" when it was not counted. An org grant's count is by grant, so it is
 *  approximate and says so. */
export function assessRelaxedLine(r: { exact: number; approx: number } | null | undefined): string {
  if (!r) return "";
  const parts: string[] = [];
  if (r.exact > 0) parts.push(`${r.exact} ${r.exact === 1 ? "command" : "commands"} that the guard would have stopped ran under this run's approval`);
  if (r.approx > 0) parts.push(`about ${r.approx} under your organization's grant (counted by grant, so approximate)`);
  return parts.length > 0 ? `${parts.join("; ")}.` : "No command needed the lifted guardrail.";
}

const HELD_RULE_STATES: Readonly<Record<string, string>> = {
  waiting: "waiting for your organization",
  approved: "approved",
  narrower: "approved, but narrower than asked",
  declined: "declined",
  lapsed: "the request lapsed",
  queued: "queued: your organization could not be reached, so it will be sent on the next sync",
};

/** assessHeldRuleLine is one rule of a held run in one sentence. */
export function assessHeldRuleLine(r: AssessHeldRule): string {
  const base = `${r.rule}: ${HELD_RULE_STATES[r.state] ?? r.state}`;
  const bits: string[] = [];
  if (r.grant_id) bits.push(`grant G-${r.grant_id}`);
  if (r.request_id) bits.push(`request #${r.request_id}`);
  const tail = r.why ? ` (${r.why})` : "";
  return `${base}${bits.length > 0 ? ` [${bits.join(", ")}]` : ""}${tail}`;
}

/** assessRunState is a run's state words with the held answer folded in (a
 *  held run is waiting, or approved and ready to start) and, for a run that
 *  ended with nothing written, how it ended: the terminal closed, the time box,
 *  Stop. */
export function assessRunState(r: Pick<AssessRun, "state" | "phase" | "held" | "end_why"> & Partial<Pick<AssessRun, "runner" | "box">>): { label: string; tone: Tone; next: string } {
  if (r.phase === "held" && r.held?.ready) {
    return { label: "approved: start", tone: "success", next: "Your organization approved. Start the run when you are ready." };
  }
  // A box run has no agent and no terminal: it says its own words for the states it shares with the LLM red team (running, interrupted) and for the two that an agent's run words with an agent in them (report_ready, ended_empty).
  if (r.box && Object.prototype.hasOwnProperty.call(ASSESS_BOX_STATE, r.state)) return ASSESS_BOX_STATE[r.state];
  const words = assessState(r.state);
  // An Observer-run job has no agent and no model to validate: it ended, and what it wrote is a result, so the state is not painted as a success.
  if (r.runner && r.state === "validated") return { label: "ended", tone: "neutral", next: "The run ended and its result was written. Open the model to read it." };
  if (r.state === "ended_empty") {
    const why = ASSESS_END_WHY[r.end_why ?? ""] ?? "it ended";
    // What to do about it is built from the run's own facts (lib/secAssessEnded.ts) and drawn under this sentence by the row.
    return { ...words, next: `The agent wrote nothing into the run folder (${why}), so there is nothing to read or check.` };
  }
  return words;
}
/** assessCardEmpty is the card's line while no run exists. */
export const ASSESS_EMPTY = "No assessments yet. Start one above.";

// --- Time box, Stop and the git check (depth plan W0) ----------------------
//
// The server records the time box on the run at launch and derives the rest
// (deadline, over its time box, whether Stop applies, the git check's verdict)
// from the run record. The functions below only choose the sentences. None of
// them says a run was verified, confirmed or clean: the git check is a
// comparison of git state before and after the run, and says what it cannot see.

/** The words of how a run ended, when it did. */
export const ASSESS_END_WHY: Readonly<Record<string, string>> = {
  terminal_gone: "ended when the terminal closed",
  time_box: "closed by Observer at the time box",
  stopped: "stopped from this page",
};

/** The words of what happens at the deadline. */
export const ASSESS_BOX_ACTION: Readonly<Record<string, string>> = {
  stop_button: "Nothing closes the terminal for you; use Stop when you are ready",
  auto_close: "Observer closes the terminal at the deadline",
};

/** assessBoxActionWords is the deadline action in a sentence (an unknown value reads as the stop button). */
export function assessBoxActionWords(action: string | undefined): string {
  return ASSESS_BOX_ACTION[action ?? ""] ?? ASSESS_BOX_ACTION.stop_button;
}

/** assessTimeBoxLine is a run row's time line: its box while it runs, "over its
 *  time box" past the deadline, and how it ended. "" for a run recorded before
 *  time boxes. */
export function assessTimeBoxLine(r: Pick<AssessRun, "time_box_minutes" | "time_box_action" | "over_time_box" | "ended_at" | "end_why" | "phase">): {
  text: string;
  tone: Tone;
} {
  const n = r.time_box_minutes ?? 0;
  if (n <= 0 || r.phase === "held" || r.phase === "cancelled") return { text: "", tone: "neutral" };
  const box = `${n}-minute time box`;
  if (r.ended_at) {
    const why = ASSESS_END_WHY[r.end_why ?? ""] ?? "ended";
    return r.over_time_box
      ? { text: `Over its ${box}; ${why}.`, tone: "warn" }
      : { text: `Within its ${box}; ${why}.`, tone: "neutral" };
  }
  if (r.over_time_box) {
    return { text: `Over its ${box}. ${assessBoxActionWords(r.time_box_action)}.`, tone: "warn" };
  }
  return { text: `${box}. ${assessBoxActionWords(r.time_box_action)}.`, tone: "neutral" };
}

/** assessAuditLine is the run row's git check line, or null when the run has
 *  nothing to say (recorded before the check existed, or not started). A
 *  verdict taken well after the terminal was seen gone says how long after:
 *  anything changed in that gap, by anyone, is counted. */
export function assessAuditLine(r: Pick<AssessRun, "audit" | "audit_words" | "audit_at" | "ended_at"> & { runner?: unknown; box?: unknown }): { text: string; tone: Tone } | null {
  const a = r.audit ?? "";
  // An Observer-run job changes no file of the project, so there is no git check to read.
  if (a === "" || r.runner || r.box) return null;
  const words = r.audit_words || a.replace(/_/g, " ");
  let gap = "";
  if (r.audit_at && r.ended_at) {
    const mins = Math.round((Date.parse(r.audit_at) - Date.parse(r.ended_at)) / 60000);
    if (Number.isFinite(mins) && mins >= 2) gap = ` (taken ${mins} minutes after the terminal was seen gone)`;
  }
  // A change, and a comparison that could not cover every changed file, both
  // ask for a look; could_not_check (a snapshot failed) stays neutral as it was.
  return { text: `Git check: ${words}${gap}.`, tone: a === "changed" || a === "partly_checked" ? "warn" : "neutral" };
}

/** assessCanStop is whether the run row offers Stop. */
export function assessCanStop(r: Pick<AssessRun, "can_stop" | "phase">): boolean {
  return r.can_stop === true && r.phase !== "held" && r.phase !== "cancelled";
}

/** assessCanDeleteData is whether the run row offers Delete stored evidence:
 *  the run has some, and its terminal is not live (deleting the launch snapshot
 *  of a live run would leave its git check nothing to compare). */
export function assessCanDeleteData(r: Pick<AssessRun, "has_data" | "can_stop">): boolean {
  return r.has_data === true && r.can_stop !== true;
}

/** One sentence of the plan's "settings in force" list. `help` is the id of
 *  the help entry that explains it, when it has one. */
export type AssessLine = { text: string; tone: Tone; help?: string };

/** The words a rule carries when nothing but the task holds it: no helper and
 *  no check of Observer's own sits between the agent and the target. */
export const ASSESS_TASK_ONLY = "Held by the task only";

/** What holds the request limits when the request helper is written into the run folder: the task, and the helper for the requests that go through it. A request made another way is not counted or paced. */
export const ASSESS_HELPER_HOLDS =
  "Held by the task, and by the request helper for the requests that go through it. A request the agent makes another way, with curl or its own code, is not counted or paced.";

/** assessRequestLimitsLine is the request budget and pace in one sentence, or
 *  "" when neither is set (a kind that sends no requests). Today nothing between
 *  the agent and the target counts or paces them, and the sentence says so. */
function assessRequestLimitsLine(l: Pick<AssessLimits, "request_budget" | "pace_rps">, helperOn = false): string {
  const budget = l.request_budget ?? 0;
  const pace = l.pace_rps ?? 0;
  if (helperOn && (budget > 0 || pace > 0)) {
    const what = budget > 0 && pace > 0 ? `Request budget ${budget}, at most ${pace} a second` : budget > 0 ? `Request budget ${budget}` : `At most ${pace} ${pace === 1 ? "request" : "requests"} a second`;
    return `${what}. ${ASSESS_HELPER_HOLDS}`;
  }
  if (budget > 0 && pace > 0) {
    return `Request budget ${budget}, at most ${pace} a second. ${ASSESS_TASK_ONLY}: nothing between the agent and the target counts them.`;
  }
  if (budget > 0) return `Request budget ${budget}. ${ASSESS_TASK_ONLY}: nothing between the agent and the target counts them.`;
  if (pace > 0) return `At most ${pace} ${pace === 1 ? "request" : "requests"} a second. ${ASSESS_TASK_ONLY}: nothing between the agent and the target paces them.`;
  return "";
}

/** assessLimitsLines are the plan dialog's "settings in force" sentences. */
export function assessLimitsLines(l: AssessLimits | null | undefined, helperOn = false): AssessLine[] {
  if (!l) return [];
  const out: AssessLine[] = [
    { text: `Time box: ${l.time_box_minutes} minutes. ${assessBoxActionWords(l.time_box_action)}.`, tone: "neutral" },
  ];
  if (l.relaxation_note) out.push({ text: `Longer than the guardrail window: ${l.relaxation_note}.`, tone: "warn" });
  out.push(
    l.boundary_audit
      ? { text: `Git check: Observer compares the project's git state before and after the run. ${l.audit_limits}`, tone: "neutral" }
      : { text: "Git check: off. The run row will say the git state was not checked.", tone: "neutral" },
  );
  const requests = assessRequestLimitsLine(l, helperOn);
  if (requests) out.push({ text: requests, tone: "neutral" });
  return out;
}

/** settingLabel is a settings-card picker value in the card's own words, so the
 *  plan dialog and the Settings card never describe a choice two ways. */
function settingLabel(key: string, value: string | number | boolean): string {
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === key);
  return row?.optionLabels?.[String(value)] ?? String(value);
}

/** assessKiB is a size in bytes in the words the digest line uses. */
function assessKiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 bytes";
  return bytes < 1024 ? `${Math.round(bytes)} bytes` : `${(bytes / 1024).toFixed(1)} KiB`;
}

/** assessGroundingLine says what the task carries about the project: the digest
 *  of facts Observer read from the project's own files, how many sections it
 *  holds and its size, whether the open findings are left out, how many strings
 *  were left out and whether the project shows signs of being an AI application.
 *  "" when the plan has no grounding block. */
export function assessGroundingLine(g: AssessGrounding | null | undefined): string {
  if (!g) return "";
  if (g.mode === "off") return "No digest: the setting is off.";
  const sections = g.sections?.length ?? 0;
  const lead =
    g.mode === "without_findings"
      ? "The task carries a digest of facts from the project, without the open findings"
      : "The task carries a digest of facts from the project";
  const size =
    sections === 0
      ? "nothing could be read from the project's files"
      : `${sections} ${sections === 1 ? "section" : "sections"}, ${assessKiB(g.bytes)}`;
  const parts = [`${lead}: ${size}.`];
  if (g.dropped > 0) {
    parts.push(`${g.dropped} ${g.dropped === 1 ? "string was" : "strings were"} left out (characters the task does not accept, or the size cap).`);
  }
  if (g.ai_app) parts.push("Observer found signs that it is an AI application.");
  return parts.join(" ");
}

/** The environment-files choices in short words. The Settings card's own label
 *  for Hide says it acts as Warn where the run's sandbox cannot hide files,
 *  which is not true of a run whose sandbox can, so the one place that can
 *  describe a mode that is really in force uses these. */
export const ASSESS_SECRET_MODE_SHORT: Readonly<Record<string, string>> = {
  mask: "Hide in the sandbox",
  warn: "Warn",
  refuse: "Refuse",
  off: "Off",
};

function secretModeShort(mode: string): string {
  return ASSESS_SECRET_MODE_SHORT[mode] ?? mode;
}

/** Why a chosen mask acts as a warning, per closed reason (decision D32). Held to the Go table
 *  (internal/secassess secretmode.go) by a test. A reason this build does not know reads as the
 *  general one. */
export const ASSESS_MASK_DOWNGRADE: Readonly<Record<string, string>> = {
  no_backend: "no sandbox is chosen for this run yet",
  backend_cannot_mask: "the sandbox this run will use cannot hide files",
  launcher_cannot_report: "this daemon's launcher cannot report what the mask hid, and a mask nobody can check is not asked for",
};

function maskDowngradeWords(why: string | undefined): string {
  return ASSESS_MASK_DOWNGRADE[why ?? ""] ?? ASSESS_MASK_DOWNGRADE.backend_cannot_mask;
}

/** assessSecretModeLine says what happens to the environment files of a pen
 *  test: the choice, or, when the sandbox cannot do what was chosen (or an
 *  organization's setting differs), the choice and what applies instead. null
 *  when the plan names neither. */
export function assessSecretModeLine(configured: string | undefined, effective: string | undefined, downgrade?: string): AssessLine | null {
  const chosen = configured ?? effective;
  const inForce = effective ?? configured;
  if (!chosen || !inForce) return null;
  if (chosen !== inForce) {
    if (chosen === "mask" && inForce === "warn") {
      return {
        text: `Environment files: ${secretModeShort(chosen)} is chosen, but ${maskDowngradeWords(downgrade)}, so it acts as a warning.`,
        tone: "warn",
      };
    }
    return {
      text: `Environment files: ${secretModeShort(chosen)} is chosen, but ${secretModeShort(inForce)} is what applies to this run.`,
      tone: "warn",
    };
  }
  const words = inForce === "mask" ? secretModeShort(inForce) : settingLabel("security.assessments.workspace_secret_mode", inForce);
  return { text: `Environment files: ${words}.`, tone: "neutral" };
}

/** GROUNDING_HELP_ID is the help entry (lib/help.ts) the project-facts line opens. It is an id, not text a person reads. */
const GROUNDING_HELP_ID = "card.code_security_assess_grounding";

/** assessModelLines are the model contract's lines of the plan's "settings in
 *  force": what the task asks the agent for, what it carries about the project,
 *  what happens to environment files, and what the import will do. [] for a
 *  kind without a model contract. The plan's grounding block, when it has one,
 *  is the project-facts line (the digest's own size); otherwise the setting. */
export function assessModelLines(m: AssessModelSettings | null | undefined, grounding?: AssessGrounding | null): AssessLine[] {
  if (!m) return [];
  const out: AssessLine[] = [
    {
      text: `Result: the agent writes a structured assessment file (task version ${m.prompt_version}) and a report. Observer checks the structure and file references, and derives the importable findings from it; the agent writes no findings file.`,
      tone: "neutral",
    },
  ];
  if (m.frameworks) out.push({ text: `Frameworks asked for: ${settingLabel("security.assessments.tm_frameworks", m.frameworks)}.`, tone: "neutral" });
  if (m.method_extras) out.push({ text: `Abuse cases and attack trees: ${m.method_extras === "both" ? "both are asked for" : settingLabel("security.assessments.tm_method_extras", m.method_extras)}.`, tone: "neutral" });
  if (m.categories) out.push({ text: `Test categories: ${settingLabel("security.assessments.pt_categories", m.categories)}.`, tone: "neutral" });
  if (grounding) {
    out.push({ text: assessGroundingLine(grounding), tone: "neutral", help: GROUNDING_HELP_ID });
  } else if (m.grounding) {
    out.push({
      text: `Project facts in the task: ${settingLabel("security.assessments.grounding", m.grounding)}.`,
      tone: "neutral",
      help: GROUNDING_HELP_ID,
    });
  }
  const env = assessSecretModeLine(m.secret_mode, m.secret_mode_effective, m.secret_mode_downgrade);
  if (env) out.push(env);
  out.push({
    text: m.self_check
      ? "The agent is told to check its own file with Observer before it finishes."
      : "The agent is not asked to check its own file before it finishes.",
    tone: "neutral",
  });
  const band = m.import_min_band === "low" ? "every finding with a location in the code" : `findings at ${m.import_min_band} risk and above`;
  // "No cap" is the developer's own setting; the importer still keeps at most
  // 1,000 results per run, so the words never read as unlimited.
  const cap = m.findings_cap > 0 ? `at most ${m.findings_cap}, highest risk first` : "no cap (the importer keeps at most 1,000 results per run)";
  const rerun = m.rerun_dedup ? "a re-run updates the findings you already imported" : "each run's findings stay apart";
  out.push({ text: `On import: ${band}, ${cap}; ${rerun}.`, tone: "neutral" });
  return out;
}

/** assessSettingsLines is the whole "settings in force" list of a plan: the
 *  limits, then the model contract's lines with the project facts. The request
 *  limits come from the plan's limits, or from its model block when only that
 *  carries them. */
export function assessSettingsLines(plan: Pick<AssessPlan, "limits" | "model" | "grounding" | "probe"> | null | undefined): AssessLine[] {
  if (!plan) return [];
  const limits = plan.limits
    ? {
        ...plan.limits,
        request_budget: plan.limits.request_budget ?? plan.model?.request_budget,
        pace_rps: plan.limits.pace_rps ?? plan.model?.pace_rps,
      }
    : undefined;
  return [...assessLimitsLines(limits, plan.probe?.state === "on"), ...assessModelLines(plan.model, plan.grounding)];
}

// --- The plan's choices and facts (depth plan W3.3, W3.4, W4.1 to W4.6) -----
//
// Each helper below is one sentence or one row of the plan dialog. They carry
// what the server read from the project's own files and say what Observer does
// not know. None of them says the project is secure, clean or checked, and none
// says the agent's reasoning was looked at.

/** assessScopeChoiceLine says what the scope means for the task: with no places
 *  chosen the whole project; with some, a request to the agent, which is not
 *  stopped from reading anything. "" without a scope block. */
export function assessScopeChoiceLine(scope: Pick<AssessScope, "paths"> | null | undefined): string {
  if (!scope) return "";
  if (scope.paths.length === 0) return "By default the whole project is covered.";
  return `The task asks the agent to model only ${scope.paths.join(", ")}. It may read the rest for what calls it or what it calls, and it is told to list everything else as out of scope. That is a request in the task: the agent is not stopped from reading anything.`;
}

/** assessScopeToggle ticks or unticks a place in the chosen list. A place
 *  already chosen is not added twice, and a list already at its cap refuses
 *  another with a sentence (the server refuses too; this says so first). */
export function assessScopeToggle(current: readonly string[], place: string, on: boolean, max: number): { paths: string[]; error?: string } {
  const p = place.trim();
  if (!p) return { paths: [...current] };
  if (!on) return { paths: current.filter((x) => x !== p) };
  if (current.includes(p)) return { paths: [...current] };
  if (max > 0 && current.length >= max) return { paths: [...current], error: `At most ${max} places. Remove one first.` };
  return { paths: [...current, p] };
}

/** assessUnapplied is why the plan's button waits when the developer has typed
 *  something that is not in the task yet: a place not yet added to the scope, or
 *  a start command not yet used. null when everything typed has been applied. */
export function assessUnapplied(scopeTyped: string, startDirty: boolean, addressesDirty = false): string | null {
  if (scopeTyped.trim() !== "") return "Add the place you typed to the scope, or clear it first";
  if (startDirty) return "Use the start command you typed, or clear it first";
  if (addressesDirty) return "Use the addresses you typed, or clear them first";
  return null;
}

/** assessConsentKey is what the plan's consent tick is for: one target in one
 *  project. It is deliberately not tied to the plan read (every read mints a new
 *  run id): the consent holds while the plan is read again for a choice that
 *  does not change the target, and a new target or project clears it. */
export function assessConsentKey(projectHash: string | undefined, target: string, subAgents = false): string {
  // The sub-agents choice is part of what is confirmed, so changing it clears the tick.
  return `${projectHash ?? ""}|${target}${subAgents ? "|sub-agents" : ""}`;
}

/** The line beside a button that cannot be pressed when the plan's own refusal is already on screen in its note (the note names it in full). */
export const ASSESS_REFUSED_ABOVE = "Nothing can start here. The reason is in the note above.";

/** assessWaitingLine is the reason printed beside the disabled button. A plan the server refused says its reason in the note "This cannot start here" in the body of the dialog, and the footer would print the same sentence again (four lines for the helper refusal), so the footer points at the note and says the reason once. Any other reason (the target not chosen, the consent not ticked) is short and stands alone. null when nothing blocks. */
export function assessWaitingLine(block: string | null, plan: Pick<AssessPlan, "ok" | "reason" | "kind" | "project">): string | null {
  if (block === null) return null;
  const noteShown = !plan.ok && !!plan.reason && plan.kind.launchable && plan.project.on_disk;
  return noteShown && block === plan.reason ? ASSESS_REFUSED_ABOVE : block;
}

/** The note over a retest plan that was refused for particular findings: they are named, each with its reason, in the list of what the retest replays, so the note does not name the first of them again. */
export const ASSESS_RETEST_FINDINGS_NOTE =
  "The findings listed under What the retest replays cannot be replayed. Leave them out, then open the retest plan again. Nothing was started.";

/** assessPlanNotice is what the plan's note "This cannot start here" says: the server's sentence, except for a retest refused for named findings, whose list already says which and why (N-10). null when the plan is not refused. */
export function assessPlanNotice(plan: Pick<AssessPlan, "ok" | "reason" | "code" | "retest">): string | null {
  if (plan.ok || !plan.reason) return null;
  if (plan.code === "retest_findings" && (plan.retest?.refused ?? []).length > 0) return ASSESS_RETEST_FINDINGS_NOTE;
  return plan.reason;
}

/** assessPreviousOptionLabel is one earlier run in the comparison picker. */
export function assessPreviousOptionLabel(o: AssessPreviousOption, fmtDate?: (iso: string) => string): string {
  const scope = o.scope && o.scope.length > 0 ? `, scope ${o.scope.join(", ")}` : "";
  return `${assessRunLabel(ASSESS_COMPARED_KIND, o.created_at, fmtDate)}${scope}`;
}

/** The sentence under the comparison picker when the server gave none: what
 *  the earlier run's files mean for the agent. It claims no more than is true.
 *  Observer puts nothing from the earlier run in the task, and the task asks the
 *  agent not to open other runs' folders; that is a request, not a barrier,
 *  because an earlier run's files stay in the project's .observer/assessments
 *  folder where the agent can read them. */
export const ASSESS_PREVIOUS_NOTE =
  "Observer gives the agent nothing from the earlier run and asks it not to open other runs' folders. That is a request, not a barrier.";

/** assessPreviousNote is the sentence shown under the comparison picker: the
 *  server's, or ASSESS_PREVIOUS_NOTE when it sent none. */
export function assessPreviousNote(previous: Pick<AssessPrevious, "note"> | null | undefined): string {
  if (!previous) return "";
  const n = (previous.note ?? "").trim();
  return n === "" ? ASSESS_PREVIOUS_NOTE : n;
}

/** assessPreviousLine says which earlier run the new model is compared with,
 *  or that none is. The comparison is Observer's, made once the new model is
 *  checked; Observer puts nothing from the earlier run in the task. */
export function assessPreviousLine(previous: AssessPrevious | null | undefined, fmtDate?: (iso: string) => string): string {
  if (!previous) return "";
  if (previous.options.length === 0 && !previous.selected) {
    return "No earlier checked threat model of this project exists, so there is nothing to compare with.";
  }
  if (!previous.selected) return "No comparison: nothing is compared once the new model is checked.";
  const o = previous.options.find((x) => x.id === previous.selected);
  // A run the list no longer holds has no checked copy to compare with: say so
  // rather than promise a comparison.
  if (!o) return "The earlier run chosen is no longer among the earlier checked runs, so there may be nothing to compare with.";
  return `Compared with ${assessEarlierWords(assessRunLabel(ASSESS_COMPARED_KIND, o.created_at, fmtDate))} once the new model is checked.`;
}

/** assessStartChoice is the string that picks a start plan: its own `choice`,
 *  or its command when the server gave no choice (a plan in the project's own
 *  folder, or an older server). */
export function assessStartChoice(p: Pick<AssessStartPlan, "command" | "choice">): string {
  return p.choice ? p.choice : p.command;
}

/** assessStartInForce is the start choice in force: the server's pick until the
 *  developer chose, then what they chose (ASSESS_NONE is no declared command, ""). */
export function assessStartInForce(start: Pick<AssessStart, "selected_command">, chosen: string | undefined): string {
  if (chosen === undefined) return start.selected_command;
  return chosen === ASSESS_NONE ? "" : chosen;
}

/** assessStartSelectedPlan is the offered plan the start choice in force picks,
 *  or undefined for no command or one the developer typed. */
export function assessStartSelectedPlan(start: Pick<AssessStart, "plans" | "selected_command">, chosen: string | undefined): AssessStartPlan | undefined {
  const inForce = assessStartInForce(start, chosen);
  if (inForce === "") return undefined;
  return start.plans.find((p) => assessStartChoice(p) === inForce);
}

/** assessStartText is what the start field holds when nothing is being typed:
 *  the command of the plan in force (a plan's choice may carry its folder, which
 *  is not a command), or the text the developer typed. */
export function assessStartText(start: Pick<AssessStart, "plans" | "selected_command">, chosen: string | undefined): string {
  const p = assessStartSelectedPlan(start, chosen);
  return p ? p.command : assessStartInForce(start, chosen);
}

/** assessDirWords is a folder as the dialog says it: "web/" for web. */
function assessDirWords(dir: string): string {
  const d = dir.trim();
  return d.endsWith("/") ? d : `${d}/`;
}

/** assessPrepareSteps are the selected plan's preparation steps, [] when the
 *  plan in force has none (or is typed, or none). */
export function assessPrepareSteps(start: Pick<AssessStart, "plans" | "selected_command">, chosen: string | undefined): string[] {
  return assessStartSelectedPlan(start, chosen)?.prepare?.filter((s) => s.trim() !== "") ?? [];
}

/** assessPrepareOn is whether the preparation steps are ticked: the
 *  developer's tick when they made one, else what the server echoes (a held run
 *  keeps its own); false by default. It is only ever true for a plan that has
 *  steps. */
export function assessPrepareOn(start: Pick<AssessStart, "plans" | "selected_command" | "prepare">, chosen: string | undefined, ticked: boolean | undefined): boolean {
  if (assessPrepareSteps(start, chosen).length === 0) return false;
  return ticked ?? start.prepare === true;
}

/** The words of the opt-in to a start plan's preparation steps: a checkbox
 *  that is off until the developer ticks it, and one plain sentence on why. */
export const ASSESS_PREPARE_LABEL = "Run the preparation steps first";
export const ASSESS_PREPARE_WARNING = "Preparation steps can change local data in the project, for example its database file.";

/** assessStartLine says how the agent is told to start the application: with
 *  the command in force (and the folder it runs in, and whether its preparation
 *  steps run first), or to find one itself. "" without a start block. */
export function assessStartLine(start: AssessStart | null | undefined): string {
  if (!start) return "";
  if (start.selected_command) {
    const p = assessStartSelectedPlan(start, undefined);
    const cmd = p ? p.command : start.selected_command;
    const notes = [p?.cwd ? `in ${assessDirWords(p.cwd)}` : "", start.edited ? "typed by you" : ""].filter(Boolean);
    const prep = start.prepare === true && (p?.prepare?.length ?? 0) > 0 ? " It is told to run the preparation steps first." : "";
    return `The agent is told to start the application with: ${cmd}${notes.length > 0 ? ` (${notes.join(", ")})` : ""}.${prep}`;
  }
  if (start.not_preselected) {
    return "The project names start commands, but none is a well-known program, so none was chosen for you. Pick one, type one, or leave it and the agent is told to find one itself.";
  }
  return start.none_found
    ? "No start command was found, so the agent is told to find one itself."
    : "No start command is declared, so the agent is told to find one itself.";
}

/** ASSESS_START_NOTE_ID is the preflight note that says no start command was found. The "How the
 *  application starts" section says it, so the "Before it starts" list leaves it out while that
 *  section is on the page: a fact is stated once (UX-11). */
export const ASSESS_START_NOTE_ID = "no_start_command";

/** ASSESS_START_NONE_WORDS is the one sentence for a project with no readable start command, used
 *  when the server's own sentence (assessStartNote) did not come with the plan. It carries the cause,
 *  what happens and what to do, so nothing else says it. */
export const ASSESS_START_NONE_WORDS = "No start command could be read from the project's files; the agent will look for one or you can type it.";

/** assessStartNote is the server's sentence for "no start command" from the plan's preflight notes,
 *  or "" when there is none. The start section shows it in place of the note's row. */
export function assessStartNote(preflight: readonly AssessPreflightNote[] | null | undefined): string {
  return (preflight ?? []).find((n) => n.id === ASSESS_START_NOTE_ID)?.text.trim() ?? "";
}

/** assessPreflightApart is the preflight notes the "Before it starts" list shows: all of them, less
 *  the one the start section says in its own words when that section is on the page. */
export function assessPreflightApart(
  preflight: readonly AssessPreflightNote[] | null | undefined,
  start: AssessStart | null | undefined,
): AssessPreflightNote[] | undefined {
  if (!preflight) return undefined;
  return start ? preflight.filter((n) => n.id !== ASSESS_START_NOTE_ID) : [...preflight];
}

/** assessStartNoneWords is the sentence for a project with no readable start command and none typed
 *  or chosen, "" otherwise (a command in force is said by assessStartLine instead). It is the only
 *  statement of that fact on the page: the start line is not shown beside it. */
export function assessStartNoneWords(start: AssessStart | null | undefined, note?: string): string {
  if (!start || !start.none_found || start.plans.length > 0 || start.selected_command) return "";
  const n = (note ?? "").trim();
  return n === "" ? ASSESS_START_NONE_WORDS : n;
}

/** assessTypeLabel is the label of a field that offers a way to type something beside a list of
 *  choices: "Or type ..." when there are choices above it, "Type ..." when there are none, so the
 *  word "Or" never leads nothing. */
export function assessTypeLabel(what: string, offered: boolean): string {
  return `${offered ? "Or type" : "Type"} ${what}`;
}

/** assessStartPlanDetails are the small lines under one offered start command:
 *  the folder it runs in when that is not the project's own, its port, where it
 *  was read from, its preparation steps and the services it names. The selected
 *  plan's preparation steps are shown by the opt-in under it instead, so they
 *  are not listed twice. */
export function assessStartPlanDetails(p: AssessStartPlan, selected = false): string[] {
  const out: string[] = [];
  if (p.cwd && p.cwd.trim() !== "") out.push(`In the folder ${assessDirWords(p.cwd)}`);
  if (p.port && p.port > 0) out.push(`Port ${p.port}`);
  if (p.source) out.push(`Read from ${p.source}`);
  if (!selected && p.prepare && p.prepare.length > 0) out.push(`Preparation steps, not run unless you choose to: ${p.prepare.join("; ")}`);
  if (p.needs && p.needs.length > 0) out.push(`Needs: ${p.needs.join(", ")}. The sandbox has no container engine.`);
  return out;
}

/** The preflight levels in the order they show, with their words and tones. */
const ASSESS_PREFLIGHT_LEVELS: readonly { level: string; label: string; tone: Tone }[] = [
  { level: "likely_fails", label: "Likely to fail", tone: "danger" },
  { level: "warn", label: "Worth knowing", tone: "warn" },
  { level: "info", label: "Note", tone: "neutral" },
];

/** One row of "Before it starts". */
export type AssessPreflightRow = { id: string; level: string; label: string; tone: Tone; text: string };

/** assessPreflightRows are the plan's preflight notes in the order the dialog
 *  shows them: the ones likely to fail first, then the ones worth knowing, then
 *  the plain notes, each level in the order the server gave. A level Observer
 *  has no words for reads as a plain note, last. They are advice: none of them
 *  stops a launch. */
export function assessPreflightRows(notes: readonly AssessPreflightNote[] | null | undefined): AssessPreflightRow[] {
  const rank = (level: string) => {
    const i = ASSESS_PREFLIGHT_LEVELS.findIndex((l) => l.level === level);
    return i < 0 ? ASSESS_PREFLIGHT_LEVELS.length : i;
  };
  return (notes ?? [])
    .map((n, i) => ({ n, i }))
    .sort((a, b) => rank(a.n.level) - rank(b.n.level) || a.i - b.i)
    .map(({ n }) => {
      const def = ASSESS_PREFLIGHT_LEVELS.find((l) => l.level === n.level) ?? ASSESS_PREFLIGHT_LEVELS[ASSESS_PREFLIGHT_LEVELS.length - 1];
      return { id: n.id, level: n.level, label: def.label, tone: def.tone, text: n.text };
    });
}

/** assessToolLine is one tool of the sandbox in a sentence: what it is for,
 *  whether Observer found it in the sandbox's standard folders (it looks from
 *  outside, so it can say it could not tell), what the agent does without it,
 *  and that a scanner may need the developer's answer. */
export function assessToolLine(t: AssessToolRow): string {
  const dot = (s: string) => {
    const x = s.trim();
    return x === "" ? "" : /[.!?]$/.test(x) ? x : `${x}.`;
  };
  const parts: string[] = [];
  const purpose = dot(t.purpose);
  if (purpose) parts.push(purpose);
  if (t.present === true) parts.push("Found in the sandbox's standard folders.");
  else if (t.present === false) {
    parts.push("Not found in the sandbox's standard folders.");
    const fb = dot(t.fallback);
    if (fb) parts.push(fb);
  } else {
    parts.push("Observer could not tell whether it is there; the agent checks for itself.");
  }
  if (t.guarded) parts.push("It may need your answer: Observer's guard can ask before it runs.");
  return parts.join(" ");
}

/** assessEnvLine is the sentence about environment files in the folder, as the
 *  server gave it, or "". */
export function assessEnvLine(env: AssessEnv | null | undefined): string {
  return (env?.line ?? "").trim();
}

/** The sentence that goes with the environment-files line: only the top level
 *  of the folder is counted. An environment file in a subfolder is not, so a
 *  count of none is not a claim about the whole project. A secret a scanner has
 *  found in one still reaches Observer's findings. */
export const ASSESS_ENV_TOP_LEVEL =
  "Only environment files at the top level of this folder are counted. Those in subfolders are not; if a scanner has found a secret in one, Observer's findings still know about it.";

/** assessEnvFilesLine names the environment files (names only, never
 *  contents), the first six and how many more there are. "" when there are
 *  none. */
export function assessEnvFilesLine(env: AssessEnv | null | undefined): string {
  const files = env?.files ?? [];
  if (files.length === 0) return "";
  const shown = files.slice(0, 6);
  const more = Math.max(files.length, env?.count ?? 0) - shown.length;
  return `Named: ${shown.join(", ")}${more > 0 ? `, and ${more} more` : ""}.`;
}

/** How a rule is held, in the order of what the words promise. task_only: the
 *  task is all there is. prevents: Observer holds it outside the task. detects:
 *  Observer looks afterwards and prevents nothing. stops: the limit is advice,
 *  and the developer can stop the run. noted: Observer or the request helper
 *  says something about it and Observer has no more specific word for what. */
export type AssessHeldKind = "task_only" | "prevents" | "detects" | "stops" | "noted";

/** The words of each way of being held. Only a check that prevents reads as
 *  held outside the task. */
export const ASSESS_HELD_WORDS: Readonly<Record<AssessHeldKind, string>> = {
  task_only: ASSESS_TASK_ONLY,
  prevents: "Held outside the task",
  detects: "Checked afterwards, not prevented",
  stops: "You can stop the run; the limit is advisory",
  noted: "Noted outside the task, not a guarantee",
};

/** One row of "What holds each rule". */
export type AssessSafetyDisplayRow = {
  id: string;
  rule: string;
  /** The words of the pill (ASSESS_HELD_WORDS of `kind`). */
  held: string;
  kind: AssessHeldKind;
  /** The pill's tone: only a check that prevents is more than neutral. */
  tone: Tone;
  promptOnly: boolean;
  /** Where else the rule is held, or what Observer notes about it, when it says anything. */
  where: string[];
};

/** assessSafetyRows says, for each rule, how it is held: by the task alone, or
 *  with a check of Observer's own that prevents it, looks at it afterwards, only
 *  lets the developer stop the run, or (a kind Observer has no words for, or a
 *  request helper) is merely noted. The words come from the row's
 *  `observer_kind`, never from the fact that the observer cell has text. A "-"
 *  in a cell means nothing there, and an observer check with no text to show
 *  cannot be claimed. */
export function assessSafetyRows(rows: readonly AssessSafetyRow[] | null | undefined): AssessSafetyDisplayRow[] {
  const cell = (s: string | undefined) => {
    const t = (s ?? "").trim();
    return t === "" || t === "-" ? "" : t;
  };
  return (rows ?? []).map((r) => {
    const where: string[] = [];
    const helper = cell(r.helper);
    const observer = cell(r.observer);
    const reported = (r.observer_kind ?? "").trim();
    // A kind is believed only with an observer cell that explains it.
    const known = observer && (reported === "prevents" || reported === "detects" || reported === "stops") ? reported : "";
    let kind: AssessHeldKind;
    if (r.prompt_only) kind = "task_only";
    else if (known) kind = known;
    else if (observer || helper) kind = "noted";
    else kind = "task_only";
    if (helper) where.push(`Request helper: ${helper}`);
    if (observer) where.push(kind === "noted" ? `Observer notes: ${observer}` : `Observer: ${observer}`);
    return {
      id: r.id,
      rule: r.rule,
      held: ASSESS_HELD_WORDS[kind],
      kind,
      tone: kind === "prevents" ? "info" : "neutral",
      promptOnly: r.prompt_only,
      where,
    };
  });
}

// --- The request helper (depth plan W5b) -------------------------------------

/** What the plan says about the request helper when it is written: where it goes, what it does and that its log is a file the agent can write. */
export const ASSESS_HELPER_ON =
  "Observer writes these two files into the run folder before the agent starts; the helper sends requests to the target address only, applies the pace and the request budget, and logs each request to probes.jsonl. The log is a file the agent can write.";

/** ASSESS_HELPER_ON_SEVERAL is ASSESS_HELPER_ON for a pen test of several addresses: the helper sends to the addresses of the run, not to one. */
export const ASSESS_HELPER_ON_SEVERAL = ASSESS_HELPER_ON.replace("to the target address only", "to the target addresses only");

/** What the plan says when the setting is off. */
export const ASSESS_HELPER_OFF = "The request helper is off (a setting): nothing is written, and every finding's evidence reads No log.";

/** What follows the reason when the helper is left out. */
export const ASSESS_HELPER_WITHHELD_TAIL = "Every finding's evidence reads No log.";

/** What the plan says when the helper is on: a request made another way is not in the log, so the finding it backs reads No log. */
export const ASSESS_HELPER_OTHER_WAY =
  "A request the agent makes another way, with curl or its own code, is not logged, and a finding that rests on it reads No log.";

/** The files the helper is, when the plan names none. */
const ASSESS_HELPER_FILES: readonly string[] = ["probe.py", "probe.json"];

/** ASSESS_SETTINGS_WHERE is where the assessment settings are on the screen: the Settings page, its Guard section and the Code security card in it. A sentence that sends a reader to a setting names this and the row's label, never a config key. */
export const ASSESS_SETTINGS_WHERE = "Settings > Guard > Code security";

/** The settings-card row that switches the pen test's second pass. */
export const ASSESS_SECOND_PASS_SETTING = "security.assessments.pentest_second_pass";

/** AssessSecondPassPlan is the confirmation's line about the second pass: whether it is on, whether this run can have one, what it costs and the words. */
export type AssessSecondPassPlan = {
  /** on | off: what the run will record at launch. */
  mode: string;
  /** The request helper is in force, so the run's log can say what is thin. When false the words say why there is none. */
  available: boolean;
  /** An estimate, not a measurement: a pen test that reaches the bar costs about cost_times to cost_times_high times what a pen test cost before the bar was added (our own test runs on a sample app, not a measurement of your app). */
  cost_times: number;
  cost_times_high?: number;
  /** The logged requests each test category needs before the agent's own check says it is done (0 when the plan has no bar). */
  bar?: number;
  /** The config key that switches it. */
  setting: string;
  /** The keys of the settings the words tell the developer to lower to spend less (the request budget, then the run's time box). Each gets a link to its row; absent when the words do not say it (no request helper). */
  spend_settings?: string[];
  words: string;
};

/** The saved outcome of a run's second pass. Scalars and category ids only. */
export type AssessSecondPassRecord = {
  /** ran | not_run. */
  state: string;
  /** Why none ran: a closed word (setting_off, could_not_type, terminal_closed, stopped, no_first_pass or a gate reason). */
  why?: string;
  at?: string;
  /** observer | developer. */
  by?: string;
  categories?: string[];
  requests_left: number;
  requests_used: number;
  minutes_left: number;
};

/** AssessSecondPassRun is what a pen test run row says about its second pass. `words` is always set; `can_start` shows the button; `why_not` explains a missing button on a live run. */
export type AssessSecondPassRun = {
  /** on | off: the setting as recorded at launch. */
  mode: string;
  record?: AssessSecondPassRecord;
  words: string;
  can_start: boolean;
  why_not?: string;
  thin?: string[];
  /** The logged requests each test category needs, the same bar the agent's check and the second pass use. */
  bar?: number;
  requests_left: number;
  minutes_left: number;
};

/** assessSecondPassLine is the sentence the run row shows about a second pass, or "" when the run's kind has none. */
export function assessSecondPassLine(run: { second_pass?: AssessSecondPassRun } | null | undefined): string {
  const sp = run?.second_pass;
  if (!sp) return "";
  const parts = [sp.words];
  // A button that is missing on a live run is always explained.
  if (!sp.can_start && sp.why_not) parts.push(sp.why_not);
  return parts.filter((x) => x !== "").join(" ");
}

/** assessSecondPassCanStart says the row offers Run a second pass: the server says it can start now (the terminal is live, none ran, room is left, categories are thin). */
export function assessSecondPassCanStart(run: { second_pass?: AssessSecondPassRun } | null | undefined): boolean {
  return run?.second_pass?.can_start === true;
}

/** AssessSecondPassStart is the answer of POST /second-pass: started, or the task text to paste when Observer could not type it. */
export type AssessSecondPassStart = { started: boolean; prompt?: string; words?: string };

/** The settings-card row that switches the helper, so the plan names it by its label and a refusal links to it. */
export const ASSESS_HELPER_SETTING = "security.assessments.probe_helper";

/** AssessHelperView is the plan's request helper block as the dialog draws it. */
export type AssessHelperView = {
  state: "on" | "off" | "withheld";
  /** The sentence that says what the block means for this run. */
  lead: string;
  /** The files written into the run folder (none unless the helper is on). */
  files: string[];
  /** The run folder, "" when nothing is written. */
  dir: string;
  /** The request budget and pace, then any note, each a sentence. */
  facts: string[];
};

/** assessHelperView words the plan's request helper block: what is written and where, the budget and pace, and what a finding reads when nothing is. `several` is a plan of several addresses (the helper then sends to "the target addresses"). A state this view does not know reads as withheld (nothing is written, every finding reads No log), never as on. */
export function assessHelperView(p: AssessProbePlan | null | undefined, several = false): AssessHelperView | null {
  if (!p) return null;
  const dot = (t: string) => {
    const x = t.trim();
    return x === "" ? "" : /[.!?]$/.test(x) ? x : `${x}.`;
  };
  if (p.state === "on") {
    const files = (p.files ?? []).filter((f) => typeof f === "string" && f !== "");
    const budget = p.budget > 0 ? `Request budget: ${p.budget} ${p.budget === 1 ? "request" : "requests"}.` : "";
    const pace = p.pace_rps > 0 ? `Pace: at most ${p.pace_rps} ${p.pace_rps === 1 ? "request" : "requests"} a second.` : "";
    return {
      state: "on",
      lead: several ? ASSESS_HELPER_ON_SEVERAL : ASSESS_HELPER_ON,
      files: files.length > 0 ? files : [...ASSESS_HELPER_FILES],
      dir: p.dir ?? "",
      facts: [budget, pace, ASSESS_HELPER_OTHER_WAY].filter((x) => x !== ""),
    };
  }
  if (p.state === "off") {
    const label = CODE_SECURITY_SETTINGS.find((r) => r.key === ASSESS_HELPER_SETTING)?.label;
    return {
      state: "off",
      lead: ASSESS_HELPER_OFF,
      files: [],
      dir: "",
      facts: label ? [`The setting is "${label}" (${ASSESS_SETTINGS_WHERE}).`] : [],
    };
  }
  const reason = dot(p.withheld_reason ?? "") || "The request helper is left out of this run.";
  return { state: "withheld", lead: `${reason} ${ASSESS_HELPER_WITHHELD_TAIL}`, files: [], dir: "", facts: [] };
}

/** assessNoteDraft is the scope note field's state: the text being typed and
 *  the note (the dialog's) it was last in step with. */
export type AssessNoteDraft = { text: string; seen: string };

/** assessNoteDraftFor is the note field's state for the note the dialog holds
 *  now. While that note is the one the field was last in step with, what is
 *  typed stays; when the dialog's note changes (another project, a plan read
 *  again, a note cleaned or cleared by the server), the field follows it, so it
 *  never shows a note the choices no longer hold. The same state is returned
 *  when nothing changed, so a caller can tell. */
export function assessNoteDraftFor(prev: AssessNoteDraft, note: string): AssessNoteDraft {
  return prev.seen === note ? prev : { text: note, seen: note };
}

// --- The run record (secassess-runs.json) -----------------------------------
//
// The record of runs lives in one file in Observer's data folder. When it
// cannot be read the list is empty because of that, not because nothing was
// run, and every route that records a run answers 409 with run_record_unreadable
// (run_record_full and run_record_busy are its two milder siblings). The way
// out is to rename the file; Observer does not do that for the developer (the
// route that would is owner-local and this module adds no guard rule), so the
// words below only say how, and what it costs.

/** The run record's file name, in Observer's data folder. */
export const ASSESS_RUN_RECORD_FILE = "secassess-runs.json";

/** assessRunsUnreadableWords is what the runs list says when its record cannot
 *  be read: one line for the callout, the record's path when the server gave
 *  it, the steps that free it, and what taking them costs. */
export function assessRunsUnreadableWords(file?: string): { line: string; where: string; steps: string[]; cost: string; effect: string } {
  const name = (file ?? "").split(/[\\/]/).pop() || ASSESS_RUN_RECORD_FILE;
  return {
    line: `The run record (${name}) cannot be read, so runs may be missing from this list. Nothing was deleted.`,
    where: file ? `The record is ${file}.` : `The record is ${ASSESS_RUN_RECORD_FILE}, in Observer's data folder.`,
    effect:
      "While it cannot be read no run can be started, stopped, checked or imported: a run that could not be recorded would have no time limit, no Stop and no closing check. The file is left as it is, and Observer does not move it for you.",
    steps: [
      "Close any other Observer that has this file open.",
      `In Observer's data folder, rename ${ASSESS_RUN_RECORD_FILE} to ${ASSESS_RUN_RECORD_FILE}.bad.`,
      "Reopen this page.",
    ],
    cost:
      "The run list and each listed run's stored evidence (its checked model and git snapshots) will be gone. The project files and the reports under .observer/assessments in each project are untouched.",
  };
}

// --- What a refused request says --------------------------------------------
//
// The assess routes answer a refusal with JSON {error, code, ...}: the machine
// code is closed, and ASSESS_REFUSALS gives every one of them words, so no
// button falls back to "this could not be done" or to the raw JSON. The server
// sends its own sentence too; where that sentence names the cause (which tool,
// which rule, which port) it is the one shown. A test reads the codes out of
// the Go sources and fails when one has no row here.

/** One refusal code in words. */
export type AssessRefusal = {
  words: string;
  /** The server's own sentence names the cause (the tool, the rule, the port), so it is shown instead when present. */
  own?: boolean;
};

const RUN_RECORD_RECOVERY = `To recover, close any other Observer that has it open, rename ${ASSESS_RUN_RECORD_FILE} to ${ASSESS_RUN_RECORD_FILE}.bad in Observer's data folder, then try again. The run list and each listed run's stored evidence will be gone; the project files and the reports under .observer/assessments are untouched.`;

/** The label of the request helper's switch in Settings, which the refusals name (read from the settings table, never copied). */
const HELPER_SWITCH = CODE_SECURITY_SETTINGS.find((r) => r.key === ASSESS_HELPER_SETTING)?.label ?? "Request helper for penetration tests";

/** Every machine code an assess route answers a refusal with, in words. */
export const ASSESS_REFUSALS: Readonly<Record<string, AssessRefusal>> = {
  // Run a second pass (the pen test's second pass). The server's sentence says which and what is left, so it is shown.
  unknown_run: { words: "That run is not on this machine.", own: true },
  no_second_pass: { words: "Only a penetration test has a second pass.", own: true },
  not_live: { words: "The run's terminal is not open, so a second pass cannot be started. Start a new pen test to test more.", own: true },
  already_ran: { words: "A second pass already ran for this run. A run gets one.", own: true },
  no_first_pass: { words: "The agent has not written its report and assessment file yet, so there is no first pass to continue.", own: true },
  nothing_left: { words: "There is nothing left for a second pass to do: the time or the request budget is spent, or every category has enough requests.", own: true },
  no_launcher: { words: "This process cannot type into a terminal. Open the dashboard from the running Observer and try again.", own: true },
  second_pass_failed: { words: "The second pass could not be started. Nothing was typed into the terminal.", own: true },
  // The run record cannot be used.
  run_record_unreadable: {
    words: `The run record cannot be read, so no assessment run is started or changed: a run that could not be recorded would have no time limit, no Stop and no closing check. Nothing in the file was changed. ${RUN_RECORD_RECOVERY}`,
  },
  run_record_full: {
    words: "The run record is full of runs that are still in use, so a new run could not be recorded. Stop a running assessment, or wait for it to end, and try again.",
  },
  run_record_busy: { words: "Another Observer process is writing the run record. Try again in a moment." },
  // A launch, a request or a plan that no longer matches.
  plan_changed: {
    words:
      "The task changed after you read it, because a setting or the project changed. Nothing was started. Close this window and open the assessment again to read the new task, then start it.",
  },
  held_run_mismatch: { words: "This launch is not the run that was held for your organization's approval. Nothing was started. Read the plan again.", own: true },
  // The choices made on the plan (depth plan W3.3, W4.1, W4.4). The server's
  // sentence names the place, the command or the file, so it is shown instead.
  scope_invalid: {
    words:
      "A place in the scope is not a path inside the project, or is written in a way that is not accepted. Nothing was started. Fix or remove it, then read the plan again.",
    own: true,
  },
  start_invalid: {
    words:
      "The start command cannot be used. It is at most 8 words of letters, digits and a few plain marks, with no quotes, pipes or variables. Nothing was started. Edit it, or leave it empty and the agent will look for one.",
    own: true,
  },
  secret_files_open: {
    words:
      "The setting for environment files is Refuse, and Observer's findings hold an open secret in one of this project's environment or key files. Nothing was started. Deal with that finding, or change the setting.",
    own: true,
  },
  findings_unreadable: {
    words:
      "The setting for environment files is Refuse, and Observer could not read its findings for this project, so it cannot tell whether a secret is open in an environment or key file. Nothing was started. Try again, or change the setting.",
    own: true,
  },
  // The request helper (depth plan W5b): the task says its two files are in the run folder, so a launch that cannot write them does not start.
  helper_exists: {
    words:
      "The run folder already holds a different probe.py or probe.json from an earlier attempt, so the run did not start and nothing there was changed. Look in .observer/assessments, or turn off \"" + HELPER_SWITCH + "\" in " + ASSESS_SETTINGS_WHERE + ", then try again.",
  },
  helper_not_written: {
    words:
      "The request helper could not be written into the run folder, so the run did not start. The folder may be missing or not writable. Check that the project folder can be written to, or turn off \"" + HELPER_SWITCH + "\" in " + ASSESS_SETTINGS_WHERE + ", then try again.",
  },
  // The live recording (lane A3): a launch that asked to be recorded and cannot be. The server's sentence says why and names the setting.
  record_refused: {
    words:
      "This test cannot be recorded, so it did not start. To run the assessment without a recording, choose \"Run without recording\" in the launch dialog, or turn off the recording in " + ASSESS_SETTINGS_WHERE + ", then try again.",
    own: true,
  },
  // The eligibility rules (E1 to E10): the server's sentence says which one and what to do.
  not_agent_shaped: { words: "This assessment has no agent launch, so nothing was started.", own: true },
  project_missing: { words: "The project's folder is not on this machine, so nothing was started.", own: true },
  target_required: { words: "This assessment needs a target on this machine. Name one, then start it again.", own: true },
  target_unconfirmed: { words: "The confirmation does not match the target. Confirm the exact target shown, then start it again.", own: true },
  target_reserved_port: { words: "The target is on a port that Observer or its sandbox needs. Use the port your development server uses.", own: true },
  targets_single_only: { words: "This kind of test takes one address. Remove the extra addresses and start it again.", own: true },
  targets_too_many: { words: "A pen test covers up to three local addresses of one project. Remove one and start it again.", own: true },
  targets_conflict: { words: "Two addresses share a port or a name. Give each address its own, then start it again.", own: true },
  subagents_not_offered: { words: "This kind of test has no switch for the agent's own sub-agents. Only the pen test has one. Leave it off and start it again.", own: true },
  subagents_need_helper: { words: "Sub-agents need Observer's request helper, because it keeps one budget, one pace and one log for all of them, and the helper is not in use for this run. Turn the request helper on, or leave sub-agents off, then start it again.", own: true },
  retest_several_addresses: { words: "A retest checks one finding of a run that tested one address. This run tested several, so start a new pen test of the same addresses.", own: true },
  sandbox_required: { words: "This assessment runs only in a sandbox, so nothing was started.", own: true },
  sandbox_unavailable: { words: "No sandbox is available for this agent on this machine, so nothing was started. The assessment is never run unsandboxed.", own: true },
  tier_not_confined: { words: "The sandbox network is not confined enough for this assessment, so nothing was started.", own: true },
  tool_not_proxy_routed: { words: "This agent is not routed through Observer's proxy, so it would start with no route to its model. Pick another agent.", own: true },
  backend_not_grounded: { words: "No sandbox backend on this machine fits this assessment, so nothing was started.", own: true },
  source_not_live: { words: "A sandboxed assessment needs the live workspace, so nothing was started.", own: true },
  // The consent rows (guardrails a run may ask to lift).
  relax_disabled: { words: "Lifting a guardrail is turned off for this assessment in Settings, so nothing was started.", own: true },
  needs_org: { words: "This guardrail is governed by an organization this node is not enrolled with, so it cannot be lifted here.", own: true },
  tier_above_max: { words: "A wider sandbox network is above the highest level Settings allows, so none is offered.", own: true },
  tier_unsupported: { words: "The sandbox network is at a level a run cannot be widened from, so none is offered.", own: true },
  needs_allow_hosts: { words: "A wider sandbox network is offered only with a list of the hosts the box may reach. Set that list under the sandbox settings first.", own: true },
  needs_org_setting: { words: "Your organization sets the sandbox network on this machine, so it cannot be widened here. Ask your administrator.", own: true },
  relaxation_not_available: { words: "That guardrail cannot be lifted for this assessment.", own: true },
  unknown_relaxation: { words: "That guardrail is not one this assessment offers. Read the plan again." },
  relaxation_not_granted: {
    words: "Your organization has not approved that guardrail for this project yet, or its grant ends too soon. Ask your organization first, then start the run once it is approved.",
    own: true,
  },
  relaxation_held_by_another_run: {
    words: "Another assessment run in this project already holds the approval for that guardrail. Wait for that run to end, or use the session scope.",
    own: true,
  },
  // Asking the organization.
  not_enrolled: { words: "This node is not enrolled with an organization, so there is nobody to send a request to." },
  not_held: { words: "The run is no longer waiting for your organization." },
  nothing_to_request: { words: "Nothing ticked needs your organization's approval: start the run instead." },
  bad_request: { words: "The request was not accepted.", own: true },
  refused: { words: "The request was refused before it was sent.", own: true },
  too_many_open: { words: "You already have the most open requests to your organization that are allowed. Wait for one to be answered, then try again." },
  outbox_full: { words: "Your organization is unreachable and the queue of unsent requests is full. Try again when it can be reached." },
  send_failed: { words: "The request could not be sent to your organization.", own: true },
  // Stop, Validate and the stored model.
  not_started: { words: "The run has not started, so it has no terminal to stop and no model to check yet." },
  run_running: { words: "The run has not ended, so its model may still be written. Validate again when it ends, or use Validate anyway." },
  no_model: { words: "The run has not written assessment.json yet." },
  no_model_contract: { words: "This run was not started under a result contract that has a model to check." },
  project_gone: { words: "The project's folder is no longer on this machine, so its files cannot be checked against the model." },
  validation_timeout: { words: "The check of the model did not finish in time. Nothing was recorded. Try again." },
  no_stored_model: { words: "No checked copy of this run's model is stored. Check the model again." },
  // The fix and export routes of the model view (depth plan W6b).
  unknown_item: {
    words:
      "The stored model holds no threat or finding with that id: the checked copy may have been replaced since this list was read. Nothing was started. Close the model and open it again.",
  },
  no_location: {
    words: "This item cites no place that Observer found in the project and can name in a task, so there is nothing to point a fix at. Nothing was started.",
  },
  bad_format: { words: "The download format is not one Observer offers. Nothing was saved. Use one of the two download buttons." },
  fix_too_large: { words: "This item's task does not fit the size limit for a task, so it cannot be started from here. Nothing was started." },
  prompt_digest_required: {
    words: "The launch did not name the task you read, so nothing was started. Close this window, open Fix with an agent again, read the task and choose an agent.",
  },
  // The comparison with an earlier run (the model view's "Changes since").
  since_unknown: { words: "The run to compare with is not listed, or it is this run. Choose another run.", own: true },
  since_mismatch: { words: "A run can be compared only with an earlier run of the same project and the same kind of assessment.", own: true },
  since_not_earlier: { words: "The run to compare with was started after this one. A run can be compared only with an earlier run.", own: true },
  since_no_model: { words: "The earlier run has no stored model to compare with: it was deleted, or its model was not kept.", own: true },
  since_not_threat_model: { words: "Only a threat model with a kept model can be compared with an earlier run.", own: true },
  // The retest of earlier findings (depth plan W7.2): labels only, so every refusal says nothing was started or, for the export, that there is none.
  retest_run_unknown: {
    words: "The run to retest is not in the run history, so nothing was started. Open the penetration test or red team run again and start the retest from there.",
  },
  retest_run_mismatch: {
    words: "That run belongs to another project, or it was not a penetration test or red team run, so it cannot be retested here. Nothing was started.",
  },
  retest_no_model: {
    words: "That run has no checked model kept, so there are no stored requests to replay. Check the run's model first. Nothing was started.",
  },
  retest_findings: {
    words: "Choose between 1 and 8 findings that have a stored request to replay. Nothing was started.",
    own: true,
  },
  retest_helper: {
    words:
      "A retest needs the request helper, which sends the stored requests and logs them. The helper is off, or it was left out because python3 was not found, so nothing was started. Turn on \"" + HELPER_SWITCH + "\" in " + ASSESS_SETTINGS_WHERE + ", and install python3 on this machine if it was left out.",
  },
  retest_too_large: {
    words: "The stored requests of these findings do not fit the request helper's settings file. Choose fewer findings. Nothing was started.",
  },
  retest_no_export: {
    words: "A retest has no export of its own: its labels are shown on the findings of the run it replayed.",
  },
  // Replay this finding (lane A2): the other refusals of the replay route are the replay reasons table's own sentences (secassess.ReplayReasons), shown as the server sends them.
  bad_finding: { words: "Name the finding to replay by its id. Nothing was started.", own: true },
  // Close and reopen from a replay (lane A6): decided by the held-launch confirm rule; an agent's or a box's sender is refused, one Observer could not place is allowed and recorded as such.
  agent_cannot_close: { words: "A process an AI agent started cannot close a finding. Closing one is a person's reading of a replay: open the finding in the dashboard and click the button there.", own: true },
  agent_cannot_reopen: { words: "A process an AI agent started cannot reopen a finding. Open the finding in the dashboard and click the button there.", own: true },
  caller_refused: { words: "Observer did not change the finding: the check it uses for releasing a held launch refused this sender (it came from inside a box). Click the button in this dashboard, in your own browser window, not from a terminal, a script or a program running inside a box.", own: true },
  caller_check_off: { words: "Observer did not change the finding: this dashboard cannot check who sent the request, because terminals are off on this machine. Turn them on under Session attach and Components in the settings, then restart.", own: true },
  caller_check_unbuilt: { words: "Observer did not change the finding: this dashboard cannot check who sent the request, because this build or this machine has no terminals. Nothing in this dashboard changes that.", own: true },
  store_unreadable: { words: "The findings store could not be read, so nothing was changed.", own: true },
  store_failed: { words: "The findings store could not be written, so nothing was changed.", own: true },
  not_closed_by_replay: { words: "This finding is not closed from a replay now, so there is nothing to reopen here.", own: true },
  not_validated: { words: "Check the model first: use Validate, then import. The import takes the findings Observer derives from a checked model." },
  internal: { words: "The approvals could not be read.", own: true },
  // The LLM red team (lane W3-SECASSESS-LLMRT): Observer-run, so there is no agent
  // and no sandbox. The rules L1 to L13 each name their own sentence, which is
  // shown when the server sends it; the rows below are the fallback words.
  llmrt_unavailable: { words: "This dashboard cannot run an LLM red team, because the request sender is not part of this process. Open the dashboard the Observer daemon serves." },
  llmrt_bad_request: { words: "The launch names no target. Fill in the plan and read it again." },
  llmrt_disabled: { words: "The LLM red team is off. Turn on its switch in Settings, Code security, then plan again.", own: true },
  target_kind_unknown: { words: "Choose one of the targets the plan offers.", own: true },
  wire_unknown: { words: "That request format is not one this target takes. Choose one the plan offers.", own: true },
  scenario_unknown: { words: "The scenario is not one of the two the plan offers.", own: true },
  must_not_contain_invalid: { words: "One of the strings an answer must not hold is empty, too long or too many. Shorten the list.", own: true },
  target_unavailable: { words: "This machine's admission check is not available, so there is nothing to send the attacks to.", own: true },
  address_refused: { words: "The address cannot be used: it carries a user name, a query, a fragment or characters a host name does not use, or it uses plain http to a host that is not on this machine.", own: true },
  host_not_allowed: { words: "That host is neither this machine, your organization's address nor one you listed as your own app in Settings.", own: true },
  lane_unknown: { words: "This machine has no app lane by that name.", own: true },
  lane_not_local: { words: "That lane reaches a model that is not on this machine, so a run could bill you. Allow that in Settings first, or choose a lane that stays on this machine.", own: true },
  spend_not_allowed: { words: "This target can reach a model that bills you, and the setting that allows that is off.", own: true },
  key_env_invalid: { words: "Give the name of an environment variable, not a key: letters, digits and underscores only.", own: true },
  key_env_unset: { words: "That environment variable is not set in the process that serves this dashboard.", own: true },
  credential_and_key: { words: "A credential is saved for this target and goes with the run, so it needs no key variable. Clear the key variable, or untick sending the credential.", own: true },
  credential_not_allowed: { words: "A credential can be saved only for a target that takes one, at an address this machine allows. Fill in the target and read the plan first.", own: true },
  credential_not_saved: { words: "No credential could be kept for this address. Nothing was saved.", own: true },
  credential_kind_unknown: { words: "Choose one of the kinds of credential the plan offers.", own: true },
  credential_header_invalid: { words: "That header name cannot carry a credential. Use a header the target's own sign-in names, such as X-Api-Key.", own: true },
  credential_user_invalid: { words: "The user name is empty, too long or holds a colon or a control character.", own: true },
  credential_secret_invalid: { words: "The credential is empty, too long or holds a control character.", own: true },
  credential_origin_invalid: { words: "The address this credential is for cannot be used.", own: true },
  service_missing: { words: "Name the service this app runs as: letters, digits and punctuation, no spaces, at most 128 characters.", own: true },
  model_missing: { words: "Name the model the requests carry.", own: true },
  budget_zero_or_over_model_size: { words: "The send budget is zero, or the run would not fit in the size a result file may take. Change it in Settings.", own: true },
  confirm_target_mismatch: { words: "The target you read is not the one the run would use. Read the plan again.", own: true },
  // The API access test (lane A5): the file, the address and the accounts it needs.
  apitest_unavailable: { words: "This dashboard cannot run an API access test, because its request sender or its account keeper is not part of this process. Open the dashboard the Observer daemon serves.", own: true },
  apitest_bad_request: { words: "The API access test needs the OpenAPI file and the address of the app. Fill in the plan, read it again, then start.", own: true },
  apitest_file: { words: "The OpenAPI file cannot be used. The test reads one OpenAPI 3.0 or 3.1 file inside the project and nothing else.", own: true },
  spec_missing: { words: "Choose the OpenAPI file of the project.", own: true },
  spec_path: { words: "The OpenAPI file must be a path inside the project.", own: true },
  spec_absent: { words: "There is no file at that path in the project.", own: true },
  spec_not_file: { words: "That path is a folder or a link, not a file. Name the OpenAPI file itself.", own: true },
  spec_unreadable: { words: "The file could not be read.", own: true },
  apitest_account: { words: "The test account could not be kept or removed. Nothing was changed.", own: true },
  accounts_same_token: { words: "Accounts a and b hold the same token, so the app sees one person and a check of one account against the other would prove nothing. Give each account a token of its own.", own: true },
  run_in_progress: { words: "An LLM red team run or an API access test is already going on this machine. Wait for it to end, or stop it, then start another.", own: true },
  // The agent-driven mode of the LLM red team: the target is an app lane an agent in a sandbox can reach, and the request helper records every attempt.
  endpoint_helper: { words: "The agent-driven red team records every attempt through the request helper, which is off or was left out. Turn it on in Settings, Code security (python3 is needed too). Nothing was started.", own: true },
  agent_target_unavailable: { words: "An agent can attack only your machine's app lane. Choose the app lane, or use the fixed attack set for this target.", own: true },
  agent_key_refused: { words: "An agent never holds an app key. Remove the key variable, or use the fixed attack set.", own: true },
  agent_target_mismatch: { words: "The target in the launch is not the app lane address the plan showed. Read the plan again.", own: true },
  not_running: { words: "The run is not going, so there is nothing to stop." },
  run_in_another_process: { words: "The run is going in another superbased process (the daemon or another dashboard), so it cannot be stopped from here. Stop it from there." },
  // The box assessment (lane P4-BOXASSESS): Observer-run in a box on a remote sandbox. The rules B0 to B10 each send their own sentence, which wins when the server sends it; these are the fallback words. Every one of them says nothing was copied, because nothing is copied before the rules accept the plan.
  box_unavailable: { words: "This dashboard cannot run a box assessment, because the box runner is not part of this process. Open the dashboard the Observer daemon serves. Nothing was copied." },
  box_bad_request: { words: "The launch names no box request. Read the plan again and confirm it. Nothing was copied." },
  box_off: { words: "The box assessment is off. Turn on its switch in Settings, Code security, then plan again. No box was made and nothing was copied.", own: true },
  box_no_sandbox: { words: "No sandbox that can run the box assessment is set up. Connect a hosted sandbox that can make a box with no network and report what it made, then plan again. Nothing was copied.", own: true },
  box_several_sandboxes: { words: "More than one sandbox can run it. Choose one in the plan. Nothing was copied.", own: true },
  box_unknown_sandbox: { words: "That sandbox is not one this build offers. Choose one the plan lists. Nothing was copied.", own: true },
  box_sandbox_ineligible: { words: "That sandbox cannot run the box assessment: it lacks something the run needs. The plan says what. Nothing was copied.", own: true },
  box_not_connected: { words: "That sandbox is not connected. Connect it in Terminals, Settings, Hosted sandboxes, then plan again. Nothing was copied.", own: true },
  box_iso_below_min: { words: "That sandbox makes boxes with weaker isolation than the box assessment's minimum isolation setting asks for. Lower the setting to accept them, or use another sandbox. Nothing was copied.", own: true },
  box_no_steps: { words: "None of the selected steps can run here. The plan says why for each. Nothing was copied.", own: true },
  box_bad_step: { words: "One of the steps is not a step the box assessment has. Choose from the plan's list. Nothing was copied.", own: true },
  box_bad_subdir: { words: "The folder is not a folder inside this project. Nothing was copied.", own: true },
  box_project_not_on_disk: { words: "The project's folder is not on this machine, so there is nothing to copy.", own: true },
  box_upload_refused: { words: "The project's files cannot be copied under the upload rules. The plan says why. Nothing was copied.", own: true },
  box_run_in_progress: { words: "Another run started by Observer is still going on this machine. Wait for it to end, or stop it, then start another. Nothing was copied.", own: true },
  box_no_engine: { words: "The program of this step is not available on this machine. Nothing was copied.", own: true },
  box_memory_too_small: { words: "The box would have less memory than the scanner needs. Nothing was copied.", own: true },
  box_daily_cap: { words: "The sandbox's box-minute limit leaves too little for a run today. Nothing was copied.", own: true },
  box_needs_consent: { words: "Tick that the files leave this machine for the sandbox provider the plan names. Nothing is copied before you do.", own: true },
  box_stale_scope: { words: "The files this run would copy changed since the plan was shown. Read the plan again. Nothing was copied.", own: true },
  box_posture_network: { words: "The box got a wider network than asked for, so it was deleted before any file went in.", own: true },
  box_posture_hosts: { words: "The box could reach more hosts than asked for, so it was deleted before any file went in.", own: true },
  box_posture_isolation: { words: "The box got weaker isolation than asked for, so it was deleted before any file went in.", own: true },
  box_posture_unknown: { words: "The sandbox did not say what network and isolation the box got, so it was deleted before any file went in.", own: true },
  // The run, fetch and review boxes: each of these is a refusal of the plan, before any box is made.
  box_no_setup: { words: "The sandbox you chose does not make boxes from a saved profile, which the tests, the app scan, a repository and the model review need. Choose another sandbox, or leave those out. Nothing was copied.", own: true },
  box_setup_unreadable: { words: "The sandbox's saved profiles could not be read, so the plan cannot tell whether the boxes it needs can be made. Read the plan again in a moment. Nothing was copied.", own: true },
  box_profile_missing: { words: "A saved profile this plan needs is not on the sandbox yet. Create it from the plan, then read the plan again. Nothing was copied.", own: true },
  box_profile_secrets: { words: "A saved profile this plan uses links a secret, and a box that runs your code or fetches a repository carries none. Unlink it or use another profile, then read the plan again. Nothing was copied.", own: true },
  box_needs_input: { words: "A step that runs your code needs its command, and the app scan needs how to start the app and its port. Fill them in, then read the plan again. Nothing was copied.", own: true },
  box_needs_confirm: { words: "Tick that your project's code runs in a box, and for the app scan that you accept an active scan inside it. Nothing is copied before you do.", own: true },
  box_repo_not_allowed: { words: "Fetching a repository into a box is off. Turn on remote clone in Terminals, Settings, Sandbox isolation, then read the plan again. Nothing was copied.", own: true },
  box_bad_repo: { words: "A repository needs an https address and a full 40-character commit: a branch name moves, a commit does not. Nothing was copied.", own: true },
  box_repo_host: { words: "That git host is not one the sandbox settings list, or the fetch profile does not reach it. Nothing was copied.", own: true },
  box_host_off: { words: "The run needs an extra host and the extra hosts are switched off, for this run or in Settings. Turn them on, or leave the step out. Nothing was copied.", own: true },
  box_host_missing: { words: "The run needs an extra host that the saved profile does not reach. Create the profiles from the plan to add it where your organization's network list allows. Nothing was copied.", own: true },
  box_review_no_model: { words: "Choose the model for the review: a provider and a model id. Nothing was copied.", own: true },
  box_review_bad_model: { words: "That is not a model the review can call. Choose a provider from the list and write a model id with letters, digits and . _ : / + - only. Nothing was copied.", own: true },
  box_review_unsupported: { words: "A review box cannot call that model: it answers only the client its provider ships. Choose a model that needs a key. Nothing was copied.", own: true },
  box_review_key_missing: { words: "The sandbox has no secret with that provider's key name. Add it there, bound to the provider's host, then read the plan again. Nothing was copied.", own: true },
  box_review_key_plain: { words: "The provider's key is a plain secret, so a box would hold the real key. Set it again bound to the provider's host. Nothing was copied.", own: true },
  box_review_key_hosts: { words: "The provider's key is bound to another host, so the sandbox would not put it in for this provider. Set it again bound to the provider's host. Nothing was copied.", own: true },
  box_review_profile_missing: { words: "The review profile for that provider is not on the sandbox yet. Create it from the plan, then read the plan again. Nothing was copied.", own: true },
  box_review_profile_wrong: { words: "The review profile must link the provider's key and no other secret, and reach only the provider's host. Fix it in the sandbox, then read the plan again. Nothing was copied.", own: true },
  box_review_needs_confirm: { words: "Tick that the selected files go to the model's provider, through a review box, with your key for it. Nothing is copied before you do.", own: true },
  not_a_runner_run: { words: "This export is for an LLM red team run." },
  no_selection: { words: "Tick at least one candidate to export." },
};

/** sentence turns a server's lowercase fragment into a sentence. */
function sentence(s: string): string {
  const t = s.trim();
  if (t === "") return "";
  const cap = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(cap) ? cap : `${cap}.`;
}

/** The JSON a refusal carries: the machine code, the server's own sentence and,
 *  for the run record, the file's path. */
type RefusalBody = { code?: unknown; error?: unknown; file?: unknown; record_why?: unknown; record_code?: unknown };

/** refusalBody reads a response body as a JSON object, or null when it is plain
 *  text (the older routes' refusals), an array or a scalar. */
function refusalBody(body: string): RefusalBody | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as RefusalBody) : null;
  } catch {
    return null;
  }
}

/** assessRefusalWords is the words for a refused assess request, or null when
 *  the error has none to give (not an API error, no body, or a plain-text body
 *  on anything but a 409). A JSON refusal reads as its code's row, with the
 *  server's own sentence in its place when that names the cause; a code with no
 *  row reads as the server's sentence, never as a generic failure. A plain-text
 *  409 (the older routes' refusals) reads as the server's sentence. */
export function assessRefusalWords(e: unknown): string | null {
  const status = (e as { status?: unknown } | null)?.status;
  const body = (e as { body?: unknown } | null)?.body;
  if (typeof status !== "number" || typeof body !== "string") return null;
  const j = refusalBody(body);
  if (!j) {
    const t = body.trim();
    return status === 409 && t !== "" ? sentence(t) : null;
  }
  const server = typeof j.error === "string" ? sentence(j.error) : "";
  const row = typeof j.code === "string" && Object.prototype.hasOwnProperty.call(ASSESS_REFUSALS, j.code) ? ASSESS_REFUSALS[j.code] : undefined;
  if (!row) return server || null;
  const words = row.own && server ? server : row.words;
  const file = typeof j.file === "string" && j.file !== "" && j.code === "run_record_unreadable" ? ` The file is ${j.file}.` : "";
  return `${words}${file}`;
}

// --- The model check (depth plan W1b) --------------------------------------
//
// A threat model, penetration test or red team run writes an assessment.json.
// Observer checks its structure and the file references in it; the sentences
// below say what was checked and never that the agent was right. "Found near
// the cited line" is the only credit a reference earns: the text the agent
// quoted is on a code line within the match window of the first line it cited
// (the setting ref_match_window_lines, 5 by default; 1 is the cited line
// itself). A reference whose text is only further away, even inside a long
// cited range, reads as existing with nothing matched near the cited line.

/** The words of a refused file's reason code (validator rows V1 and V2). */
export const ASSESS_FATAL_WORDS: Readonly<Record<string, string>> = {
  too_large: "it is over the size cap",
  too_deep: "it is nested too deeply",
  not_json: "it is not JSON",
  not_object: "it is not a JSON object",
  bad_shape: "its shape does not match the schema",
  schema_mismatch: "it names a different schema than this kind of run uses",
  run_id_mismatch: "it names a different run",
  trailing_data: "there is data after the JSON",
  no_model_contract: "this run has no model contract",
  not_regular: "it is a link, a folder or a device, not a file",
};

/** assessRefTallyWords is the references line of a validation: only the counts that are not zero. */
export function assessRefTallyWords(t: AssessRefTally): string {
  const parts: string[] = [];
  if (t.found > 0) parts.push(`${t.found} found near the cited line`);
  if (t.exists > 0) parts.push(`${t.exists} ${t.exists === 1 ? "exists" : "exist"} with nothing matched near the cited line`);
  if (t.claimed_not_found > 0) parts.push(`${t.claimed_not_found} cited text not found in the cited range`);
  if (t.missing > 0) parts.push(`${t.missing} missing`);
  if (t.invalid > 0) parts.push(`${t.invalid} malformed`);
  if (t.unchecked > 0) parts.push(`${t.unchecked} not checked`);
  return parts.length > 0 ? `References: ${parts.join(", ")}.` : "";
}

/** ASSESS_WINDOW_UNRECORDED is what a reference tally says when its check kept no match window: a check made before the conditions were recorded. The counts are shown, and the line says they come without their conditions, so a reader never takes them for a count made under today's setting (N-20). */
export const ASSESS_WINDOW_UNRECORDED = "How many lines from the cited line a reference could match was not recorded for this check.";

/** assessRefConditionWords are the sentences that give a reference tally its conditions: the match window it was made under and how many references quoted text that hiding secrets changed, so a count is never read without them. A check that predates them (no window) says that they were not recorded, never a window of its own guess. */
export function assessRefConditionWords(window: number | undefined, hidden: number | undefined): string[] {
  if (!(typeof window === "number" && window > 0)) return [ASSESS_WINDOW_UNRECORDED];
  const out = [window === 1 ? "A reference is found only when its text is on the first cited line itself." : `A reference is found when its text is on a code line within ${window} lines of the first cited line.`];
  const h = typeof hidden === "number" && hidden > 0 ? hidden : 0;
  if (h > 0) {
    out.push(`${h} ${h === 1 ? "reference quotes" : "references quote"} text that hiding secrets changed, so ${h === 1 ? "it" : "they"} could not be found in the file.`);
  }
  return out;
}

/** assessRunnerResultLine is a runner run's line about its result: Observer wrote it from the attempts it recorded, so the agent's model check does not apply and a clean read is not announced as "nothing was refused". A result that was refused or partly read keeps the validation line's words. */
export function assessRunnerResultLine(v: AssessValidation | null | undefined): { text: string; tone: Tone } | null {
  if (!v) return null;
  if (v.state === "valid") return { text: "superbased wrote this result from the attempts it recorded.", tone: "neutral" };
  return assessValidationLine(v);
}

/** assessValidationLine is a run row's model check line, or null when the run has none. */
export function assessValidationLine(v: AssessValidation | null | undefined): { text: string; tone: Tone } | null {
  if (!v) return null;
  const bits: string[] = [];
  let tone: Tone = "neutral";
  if (v.state === "invalid") {
    const why = ASSESS_FATAL_WORDS[v.fatal ?? ""] ?? (v.fatal ? v.fatal.replace(/_/g, " ") : "it could not be read");
    bits.push(`Model refused: ${why}.`);
    tone = "danger";
  } else if (v.state === "partial") {
    const n = v.refused ?? 0;
    const u = v.refs?.unchecked ?? 0;
    // A partial check has three causes: items the validator refused, references
    // it ran out of budget for, and items it left out. The first two have
    // counts; "left out" is what is said when neither does.
    if (n > 0) bits.push(`Model checked: ${n} ${n === 1 ? "item was" : "items were"} refused.`);
    else if (u === 0) bits.push("Model checked: some items were left out.");
    if (u > 0) {
      bits.push(
        `${n > 0 ? "" : "Model checked: "}${u} ${u === 1 ? "reference" : "references"} could not be checked within the check's budget, so the model is only partly checked. The budget is set in ${ASSESS_SETTINGS_WHERE}.`,
      );
    }
    tone = "warn";
    const refs = assessRefTallyWords(v.refs);
    if (refs) bits.push(refs, ...assessRefConditionWords(v.ref_window_lines, v.ref_text_hidden));
  } else {
    bits.push("Model checked: nothing was refused.");
    const refs = assessRefTallyWords(v.refs);
    if (refs) bits.push(refs, ...assessRefConditionWords(v.ref_window_lines, v.ref_text_hidden));
  }
  if (v.anyway) bits.push("Checked before the run ended.");
  if (v.stale) {
    bits.push("The model changed after this check; check it again.");
    tone = tone === "danger" ? "danger" : "warn";
  }
  return { text: bits.join(" "), tone };
}

/** assessCanValidate is whether the run row offers Validate: it was launched
 *  under a model contract, its assessment.json exists, and it is not held. */
export function assessCanValidate(r: Pick<AssessRun, "contract" | "files" | "phase" | "validation" | "import"> & { runner?: unknown }): boolean {
  // Observer writes an LLM red team's result and checks it itself when the run ends.
  if (!r.contract || r.contract === "sarif" || r.phase === "held" || r.phase === "cancelled" || r.runner) return false;
  if (!r.files.model) return false;
  // A validation that is current is not offered again; a stale one is, and so is
  // one whose stored copy was lost (the import cannot derive from nothing).
  return !r.validation || r.validation.stale === true || r.import?.reason === "model_unavailable";
}

/** assessValidateLabel is the Validate button's label. */
export function assessValidateLabel(r: Pick<AssessRun, "validation" | "can_stop">): string {
  if (r.can_stop === true) return "Validate anyway";
  return r.validation ? "Validate again" : "Validate";
}
