// secAssessFixes: the one table of "what to do" for every reason the security
// assessment screens give for something that is off, missing, not recorded,
// not checked, refused or not allowed (operator rule 2026-12-15: no dead ends,
// everything doable from the dashboard).
//
// Each reason the server can give is a closed code (Go: secassess.ReplayReasons,
// secassess.CloseReasonCodes, secrecord.Codes, secassessapi.RefusalCodes and
// friends). Each code has exactly one row here, and the row says who can fix it
// and what the reader can press:
//
//   you      the reader can: a link to the exact place, or a button that does it
//   someone  somebody else can: the row names who, and links their place when
//            the app knows a safe address
//   nobody   nothing on these screens can: said plainly, with no link and no
//            blame (a machine that is not Linux, a flaw in the app's own
//            answers, a keeper of secrets that Observer does not control)
//
// A place a managed machine may hide is reached through GatedLink, and where it
// is hidden the screen adds the existing "Ask your organization" request, so a
// setting the organization holds is never a dead end either. The rows are
// pure data; components/secassess/AssessFix.tsx renders them.
//
// The Go test TestEveryAssessReasonHasAWebFix reads the block between the two
// markers below and fails when a Go reason code has no row, or a row names a
// code Go no longer has. A key is `<family>_<code>`:
//
//   replay_<code>   a reason of secassess.ReplayReasons
//   close_<code>    a row of the close table, and a refusal of the close route
//   record_<name>   a code of secrecord.Codes (already carries its prefix)
//   api_<code>      a refusal of the file or address, a step of the plan, or a
//                   refusal of an API test route (the plan dialog)
//   apires_<code>   a check that was not made, or a reason a run ended (the
//                   results of one run)
//   launch_<code>   a refusal of a launch these lanes added (the record refusal, the several-address
//                   refusals of a pen test, a retest of a run of several addresses, the sub-agents
//                   choice asked of a kind that has no switch or of a run with no request helper)
//   start_<code>    a reason an assessment cannot start here: a refusal of the eligibility table
//                   (secassess.RefusalCodes), a refusal of a guardrail row (secassess.ConsentCodes)
//                   or a note of the plan that names an action (secassess.ActionNotes)
//   due_<code>      a reason the Due reminder is hidden or could not be worked out
//                   (secassess.DueReasonCodes) and the held change of the reminder
//   ui_<name>       a state of a screen with no code of its own (Go ignores it)
//
// Pure: no React, no fetch (secAssessFixes.test.ts covers it).

import { PLACES, type Place } from "./settingsPlaces.ts";

/** Who can fix a reason. */
export type FixWho = "you" | "someone" | "nobody";

/** The buttons a screen may supply. A button is a thing the screen itself does. */
export type FixButton =
  | "recheck"
  | "replay"
  | "import"
  | "reopen"
  | "run_again"
  | "edit_file"
  | "edit_base"
  | "focus_tick"
  | "focus_accounts"
  | "focus_record"
  | "open_plan"
  | "close"
  | "new_terminal"
  | "focus_address"
  | "focus_sub_agents"
  | "due_show"
  | "due_on"
  | "turn_on_import"
  | "check_model"
  | "start_again";

/** One thing the reader can do about a reason. */
export type FixAction =
  /** A row of Settings > Guard > Code security, by its config key. */
  | { kind: "setting"; key: string }
  /** A place in this dashboard (lib/settingsPlaces.ts). */
  | { kind: "place"; place: Place }
  /** A button the screen supplies. */
  | { kind: "button"; id: FixButton };

/** One row: who can fix it, what to do in plain words, and what to press. */
export type FixRow = {
  who: FixWho;
  /** For `someone`, the person or role that can ("Your organization's administrators"). */
  by?: string;
  /** What to do, in a sentence a person reads. Never a code. */
  text: string;
  /** Empty only for `nobody`. */
  actions: readonly FixAction[];
};

/** The screens that read this table and the buttons each supplies. */
export const FIX_SURFACES = {
  replay: ["recheck", "replay"],
  close: ["recheck", "replay", "import", "reopen", "run_again"],
  record: [],
  api: ["edit_file", "edit_base", "focus_tick", "focus_accounts", "focus_record", "recheck", "close", "new_terminal"],
  apires: ["close", "open_plan", "edit_base", "focus_accounts"],
  launch: ["focus_address", "focus_sub_agents"],
  start: ["recheck", "edit_base", "focus_tick", "new_terminal"],
  due: ["recheck", "due_show", "due_on"],
  ui: ["new_terminal", "reopen", "recheck", "import", "turn_on_import", "check_model", "run_again", "start_again"],
} as const satisfies Record<string, readonly FixButton[]>;

/** One of the surfaces a key belongs to. */
export type FixSurface = keyof typeof FIX_SURFACES;

const set = (key: string): FixAction => ({ kind: "setting", key });
const at = (place: Place): FixAction => ({ kind: "place", place });
const btn = (id: FixButton): FixAction => ({ kind: "button", id });
const you = (text: string, ...actions: FixAction[]): FixRow => ({ who: "you", text, actions });
/** someone is a row only another person can act on: it names who. No A2 to A6 reason has one today (an organization-held setting is handled by the screen adding the request link); the row shape stays for the next one. */
export const someone = (by: string, text: string, ...actions: FixAction[]): FixRow => ({ who: "someone", by, text, actions });
const nobody = (text: string): FixRow => ({ who: "nobody", text, actions: [] });

const REC = "security.assessments.record";
const REC_MIB = "security.assessments.record_max_mib";
const TIER = "security.assessments.max_network_tier";
const HELPER = "security.assessments.probe_helper";
const COPY_MIB = "security.assessments.replay_copy_max_mib";
const WAIT_S = "security.assessments.replay_ready_wait_seconds";
const API_MAX = "security.assessments.api_max_requests";
const API_TIMEOUT = "security.assessments.api_timeout_seconds";
const API_BODY = "security.assessments.api_max_body_kib";
const DUE_RELEASE = "security.assessments.due_after_release";
const DUE_DAYS = "security.assessments.due_after_days";
const IMPORT_MIN_BAND = "security.assessments.import_min_band";

// BEGIN FIX_ROWS (the Go test reads this block; one row per line start, key then `: (`)
export const FIX_ROWS: Record<string, () => FixRow> = {
  // ---- replay: secassess.ReplayReasons ----
  replay_platform_unsupported: () => nobody("A replay needs Linux or WSL2, and nothing on this screen changes what this machine is. The finding and its stored requests are still here to read."),
  replay_sandbox_unavailable: () => you("Open the sandbox settings. They check what this machine is missing (bubblewrap, or a newer one), can install it or show the command, and can allow a private network for the box. Then check again.", at("terminal_sandbox"), btn("recheck")),
  replay_already_running: () => you("Nothing is wrong. A replay of this run is going, and one runs at a time. Wait for it to finish, then check again.", btn("recheck")),
  replay_run_not_replayable: () => nobody("Only a finished penetration test with a checked result can be replayed, and this run is another kind. There is nothing to start from it."),
  replay_no_model: () => you("Observer holds no checked result for this run, so there is nothing to replay from. Start a new assessment of the project to get one.", at("code_security_assessments")),
  replay_unknown_finding: () => you("This screen shows a finding that the run's checked result does not hold. Read the run again.", btn("recheck")),
  replay_project_gone: () => you("Put the project's folder back where it was, or start a new assessment of the project in its new place. Then check again.", at("code_security_assessments"), btn("recheck")),
  replay_no_start: () => you("The run did not record how to start the app. In the next assessment's plan, give the start command and the port, so that run can be replayed.", at("code_security_assessments")),
  replay_audit_not_clean: () => you("Look at the files the run changed outside its own folder (the run's row lists them) and undo what you did not want. A replay starts the app from this workspace. Then check again.", btn("recheck")),
  replay_helper_changed: () => you("The run's request log cannot be trusted any more, so it cannot be replayed from. Start a new assessment of the project.", at("code_security_assessments")),
  replay_log_unavailable: () => you("The run's request log could not be read just now. Check that the run's folder is still there and readable, then check again.", btn("recheck")),
  replay_log_changed: () => you("The run's request log was edited after Observer checked the result, so it cannot be replayed from. Start a new assessment of the project.", at("code_security_assessments")),
  replay_no_log: () => you("This run kept no request log. Check that the request helper is on, then start a new assessment.", set(HELPER), at("code_security_assessments")),
  replay_no_request: () => nobody("This finding stores no request that can be sent again, for example one the agent only described. It can still be read and judged by a person."),
  replay_no_control: () => you("The finding has no control request on record, so there is nothing to compare the attack with. A new assessment that records both requests can be replayed.", at("code_security_assessments")),
  replay_control_incomplete: () => nobody("The control request's body was longer than the copy Observer keeps, so it cannot be sent again as it was. Nothing on this screen changes that for this finding."),
  replay_no_condition: () => nobody("The finding records no response condition, so there is nothing to check the answers against. Nothing on this screen can add one."),
  replay_hidden_credential: () => nobody("A request of this finding carries a credential that Observer hid when it stored it, so it cannot be sent again as it was. This is on purpose, and no setting changes it."),
  replay_workspace_too_large: () => you("The project is larger than the copy limit. Raise the limit if the project is meant to be that big, then replay again.", set(COPY_MIB), btn("replay")),
  replay_needs_service: () => nobody("The app needs a service that a fresh box does not have (a database, say), and a fresh box has no network on purpose. A replay cannot give it one."),
  replay_prepare_failed: () => nobody("A preparation step failed, and the fresh box has no network on purpose, so a step that needs one cannot be done there. The first error line above says which step."),
  replay_app_exited: () => you("Read the first error line above, fix what stopped the app, then replay again.", btn("replay")),
  replay_app_no_answer: () => you("Give the app longer to start, then replay again.", set(WAIT_S), btn("replay")),
  replay_box_failed: () => you("Check that the sandbox works on this machine, then replay again.", at("terminal_sandbox"), btn("replay")),
  replay_send_failed: () => you("Nothing is wrong with the finding. Replay again.", btn("replay")),
  replay_record_failed: () => you("Observer could not write the replay's record. Check that the disk has room and that Observer's data folder can be written, then replay again.", btn("replay")),
  replay_stopped: () => you("The replay was stopped before it finished, so it says nothing. Replay again.", btn("replay")),

  // ---- close: the close table, and the refusals of the close and reopen routes ----
  close_run_not_replayable: () => nobody("Only a finished penetration test with a checked result can be replayed, and this run is another kind, so none of its findings can be closed from a replay."),
  close_not_tracked: () => you("This finding is not in findings yet. Import the run's findings, then close it from a replay (an agent's test) or from a newer test (an API access test).", btn("import")),
  close_hidden_credential: () => nobody("A request of this finding carries a credential that Observer hid when it stored it, so a replay cannot stand for it and the finding cannot be closed from one. This is on purpose."),
  close_audit_not_clean: () => you("Look at the files the run changed outside its own folder (the run's row lists them), undo what you did not want, then check again.", btn("recheck")),
  close_no_replay: () => you("This finding has not been replayed. Replay it, then close it from the answer.", btn("replay")),
  close_record_tampered: () => you("The latest replay's record does not match its own hashes, so it cannot be relied on. Replay again to get a new record.", btn("replay")),
  close_replay_not_done: () => you("The latest replay was not done, so it says nothing about the finding. Replay again.", btn("replay")),
  close_replay_stale: () => you("A later test found this again after that replay, so the replay no longer shows it is gone. Replay it again.", btn("replay")),
  close_attack_still_works: () => you("The attack still works. Fix the code the finding points at, then replay again.", btn("replay")),
  close_setup_failed: () => you("A setup step of this finding (a login, or a request that makes the data the attack needs) did not answer the way it did when the finding was logged, and the replay's lines name it. A replay starts the app fresh, with none of the data the run made. Make the app's start command create that data (a test user, a record), start a new assessment so the run keeps that command, then replay again.", at("code_security_assessments"), btn("replay")),
  close_attack_no_answer: () => you("The app did not answer the attack, or answered with a server error, so the replay cannot tell a refusal from a failure. Replay again.", btn("replay")),
  close_control_fails: () => you("The control request did not answer the way it did when the finding was logged, so the app may be broken. Fix that first, then replay again.", btn("replay")),
  close_not_open: () => you("This finding is not open in findings (it may be accepted risk, suppressed, or already closed), so there is nothing for a replay or a newer test to close. An exception that accepted it is listed on the Exceptions tab, where it can be revoked.", at("code_security_exceptions")),
  close_agent_cannot_close: () => you("A close is a person's reading of a replay or of a newer test. Click the button in this dashboard, in your own browser window, not from a terminal an agent started.", btn("recheck")),
  close_agent_cannot_reopen: () => you("Opening a finding again is a person's click. Use the button in this dashboard, in your own browser window, not from a terminal an agent started.", btn("recheck")),
  close_caller_refused: () => you("Closing and reopening a finding go through the same check as releasing a held launch, and it refused this sender: it came from inside a box. Click the button in this dashboard, in your own browser window, not from a terminal, a script or a program running inside a box.", btn("recheck")),
  close_caller_check_off: () => you("This dashboard cannot check who sent a request, because terminals are off on this machine, and closing or reopening a finding needs that check. Turn on dashboard launch or session attach under Session attach (More settings), and check that the Terminals component is on; both take effect after a restart.", at("session_attach"), at("components")),
  close_caller_check_unbuilt: () => nobody("This dashboard cannot check who sent a request, because this build of Observer or this machine has no terminals, and closing or reopening a finding needs that check. Nothing on these screens changes that. The finding can still be read and replayed."),
  close_not_closed_by_replay: () => you("This finding is not closed from a replay or a newer test now, so there is nothing to reopen here. Read it again.", btn("recheck")),

  // The rows of a close from a newer API access test (secassess.CloseBasisRerun): the person's way on is to run the test again, with the accounts and record ids the check needs.
  close_rerun_check_unknown: () => you("The run that found this finding did not keep which operation and check found it, so a newer test cannot be compared with it. Run the test again, and import its findings; the next close is read from that run.", btn("run_again")),
  close_rerun_no_newer_run: () => you("No newer API access test of the same file and address has finished since this finding was last seen. Fix the app, then run the test again; the plan opens filled in. When it has finished, come back here.", btn("run_again")),
  close_rerun_check_missing: () => you("The newer test has no row for this operation and check, so it says nothing about the finding. Check that the file still lists the operation, then run the test again.", btn("run_again")),
  close_rerun_needs_account: () => you("The newer test did not have the account this check needs. Add it in the plan, then run the test again.", btn("run_again")),
  close_rerun_record_changed: () => you("The newer test used a different record id for this operation. Run the test again with the same record id the first run used; the plan opens with it filled in.", btn("run_again")),
  close_rerun_found: () => you("The newer test found this again, so it is still there. Fix the app, then run the test again.", btn("run_again")),
  close_rerun_not_checked: () => you("The newer test could not make this check, and its row says why. Put that right, then run the test again.", btn("run_again")),
  close_rerun_skipped: () => you("The newer test skipped this call, and its row says why. Put that right (a call that changes data needs its box ticked in the plan), then run the test again.", btn("run_again")),
  close_rerun_not_applicable: () => you("The newer test says this check does not apply to the operation, so it says nothing about the finding. Check the file, then run the test again.", btn("run_again")),
  close_rerun_not_clear: () => you("The newer test did not read this check as clear, so it says nothing about the finding. Run the test again.", btn("run_again")),

  // ---- record: secrecord.Codes ----
  record_off: () => you("Recording is switched off in the settings. Switch it on; the next assessment of this kind is recorded.", set(REC)),
  record_host_tier: () => you("A recording needs a network space of the box's own, and the host network tier shares this machine's. Choose a tier that does not, or choose Run without recording in the launch dialog (or switch the recording off) to run without it; the run is then listed as not recorded.", set(TIER), set(REC)),
  record_platform: () => nobody("The recorder runs on Linux and WSL2 only, and nothing on this screen changes what this machine is. The run is listed as not recorded, never as recorded."),
  record_no_recorder: () => you("Only the bubblewrap sandbox records. Set it up, or choose it for the next run.", at("terminal_sandbox")),
  record_probe_failed: () => you("The recorder could not start here: this machine did not let it open a network space and a packet socket of its own. The words next to this say what it refused. Open the sandbox settings, which check what the machine is missing, then try again. Or choose Run without recording in the launch dialog (or switch the recording off); the run is then listed as not recorded.", at("terminal_sandbox"), set(REC)),
  record_no_port: () => you("The recorder follows one port, and the target had none. In the next assessment's plan, give the target an address with a port.", at("code_security_assessments")),
  record_file_missing: () => you("The recorder was set up but its file is missing, so nothing can be said about what the agent sent. Start a new assessment to record it again.", at("code_security_assessments")),
  record_none: () => nobody("This run was made before recording existed, so it has none. A new assessment is recorded."),
  record_damaged: () => nobody("A recording that does not match its own hashes cannot be repaired. Replay the findings for evidence that does not rest on it."),
  record_no_end: () => you("The recorder or the box stopped early. If the size limit stopped it, raise the limit; then start a new assessment.", set(REC_MIB), at("code_security_assessments")),
  record_lost: () => you("The recording lost some of what went over the port, so a request may be missing from it. If the size limit cut it, raise the limit; then start a new assessment.", set(REC_MIB), at("code_security_assessments")),

  // ---- launch: refusals these lanes added ----
  launch_record_refused: () => you("This box cannot be recorded, and a recording was asked for. In the launch dialog choose Run without recording, or switch the recording off, or choose a network tier that does not share this machine's.", set(REC), set(TIER)),
  launch_targets_single_only: () => you("This kind of test takes one address. Remove the extra addresses from the form. A pen test is the kind that takes up to three addresses of one project.", btn("focus_address")),
  launch_targets_too_many: () => you("A pen test takes at most three addresses, and the list is longer. Remove one from the form, and run a second pen test for the address left out.", btn("focus_address")),
  launch_targets_conflict: () => you("Two addresses share a port or a name. Give each address its own port and its own name in the form, then read the plan again.", btn("focus_address")),
  launch_subagents_not_offered: () => you("This kind of test has no switch for the agent's own sub-agents. Leave it off. Only the pen test has one, so open a pen test's plan to choose it.", at("code_security_assessments")),
  launch_subagents_need_helper: () => you("Sub-agents need Observer's request helper, because it is what keeps one budget, one pace and one log for all of them, and the helper is off for this run. Turn the request helper on, then read the plan again, or untick sub-agents.", set(HELPER), btn("focus_sub_agents")),
  launch_retest_several_addresses: () => you("A retest checks one finding of a run that tested one address. This run tested several, so start a new pen test of the same addresses from the plan.", at("code_security_assessments")),

  // ---- start: why an assessment cannot start here (secassess.RefusalCodes, secassess.ConsentCodes, and the notes of the plan that name an action) ----
  start_not_agent_shaped: () => nobody("This kind of assessment has no agent to launch, so there is nothing to start from here. Nothing on this screen changes that."),
  start_project_missing: () => you("Observer learns a project when an agent works in it. Open a terminal, start an agent in your project's folder, then check again.", btn("new_terminal"), btn("recheck")),
  start_target_required: () => you("Type the address of your own development server, with its port, for example http://localhost:3000/. It must be on this machine.", btn("edit_base")),
  start_target_unconfirmed: () => you("Tick the box that says this is your own app and this machine, with the address the plan shows, then start again.", btn("focus_tick")),
  start_target_reserved_port: () => you("That port is one Observer or its sandbox needs. Use the port your development server really listens on, then read the plan again.", btn("edit_base")),
  start_sandbox_required: () => you("This assessment runs only inside a sandbox, and no sandbox was asked for. Open the sandbox settings to see what is available, then read the plan again.", at("terminal_sandbox"), btn("recheck")),
  start_sandbox_unavailable: () => you("Observer found no sandbox it can use for this agent here. Open the sandbox settings. They check what is missing, can install it or show the command. If they say this agent cannot be sandboxed, pick another agent. Then check again.", at("terminal_sandbox"), btn("recheck")),
  start_tier_not_confined: () => you("This assessment needs a box that reaches only Observer's model connection. Observer narrows the box for the run by itself when the sandbox network is set to internet and the sandbox can do it. Here it cannot: the network is set to none or host, or the sandbox you use cannot narrow one run. Open the Network field in the sandbox settings and choose proxy only, then check again. Choosing it applies to every sandboxed terminal.", at("terminal_sandbox_network"), btn("recheck")),
  start_tool_not_proxy_routed: () => you("This agent does not send its model traffic through Observer yet, so a confined box would leave it with no way to reach its model. Open Connected tools and turn on the route for it, or pick an agent Observer routes. Then check again.", at("connected_tools"), btn("recheck")),
  start_backend_not_grounded: () => you("The sandbox on this machine is not one Observer has checked for this kind of run, so it will not start under it. Open the sandbox settings to pick another or finish setting one up, then check again.", at("terminal_sandbox"), btn("recheck")),
  start_source_not_live: () => you("A sandboxed assessment reads its result files from the live workspace, and the workspace choice or the sandbox does not offer it. Open the sandbox settings and choose the live workspace, then check again.", at("terminal_sandbox"), btn("recheck")),
  start_relax_disabled: () => you("The switch for this row is off, so it cannot be offered. Turn on the switch the line names in Settings under Guard and Code security, then read the plan again.", at("guard_settings"), btn("recheck")),
  start_needs_org: () => nobody("This guardrail belongs to an organization this machine is not enrolled with, so it cannot be lifted from here. Nothing on this screen changes that."),
  start_tier_above_max: () => you("The setting for the widest network an assessment may run under is set to model proxy only, so no wider network is offered. Raise it only if you want this machine to offer one, then read the plan again.", set(TIER), btn("recheck")),
  start_tier_unsupported: () => you("The sandbox network is set to host or none, and a run cannot be widened from either. Open the Network field in the sandbox settings and choose internet with a list of hosts, or proxy only, then read the plan again.", at("terminal_sandbox_network"), btn("recheck")),
  start_needs_allow_hosts: () => you("A wider network is offered only with a list of the hosts the box may reach. Add the hosts to the list in the sandbox settings, then read the plan again.", at("terminal_sandbox_network"), btn("recheck")),
  start_needs_org_setting: () => nobody("On a machine an organization manages, the sandbox network is the organization's setting, and there is no request type for a wider one yet. Ask your administrator to change it."),
  start_relaxation_not_available: () => you("That guardrail is not offered for this run, so it was left out. Read the plan again to see which rows are offered.", btn("recheck")),
  start_deps_not_installed: () => you("The project's packages are not installed, and a box that reaches only the model connection cannot fetch them. Install them yourself in a terminal in the project's folder, then check again.", btn("new_terminal"), btn("recheck")),

  // ---- api: the plan dialog (file, address, steps, routes) ----
  api_base_not_loopback: () => you("Use an address on this machine: localhost, 127.0.0.1 or ::1, with the port the app listens on. The test never sends anywhere else.", btn("edit_base")),
  api_base_no_port: () => you("Add the port the app listens on to the address, such as http://127.0.0.1:8080.", btn("edit_base")),
  api_base_bad: () => you("The address is not one the test can use. Write it as http://127.0.0.1:8080.", btn("edit_base")),
  api_base_is_observer: () => you("That address is one Observer itself listens on (its dashboard, its proxy or another part of it), so it is not your app. Give the address your own app listens on, such as http://127.0.0.1:8080.", btn("edit_base")),
  api_swagger_2: () => you("Swagger 2.0 files are not read. Convert it to OpenAPI 3.0 or 3.1 (Swagger's own editor can export one), then choose the new file.", btn("edit_file")),
  api_version_not_read: () => you("The file does not say which OpenAPI version it is. Add the version line at its top, or choose another file.", btn("edit_file")),
  api_external_ref: () => you("The file points at other files or addresses, and only this one file is read. Bundle the references into it, or choose another file.", btn("edit_file")),
  api_not_openapi: () => you("This does not read as an OpenAPI file. Choose the OpenAPI 3.0 or 3.1 file of the project.", btn("edit_file")),
  api_file_too_large: () => you("The file is over 4 MiB, so it was not read. Choose a smaller OpenAPI file.", btn("edit_file")),
  api_no_operations: () => you("The file lists no operations to test. Choose the file that does.", btn("edit_file")),
  api_spec_missing: () => you("Choose the OpenAPI file of the project: pick one found in the project or type its path.", btn("edit_file")),
  api_spec_path: () => you("Give the path of the file inside the project, such as docs/openapi.yaml.", btn("edit_file")),
  api_spec_absent: () => you("There is no file at that path in the project. Pick one found in the project or fix the path.", btn("edit_file")),
  api_spec_not_file: () => you("That path is a folder or a link. Name the OpenAPI file itself.", btn("edit_file")),
  api_spec_unreadable: () => you("The file could not be read. Check that your user can read it, then read the plan again.", btn("recheck"), btn("edit_file")),
  api_needs_tick: () => you("Tick the box for calls that change data if you want them tried against your app. Leave it off to skip them.", btn("focus_tick")),
  api_needs_accounts: () => you("This check needs a test account that is not saved. Add it under Test accounts.", btn("focus_accounts")),
  api_needs_record_id: () => you("Give the id of a record that belongs to account b, in the field under this operation.", btn("focus_record")),
  api_unsendable: () => you("The file does not give enough (a required value with no example) to send this call. Add an example to the OpenAPI file, then read the plan again.", btn("recheck"), btn("edit_file")),
  api_apitest_unavailable: () => nobody("This dashboard cannot send the requests: the sender is part of the dashboard the Observer daemon serves, not of this one. Nothing here can change that."),
  api_apitest_bad_request: () => you("The test needs the OpenAPI file and the address of the app. Fill in both, let the plan read, then start.", btn("edit_file"), btn("edit_base")),
  api_apitest_file: () => you("The OpenAPI file cannot be used. Choose an OpenAPI 3.0 or 3.1 file inside the project.", btn("edit_file")),
  api_apitest_account: () => nobody("The account could not be kept or removed, and nothing was changed. Observer keeps it in the system keychain, or in an owner-only file where there is no keychain, and Windows has the keychain only. Nothing in Observer's settings changes that; check that your own user can use the keychain, then press Save again."),
  api_accounts_same_token: () => you("Accounts a and b hold the same token, so the app sees one person. Give each its own token, from two different logins, under Test accounts.", btn("focus_accounts")),
  api_run_in_progress: () => you("Another run that Observer sends itself is going. Wait for it to end, or stop it from the runs list, then start again.", btn("close")),

  // ---- apires: the results of one run ----
  apires_not_reached: () => you("The run ended before it reached this operation. If the request limit ended it, raise the limit; then start the test again from the plan.", set(API_MAX), btn("open_plan")),
  apires_unsendable: () => you("The file does not give enough (a required value with no example) to send this call. Add an example to the OpenAPI file, then start the test again.", btn("open_plan")),
  apires_limit: () => you("The request limit ended this check. Raise the limit, then start the test again.", set(API_MAX), btn("open_plan")),
  apires_no_record_id: () => you("This check needs the id of a record that belongs to account b. Give it in the plan, then start the test again.", btn("open_plan")),
  apires_needs_accounts: () => you("This check needs a test account that is not saved. Add it in the plan, then start the test again.", btn("open_plan")),
  apires_needs_admin: () => you("This check compares with an admin account, and none is saved. Add one in the plan, then start the test again.", btn("open_plan")),
  apires_cancelled: () => you("The test was stopped before this check. Start the test again.", btn("open_plan")),
  apires_needs_tick: () => you("This call changes data and the box was not ticked, so it was left out. Tick it in the plan if you want it tried, then start the test again.", btn("open_plan")),
  apires_no_answer: () => you("The app did not answer in time. Check that it is running at the address, or allow more time per request; then start the test again.", set(API_TIMEOUT), btn("open_plan")),
  apires_no_control: () => you("The comparison request got no answer. Check that the app is running at the address, or allow more time per request; then start the test again.", set(API_TIMEOUT), btn("open_plan")),
  apires_answers_everything: () => nobody("The app answers success to a path the file does not declare, so a success on a declared path says nothing. How the app routes is the app's own, and nothing in Observer changes it."),
  apires_owner_cannot_read: () => you("Account b could not read the record whose id was given. Give an id of a record that account b owns, then start the test again.", btn("open_plan")),
  apires_open_to_all: () => nobody("The app answers success with no login at all on this call, so a login check says nothing here. That is how the app answers; nothing in Observer can change it."),
  apires_too_big: () => you("An answer was longer than the part Observer reads, so the two could not be compared. Raise the answer size limit, then start the test again.", set(API_BODY), btn("open_plan")),
  apires_different_content: () => nobody("The two accounts get different content from the same address, so the answers cannot be compared by content. That is how the app answers; nothing in Observer can change it."),
  apires_admin_cannot_call: () => you("The admin account was refused on the call it is compared with. Replace it with an account that can make the call, then start the test again.", btn("open_plan")),
  apires_token_refused: () => you("The app refused the token of the account the row names (a 401), so the check was not made. Replace that account's token with a current one under Test accounts, then start the test again.", btn("focus_accounts"), btn("open_plan")),
  apires_account_not_proved: () => you("Account a was never shown to work: none of the reads tried with it was answered with a success, so a refusal of it says nothing. Give account a a token that can read an operation the file lists with a login and no id, then start the test again.", btn("focus_accounts"), btn("open_plan")),
  apires_unexpected_status: () => you("The app answered something that is neither a refusal nor a success (a 404, 405, 429, 5xx or a redirect), and the test does not guess what it means. Look in the app's own log for why, then start the test again.", btn("open_plan")),
  apires_base_probably_wrong: () => you("Every request was answered 404, so the address is probably missing a prefix of the paths, such as /api/v1. Edit the address, then start the test again.", btn("edit_base"), btn("open_plan")),
  apires_stop_budget: () => you("The request limit ended the run, and what it did not reach reads not checked. Raise the limit, then start the test again.", set(API_MAX), btn("open_plan")),
  apires_stop_target_unreachable: () => you("The app could not be reached several times in a row. Start it at the address you gave, then start the test again.", btn("open_plan")),
  apires_stop_daemon_stopped: () => you("Observer stopped while the run was going. What was recorded is kept; start the test again for the rest.", btn("open_plan")),

  // ---- due: the Due reminder (secassess.DueReasonCodes) and its held change ----
  due_settings_off: () => you("The release rule and the days rule are both off, so no project with a pen test is shown as Due. Switch one of them on and the reminder works again.", set(DUE_RELEASE), set(DUE_DAYS)),
  due_no_tags: () => you("This project has no release tags that can be reached from its current commit, so only the days setting applies. Tag a release in the project, or set the number of days, and the reminder follows.", set(DUE_DAYS)),
  due_reminded_later: () => you("Remind me later is hiding this reminder for now. Show it again at once, or wait for the date named beside it.", btn("due_show")),
  due_turned_off: () => you("Due reminders are turned off for this project. Turn them back on here, or in Settings under Code security.", btn("due_on"), set(DUE_RELEASE)),
  due_git_unavailable: () => you("Git was not found on this machine, so the release check could not run and the reminder does not know about new releases. Install git, then check again. The days setting still works.", btn("recheck"), set(DUE_RELEASE)),
  due_git_refused: () => you("Observer does not run git inside the copy of a project that a sandbox run uses, because that copy's git settings could start a program the box chose. Open the project's own folder in Observer instead, then check again.", btn("recheck")),
  due_not_a_repo: () => you("This project's folder is not a git repository, so there are no release tags to read. Put the project under git, or switch the release rule off and let the days setting decide.", set(DUE_RELEASE), btn("recheck")),
  due_git_failed: () => you("Git could not read this project's release tags just now. Check that the folder's git data can be read by your user, then check again.", btn("recheck"), set(DUE_RELEASE)),
  due_tags_unread: () => you("Git listed a release tag that Observer could not read (an odd name or date, or a tag that points at something other than a commit), so a newer release may exist that was not counted. Check again, or let the days setting decide.", btn("recheck"), set(DUE_DAYS)),
  due_folder_gone: () => you("The project's folder is not on this machine, so its release tags could not be read. Put the folder back where it was, then check again.", btn("recheck")),
  due_runs_unreadable: () => you("The file that holds the run history could not be read, so Observer cannot tell when the last pen test ran and shows nothing as up to date. Check that Observer's data folder can be read, then check again.", btn("recheck")),
  due_note_unreadable: () => you("The file that holds the Remind me later and Turn off choices could not be read, so nothing was changed. Check that Observer's data folder can be read and written, then try again.", btn("recheck")),
  due_confirm_required: () => you("An agent asked for this change to the Due reminder, so it waits for a person. Make the change with the button in this dashboard, in your own browser window, not from a terminal an agent started.", btn("recheck")),

  // ---- ui: states with no code of their own ----
  ui_due_kind_missing: () => nobody("The pen test is not offered by this Observer, so the Due reminder has no plan to open. Nothing on this screen can add it."),
  ui_due_plan_unread: () => you("The ready plan could not be read. Check again. If it still fails, the file that holds the run history may be unreadable: check that Observer's data folder can be read.", btn("recheck")),
  ui_no_project: () => you("Observer learns a project when an agent works in it. Open a terminal, start an agent in your project's folder, then come back.", btn("new_terminal")),
  ui_closed_by_replay: () => you("A replay closed this row. If you want it open again, reopen it; a replay after the reopening is needed to close it once more.", btn("reopen")),
  ui_closed_by_rerun: () => you("A newer test closed this row. If you want it open again, reopen it; a test that ends after the reopening is needed to close it once more.", btn("reopen")),

  // The answer of "Import this run's findings" (the close block of a finding in the model window): every outcome that did not import says why in its own sentence and carries the button that moves it on.
  ui_import_component_not_selected: () => you("SARIF import is turned off on this machine, so nothing was imported. Turn it on here, and Observer then imports this run's findings straight away.", btn("turn_on_import")),
  ui_import_needs_restart: () => you("SARIF import is on, but the running Observer has not picked it up yet. Restart Observer, then import again.", btn("import")),
  ui_import_import_not_in_build: () => nobody("This build of Observer has no SARIF import, so the findings of a run cannot be imported here. Nothing on this screen changes that; the model and its findings can still be read in this window."),
  ui_import_model_unavailable: () => you("The stored copy of the checked model is gone, so there is nothing to take findings from. Check the model again, then import.", btn("check_model")),
  ui_import_not_validated: () => you("Findings are taken only from a model that has been checked since it last changed, and this one has not. Check the model, then import.", btn("check_model")),
  ui_import_model_too_large_to_keep: () => you("The checked model is too large to keep, so no findings can be taken from it, and checking it again will not change that. Run the test again and ask the agent for a smaller assessment file.", btn("run_again")),
  ui_import_not_sarif: () => you("The findings file is not a SARIF file, so it was not read. Run the test again, then import.", btn("run_again"), btn("import")),
  ui_import_too_large: () => you("The findings file is over the size cap, so it was not read. Run the test again and ask the agent for a shorter file, then import.", btn("run_again"), btn("import")),
  ui_import_too_deep: () => you("The findings file is nested too deeply to read. Run the test again and ask the agent for a flatter file, then import.", btn("run_again"), btn("import")),
  ui_import_no_usable_result: () => you("The findings file held no result the import could use. Run the test again, then import.", btn("run_again"), btn("import")),
  ui_import_unreadable: () => you("The findings file could not be read. Check that it is still in the run's folder and that your user can read it, then import again.", btn("import")),
  ui_import_import_refused: () => you("The import refused the file, and the line above says what it refused. Run the test again, then import.", btn("run_again"), btn("import")),
  ui_import_node_error: () => you("Observer could not record the findings in its own store. Check that Observer's data folder can be written and has room, then import again.", btn("import")),
  ui_import_failed: () => you("The import did not finish, and the line above says why. Try it again.", btn("import")),
  ui_import_unavailable: () => you("The import is not available just now, and the line above says why. Try it again.", btn("import")),
  ui_import_no_findings: () => you("Nothing in this run could be taken as a finding, so this finding is still not tracked. A pen test candidate with no place in the code is left out on purpose, and so is one under the lowest risk band kept. Lower that band if you want more imported, then import again.", set(IMPORT_MIN_BAND), btn("import")),
  ui_import_still_not_tracked: () => you("The import is done, but it did not take this finding. A candidate that names no place in the code is left out on purpose, and so is one under the lowest risk band kept; the line above says how many were left out and why. The finding stays in this run's model, where it can still be read. Lower the band to import more, then import again.", set(IMPORT_MIN_BAND), btn("import")),
  ui_import_no_file: () => you("The run has no findings file to import yet. Check again once the agent has written one.", btn("recheck")),
  ui_import_run_record: () => you("Observer cannot use its run record just now, so it did not import. The line above says what to do about the record; then import again.", btn("import")),
  ui_import_request_failed: () => you("Observer could not be asked to import. Check that it is still running, then try again.", btn("import")),
  ui_import_no_answer: () => you("Observer did not say whether the import ran. Read the run again to see, then try again if the finding is still not tracked.", btn("recheck"), btn("import")),

  // A run that ended without writing a result: what Observer knows about how it ended, and the way on. The sentence is built from the run's own facts (lib/secAssessEnded.ts); these rows hold the same advice for the table and the buttons that go with it.
  ui_ended_stopped: () => you("You stopped this run before the agent wrote anything, so there is nothing to read or check. Start the assessment again when you are ready.", btn("start_again")),
  ui_ended_time_box: () => you("Observer closed this run at its time limit before the agent wrote anything. Start the assessment again; the time limit for each kind is in the Code security settings.", at("guard_settings"), btn("start_again")),
  ui_ended_quick_exit: () => you("The agent closed within moments and Observer recorded no session from it. A coding agent that has never been opened here usually stops at its first-start questions, such as signing in or trusting the folder. Open it once in a terminal, finish those, then start again.", btn("new_terminal"), btn("start_again")),
  ui_ended_with_session: () => you("Observer recorded a session from this run. Open it to read what the agent did before it stopped, then start the assessment again.", btn("start_again")),
  ui_ended_no_session: () => you("The agent ended before Observer recorded a session from it, and the terminal's own screen is not kept once it closes. Open the agent once in a terminal to see whether it asks anything on first start, then start the assessment again.", btn("new_terminal"), btn("start_again")),
  ui_ended_unknown: () => you("Observer does not know how this agent ended, and the terminal's own screen is not kept once it closes. Start the assessment again. If it ends the same way, open the agent once in a terminal to see what it asks first.", btn("new_terminal"), btn("start_again")),
};
// END FIX_ROWS

/** FIX_BUTTON_LABEL is what each button says. */
export const FIX_BUTTON_LABEL: Readonly<Record<FixButton, string>> = {
  recheck: "Check again",
  replay: "Replay this finding",
  import: "Import this run's findings",
  reopen: "Reopen the finding",
  run_again: "Run the test again",
  edit_file: "Edit the file",
  edit_base: "Edit the address",
  focus_tick: "Go to the box",
  focus_accounts: "Go to the accounts",
  focus_record: "Go to the record id",
  open_plan: "Open the plan",
  close: "Close this",
  new_terminal: "Open a terminal",
  focus_address: "Go to the addresses",
  focus_sub_agents: "Go to the sub-agents switch",
  due_show: "Show the reminder now",
  due_on: "Turn the reminder back on",
  turn_on_import: "Turn on SARIF import",
  check_model: "Check the model again",
  start_again: "Start again",
};

/** fixKeyOf is the table key of a family and a code ("record" codes already carry the family). */
export function fixKeyOf(family: "replay" | "close" | "record" | "api" | "apires" | "launch" | "start" | "due" | "ui", code: string): string {
  return family === "record" ? code : `${family}_${code}`;
}

/** fixRowOf is the row of a key, or undefined for a key the table does not hold. */
export function fixRowOf(key: string): FixRow | undefined {
  const f = Object.prototype.hasOwnProperty.call(FIX_ROWS, key) ? FIX_ROWS[key] : undefined;
  return f ? f() : undefined;
}

/** fixSurfaceOf is the surface a key is read on. */
export function fixSurfaceOf(key: string): FixSurface {
  if (key.startsWith("replay_")) return "replay";
  if (key.startsWith("close_")) return "close";
  if (key.startsWith("record_")) return "record";
  if (key.startsWith("apires_")) return "apires";
  if (key.startsWith("api_")) return "api";
  if (key.startsWith("launch_")) return "launch";
  if (key.startsWith("start_")) return "start";
  if (key.startsWith("due_")) return "due";
  return "ui";
}

/** fixPlaceLabel is a place's plain name, for a row's words and a managed note. */
export function fixPlaceLabel(p: Place): string {
  return PLACES[p].label;
}
