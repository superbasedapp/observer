// secAssessDue is the pure side of the "Due" reminder for repeat pen tests (the
// security gap closure plan, lane A8, beta). A project is Due when a release tag
// newer than its last pen test is reachable from its current commit, or when the
// last pen test is older than a set number of days. The server works the state
// out on every read (GET /api/security/assessments/due); this file only words
// it, builds the ready plan from the server's answer and says what each button
// of the reminder does. Pure: no fetch, no React, no clock, no DOM.
//
// The reminder starts nothing. "Prepare the same plan" (a project with no pen
// test yet reads "Prepare a plan") opens the normal start form with the last pen
// test's choices filled in, and a person presses Start there. The agent's own sub-agents are never carried into the ready plan.
//
// What was not checked is never worded as "not due": a release check that could
// not run is its own state (unchecked), with the reason and the action that
// fixes it (lib/secAssessFixes.ts, the due_ rows).

import type { AssessChoices, AssessMoreAddress } from "./secAssess.ts";
import { fixKeyOf, fixRowOf } from "./secAssessFixes.ts";

export const DUE_PATH = "/api/security/assessments/due";
export const DUE_PLAN_PATH = "/api/security/assessments/due/plan";
export const DUE_REMINDER_PATH = "/api/security/assessments/due/reminder";

/** The kind of assessment the reminder is about: the local pen test. */
export const DUE_KIND = "pentest_local";

/** The mark on the Due chip and the Overview line. */
export const DUE_BETA = "beta";

/** The one sentence on what the beta has not been tested against. The server sends the same sentence (`beta`); this stands in for an older answer that has none. */
export const DUE_BETA_WORDS =
  "The Due reminder has been tried against a throwaway git repository with made-up run dates, not yet against a long-lived project with many releases and years of pen tests.";

/** How long Remind me later hides the reminder, when the server names no number. */
export const DUE_REMIND_DAYS = 7;

/** The states of a verdict (the server's secassess.DueState constants). */
export type DueState = "due" | "not_due" | "unchecked" | "reminded" | "off" | "disabled";

/** The rule table's answer for one project. */
export type DueVerdict = {
  state: DueState;
  code: string;
  /** The chip's reason: "a newer release v1.1.0 exists", "last pen test 41 days ago", "no pen test yet". */
  why?: string;
  /** The sentence for the code. */
  words: string;
  tag?: string;
  days: number;
  /** For a hidden reminder, the Due code it hides. */
  hidden_code?: string;
  /** Set when the project is Due by days but the release half could not be read. */
  release_check?: string;
  release_words?: string;
};

/** One project of GET .../due. */
export type DueProject = {
  hash: string;
  name: string;
  root_path?: string;
  on_disk: boolean;
  verdict: DueVerdict;
  last_run_id?: string;
  last_started_at?: string;
  remind_until?: string;
  off?: boolean;
};

/** The answer of GET .../due. */
export type DueList = {
  confirm_token: string;
  beta?: string;
  now: string;
  settings: { after_release: boolean; after_days: number; without_run: boolean };
  projects: DueProject[];
  remind_days?: number;
  notes_unreadable?: boolean;
  notes_code?: string;
  notes_words?: string;
  notes_file?: string;
  runs_unreadable?: boolean;
  runs_code?: string;
  runs_words?: string;
  runs_file?: string;
};

/** The answer of GET .../due/plan: the last pen test's plan as data. */
export type DuePlan = {
  project: { project_root_hash: string; name: string; root_path: string; on_disk: boolean };
  kind: string;
  has_plan: boolean;
  last_run_id?: string;
  target?: string;
  target_name?: string;
  start?: string;
  prepare?: boolean;
  more?: AssessMoreAddress[];
  addresses: AssessMoreAddress[];
  /** Always false: a run never inherits the sub-agents choice. */
  sub_agents: boolean;
  sub_agents_was?: boolean;
  lifts_dropped?: number;
  notes: string[];
};

/** The ready plan a start form opens on: the project, the main address and every choice, and the sentences to show beside it. */
export type AssessReady = {
  projectHash: string;
  target: string;
  choices: AssessChoices;
  notes: string[];
  /** The earlier run the plan is read from ("" when the project has none). */
  lastRunId: string;
  /** Whether the project had a pen test to repeat. */
  hasPlan: boolean;
};

/** The server's beta sentence, or the stand-in. */
export function dueBetaWords(list: Pick<DueList, "beta"> | null | undefined): string {
  const w = (list?.beta ?? "").trim();
  return w === "" ? DUE_BETA_WORDS : w;
}

/** dueRemindDays is how many days Remind me later hides the reminder. */
export function dueRemindDays(list: Pick<DueList, "remind_days"> | null | undefined): number {
  const n = list?.remind_days ?? 0;
  return n > 0 ? n : DUE_REMIND_DAYS;
}

/** dueChipWords is the chip's text: "Due: a newer release v1.1.0 exists". */
export function dueChipWords(p: Pick<DueProject, "verdict">): string {
  const why = (p.verdict.why ?? "").trim();
  return why === "" ? "Due" : `Due: ${why}`;
}

/** dueIsDue is whether the project's chip is shown (a hidden reminder is not). */
export function dueIsDue(p: Pick<DueProject, "verdict">): boolean {
  return p.verdict.state === "due";
}

/** dueDueProjects are the projects whose chip is shown, in the server's order. */
export function dueDueProjects(list: Pick<DueList, "projects"> | null | undefined): DueProject[] {
  return (list?.projects ?? []).filter(dueIsDue);
}

/** DUE_NO_RUN is the verdict code of a project with no pen test yet (the server's secassess.DueNoRun). */
export const DUE_NO_RUN = "due_no_run";

/** dueNoRun is whether the project has no pen test yet: it is Due for that reason, or the reminder that is hidden or turned off would say it. A project with no pen test has nothing to repeat, so its words never say "another" or "the same". */
export function dueNoRun(p: Pick<DueProject, "verdict">): boolean {
  return p.verdict.code === DUE_NO_RUN || p.verdict.hidden_code === DUE_NO_RUN;
}

/** The heading over Due projects. "another" is true only when every project listed has had a pen test; a project with none, or a list that mixes both, reads "Due for a pen test". */
export const DUE_HEADING = "Due for a pen test";
export const DUE_HEADING_AGAIN = "Due for another pen test";

/** dueHeading is the heading over a list of projects that are Due, hidden or turned off. */
export function dueHeading(projects: readonly Pick<DueProject, "verdict">[]): string {
  const listed = projects.filter((p) => p.verdict.state === "due" || p.verdict.state === "reminded" || p.verdict.state === "off");
  return listed.length > 0 && !listed.some(dueNoRun) ? DUE_HEADING_AGAIN : DUE_HEADING;
}

/** dueFixKey is the key of the table of fixes for a verdict code ("" for a code that has no row, which only happens for a Due or an up-to-date code, which need none). */
export function dueFixKey(code: string): string {
  const key = fixKeyOf("due", code);
  return fixRowOf(key) ? key : "";
}

/** DUE_ONE_WORDS and DUE_PREPARE_* are the words of the buttons. */
export const DUE_PREPARE_LABEL = "Prepare the same plan";
export const DUE_PREPARE_HINT = "Opens the start form with the last pen test's addresses, names and start choices filled in. Nothing starts until you press Start there.";
/** The same two words for a project with no pen test yet: there is no last pen test to fill the form from. */
export const DUE_PREPARE_FIRST_LABEL = "Prepare a plan";
export const DUE_PREPARE_FIRST_HINT = "Opens the start form. Nothing starts until you press Start there.";

/** duePrepareWords is the link's label and the sentence under it for one project. */
export function duePrepareWords(p: Pick<DueProject, "verdict">): { label: string; hint: string } {
  return dueNoRun(p) ? { label: DUE_PREPARE_FIRST_LABEL, hint: DUE_PREPARE_FIRST_HINT } : { label: DUE_PREPARE_LABEL, hint: DUE_PREPARE_HINT };
}

/** dueLaterLabel and dueLaterHint say how long Remind me later hides the reminder. */
export function dueLaterLabel(): string {
  return "Remind me later";
}
export function dueLaterHint(days: number): string {
  return `Hides this reminder for ${days} ${days === 1 ? "day" : "days"}, then shows it again if the project is still due.`;
}

export const DUE_OFF_LABEL = "Turn off for this project";
export const DUE_OFF_HINT = "Stops the Due reminder for this project only. Turn it back on from this page or from Settings under Code security. To stop it for every project, switch the rules off in Settings.";
export const DUE_SHOW_LABEL = "Show it now";
export const DUE_ON_LABEL = "Turn it back on";

/** The actions the reminder route takes (the server's secassess.DueActions). */
export type DueAction = "later" | "off" | "show" | "on";

/** dueReminderBody is the body of POST .../due/reminder. */
export function dueReminderBody(project: string, action: DueAction): { project: string; action: DueAction } {
  return { project, action };
}

/** dueHeld is whether the reminder route's answer is the hold: an agent asked, so nothing changed and a person must confirm. */
export function dueHeld(answer: unknown): boolean {
  return typeof answer === "object" && answer !== null && (answer as { code?: unknown }).code === "confirm_required";
}

/** DUE_HELD_WORDS is said beside a change the hold caught. */
export const DUE_HELD_WORDS = "This change was held: it came from an agent, so it waits for you to confirm it on the Terminals page. Nothing was changed.";

/** dueDate is a date as the line shows it (the day, UTC, as the server stores it). */
export function dueDate(iso: string | undefined): string {
  const t = (iso ?? "").trim();
  return t.length >= 10 ? t.slice(0, 10) : t;
}

/** A quiet line: the words, and the action that undoes it. */
export type DueQuiet = {
  /** The state it is for. */
  state: DueState;
  /** The sentence. */
  text: string;
  /** The button that undoes it: "show" for a snooze, "on" for a project turned off. */
  undo?: DueAction;
  /** The key of the table of fixes for the code. */
  fix: string;
};

/** dueQuietOf is the line a non-Due project gets, or null when it needs none: a project that is up to date, or has no pen test and the setting is off, says nothing on the Assessments tab. A project the reminder could not check always says so. */
export function dueQuietOf(p: DueProject): DueQuiet | null {
  const v = p.verdict;
  switch (v.state) {
    case "reminded":
      return { state: v.state, text: `Due reminder for ${p.name} is hidden until ${dueDate(p.remind_until)}.${v.why ? ` It would say: ${v.why}.` : ""}`, undo: "show", fix: dueFixKey(v.code) };
    case "off":
      return { state: v.state, text: `Due reminders are turned off for ${p.name}.${v.why ? ` It would say: ${v.why}.` : ""}`, undo: "on", fix: dueFixKey(v.code) };
    case "unchecked":
      return { state: v.state, text: `${p.name}: ${v.words}`, fix: dueFixKey(v.code) };
    case "disabled":
      return { state: v.state, text: v.words, fix: dueFixKey(v.code) };
    default:
      return null;
  }
}

/** dueNoticeOf is the one line over the whole list when the reminder's own files could not be read ("" when they could). */
export function dueNoticeOf(list: Pick<DueList, "notes_unreadable" | "notes_words" | "notes_code" | "runs_unreadable" | "runs_words" | "runs_code">): { text: string; fix: string }[] {
  const out: { text: string; fix: string }[] = [];
  if (list.runs_unreadable) out.push({ text: list.runs_words ?? "", fix: dueFixKey(list.runs_code ?? "runs_unreadable") });
  if (list.notes_unreadable) out.push({ text: list.notes_words ?? "", fix: dueFixKey(list.notes_code ?? "note_unreadable") });
  return out.filter((n) => n.text.trim() !== "");
}

/** The most projects the Overview line names before "and N more". */
export const DUE_OVERVIEW_MAX = 2;

/** dueOverviewParts is what the Overview reminder line shows: the projects named (at most DUE_OVERVIEW_MAX) and how many more are Due. */
export function dueOverviewParts(list: Pick<DueList, "projects"> | null | undefined): { shown: DueProject[]; more: number } {
  const all = dueDueProjects(list);
  return { shown: all.slice(0, DUE_OVERVIEW_MAX), more: Math.max(0, all.length - DUE_OVERVIEW_MAX) };
}

/** dueAssessmentsHref is the link a reminder follows: the Assessments tab with the project's ready plan to open. */
export function dueAssessmentsHref(hash: string): string {
  return `/code-security?tab=assessments&due=${encodeURIComponent(hash)}`;
}

/** dueParamOf is the project a link asked to open the ready plan for ("" when none; the value is only ever compared with the known projects). */
export function dueParamOf(params: URLSearchParams): string {
  return (params.get("due") ?? "").trim();
}

/** The title over the ready plan: a project with no pen test has no last plan to repeat. */
export function dueReadyTitle(hasPlan: boolean): string {
  return hasPlan ? "The same plan as the last pen test" : "A plan for this project";
}

/** The sentence beside a ready plan. */
export function dueReadyIntro(hasPlan: boolean): string {
  return hasPlan
    ? "This is the plan of the last pen test of this project: the same addresses with their names and start choices. Nothing has started. Read it, confirm the addresses are yours, and press the button at the bottom to start."
    : "This project has no pen test to repeat, so the form opens with its usual choices. Nothing has started.";
}

/** dueReadyOf turns the server's ready plan into what the start form opens on. The sub-agents choice is never set: a run never inherits it, and the server says so beside the plan when the last run had it on. */
export function dueReadyOf(plan: DuePlan): AssessReady {
  const choices: AssessChoices = {};
  const start = (plan.start ?? "").trim();
  if (plan.has_plan && start !== "") choices.start = start;
  if (plan.has_plan && plan.prepare === true) choices.prepare = true;
  const name = (plan.target_name ?? "").trim();
  if (name !== "") choices.targetName = name;
  const more = (plan.more ?? []).map((m) => ({ name: m.name, url: m.url, start: m.start ?? "" }));
  if (more.length > 0) choices.more = more;
  return {
    projectHash: plan.project.project_root_hash,
    target: plan.has_plan ? (plan.target ?? "") : "",
    choices,
    notes: plan.notes ?? [],
    lastRunId: plan.last_run_id ?? "",
    hasPlan: plan.has_plan,
  };
}
