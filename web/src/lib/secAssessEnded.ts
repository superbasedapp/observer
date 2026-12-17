// secAssessEnded: what an agent run that ended without writing anything says
// about how it ended, and what the reader can do next (operator rule
// 2026-12-15: no dead ends). The row used to say "Open the run's terminal
// session to see why", which sent people to something that shows nothing: the
// terminal keeps no screen once it has closed, and the session page exists only
// when Observer recorded a session from the agent. The words below are built
// from the run's own facts instead (how it ended, how long it ran, whether a
// session was recorded) and never from the tool's name: the tool's display name
// appears in the text only. A rule is a row of ENDED_RULES, first match wins,
// one test case per row (secAssessEnded.test.ts).
//
// Pure: no React, no fetch.

/** An agent that closed sooner than this, with no session recorded, most likely stopped at its first-start screens (signing in, trusting the folder) that nobody answered. */
export const ENDED_QUICK_SECONDS = 60;

/** The facts of one ended run the words are built from. */
export type EndedFacts = {
  /** How it ended: terminal_gone, time_box or stopped. */
  endWhy?: string;
  /** When the agent started and when the run ended (RFC 3339). */
  startedAt?: string;
  endedAt?: string;
  /** The session Observer recorded from the agent inside the run's window ("" or absent: none). */
  sessionId?: string;
  /** Observer looked for that session and could read its own record, so an absent session means none was recorded. */
  sessionChecked?: boolean;
  /** The tool's display name, for the text only. */
  toolLabel: string;
};

/** What the row shows for an ended run. */
export type EndedHelp = {
  /** The row of the table of fixes (lib/secAssessFixes.ts) whose buttons go with these words. */
  fix: string;
  /** Sentences made from the run's own facts. */
  lines: string[];
  /** The session to link, when one was recorded. */
  sessionId?: string;
  /** How many whole seconds the agent ran, when both times are known. */
  seconds?: number;
};

/** endedSeconds is how long the run lasted in whole seconds, or undefined when either time is missing or does not read as a time. */
export function endedSeconds(startedAt: string | undefined, endedAt: string | undefined): number | undefined {
  if (!startedAt || !endedAt) return undefined;
  const a = Date.parse(startedAt);
  const b = Date.parse(endedAt);
  if (Number.isNaN(a) || Number.isNaN(b) || b < a) return undefined;
  return Math.floor((b - a) / 1000);
}

/** endedDuration says a number of seconds the way a person reads it. */
export function endedDuration(seconds: number): string {
  if (seconds < 1) return "less than a second";
  if (seconds < 60) return `${seconds} ${seconds === 1 ? "second" : "seconds"}`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  const mins = `${m} ${m === 1 ? "minute" : "minutes"}`;
  return s === 0 ? mins : `${mins} ${s} ${s === 1 ? "second" : "seconds"}`;
}

export type EndedKnown = EndedFacts & { seconds: number | undefined; ran: string };

export type EndedRule = {
  /** The key after ui_ended_ in the table of fixes. */
  key: string;
  when: (f: EndedKnown) => boolean;
  lines: (f: EndedKnown) => string[];
};

/** The first-start advice: the agent is opened once by hand, where its first questions can be answered. */
const firstStart = (f: EndedKnown) => `Open ${f.toolLabel} once in a terminal, finish its first-start questions, then start again.`;

/** The terminal's own screen is gone once it closes, so nobody is told to open it. */
const NO_SCREEN = "The terminal's own screen is not kept once it closes, so there is nothing to open there.";

/** ENDED_RULES is the ordered table: the first row whose test holds is the one said. */
export const ENDED_RULES: readonly EndedRule[] = [
  {
    key: "stopped",
    when: (f) => f.endWhy === "stopped",
    lines: () => ["You stopped this run before the agent wrote anything, so there is nothing to read or check.", "Start again when you are ready."],
  },
  {
    key: "time_box",
    when: (f) => f.endWhy === "time_box",
    lines: () => ["Observer closed this run at its time limit, and the agent had written nothing.", "Start again. The time limit for each kind is in the Code security settings."],
  },
  {
    key: "quick_exit",
    when: (f) => f.seconds !== undefined && f.seconds < ENDED_QUICK_SECONDS && f.sessionChecked === true && !f.sessionId,
    lines: (f) => [`The agent closed after ${f.ran} and Observer recorded no session from it.`, firstStart(f)],
  },
  {
    key: "with_session",
    when: (f) => !!f.sessionId,
    lines: (f) => [`The agent ran for ${f.ran === "" ? "a while" : f.ran}, and Observer recorded a session from it.`, "Open the session to read what the agent did before it stopped, then start again."],
  },
  {
    key: "no_session",
    when: (f) => f.sessionChecked === true,
    lines: (f) => [`The agent ended${f.ran === "" ? "" : ` after ${f.ran}`} before Observer recorded a session from it. ${NO_SCREEN}`, `Open ${f.toolLabel} once in a terminal to see whether it asks anything on first start, then start again.`],
  },
  {
    key: "unknown",
    when: () => true,
    lines: (f) => [`Observer does not know how the agent ended. ${NO_SCREEN}`, `Start again. If it ends the same way, open ${f.toolLabel} once in a terminal to see what it asks first.`],
  },
];

/** endedHelp is the words and the table row for one ended run. */
export function endedHelp(facts: EndedFacts): EndedHelp {
  const seconds = endedSeconds(facts.startedAt, facts.endedAt);
  const known: EndedKnown = { ...facts, seconds, ran: seconds === undefined ? "" : endedDuration(seconds) };
  const rule = ENDED_RULES.find((r) => r.when(known)) ?? ENDED_RULES[ENDED_RULES.length - 1];
  const out: EndedHelp = { fix: `ui_ended_${rule.key}`, lines: rule.lines(known) };
  if (facts.sessionId) out.sessionId = facts.sessionId;
  if (seconds !== undefined) out.seconds = seconds;
  return out;
}

/** endedSessionHref is the page of a recorded session in this dashboard. */
export function endedSessionHref(sessionId: string): string {
  return `/sessions?session=${encodeURIComponent(sessionId)}`;
}

/** ENDED_RUNS_HREF is the Terminals page where every terminal Observer launched is listed with how it ended (the exit code is in its Run history), the one place the dashboard keeps that fact for a terminal that has closed. */
export const ENDED_RUNS_HREF = "/terminals?tab=settings";
