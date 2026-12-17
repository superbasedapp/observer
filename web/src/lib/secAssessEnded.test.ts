// secAssessEnded.test.ts: the words of an agent run that ended without writing
// anything. The old row told people to open the run's terminal session, which
// shows nothing once the terminal has closed and does not exist when no session
// was recorded. These cases pin that the words come from the run's own facts
// (how it ended, how long it ran, whether a session was recorded), that the
// tool's name only ever appears as display text, and that nobody is sent to
// look at something that is not there. One case per row of the ordered table.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ENDED_QUICK_SECONDS, ENDED_RULES, ENDED_RUNS_HREF, endedDuration, endedHelp, endedSeconds, endedSessionHref, type EndedFacts } from "./secAssessEnded.ts";
import { fixRowOf, FIX_SURFACES, type FixButton } from "./secAssessFixes.ts";

const T0 = "2026-12-16T10:00:00Z";
const at = (s: number) => new Date(Date.parse(T0) + s * 1000).toISOString();

function facts(over: Partial<EndedFacts> = {}): EndedFacts {
  return { endWhy: "terminal_gone", startedAt: T0, endedAt: at(3), sessionChecked: true, toolLabel: "Claude Code", ...over };
}

test("how long a run lasted reads from its two times, and is unknown when either is missing or odd", () => {
  assert.equal(endedSeconds(T0, at(3)), 3);
  assert.equal(endedSeconds(T0, at(0)), 0);
  assert.equal(endedSeconds(T0, at(125)), 125);
  assert.equal(endedSeconds(undefined, at(3)), undefined);
  assert.equal(endedSeconds(T0, undefined), undefined);
  assert.equal(endedSeconds("nonsense", at(3)), undefined);
  assert.equal(endedSeconds(at(10), at(3)), undefined, "an end before the start is not a duration");
});

test("a duration reads the way a person says it", () => {
  assert.equal(endedDuration(0), "less than a second");
  assert.equal(endedDuration(1), "1 second");
  assert.equal(endedDuration(3), "3 seconds");
  assert.equal(endedDuration(60), "1 minute");
  assert.equal(endedDuration(61), "1 minute 1 second");
  assert.equal(endedDuration(125), "2 minutes 5 seconds");
});

test("the agent quit after three seconds with no session: one plain hint, with the tool's name only as display text", () => {
  const h = endedHelp(facts());
  assert.equal(h.fix, "ui_ended_quick_exit");
  assert.equal(h.seconds, 3);
  assert.deepEqual(h.lines, [
    "The agent closed after 3 seconds and Observer recorded no session from it.",
    "Open Claude Code once in a terminal, finish its first-start questions, then start again.",
  ]);
  assert.equal(h.sessionId, undefined);
  // The same facts for another tool read the same, with that tool's name in the text and nothing else different.
  const other = endedHelp(facts({ toolLabel: "Codex" }));
  assert.equal(other.fix, h.fix);
  assert.deepEqual(other.lines, h.lines.map((l) => l.replace("Claude Code", "Codex")));
});

test("the quick exit is a fact about the run, not the tool: just under the limit is quick, at the limit is not", () => {
  assert.equal(endedHelp(facts({ endedAt: at(ENDED_QUICK_SECONDS - 1) })).fix, "ui_ended_quick_exit");
  assert.equal(endedHelp(facts({ endedAt: at(ENDED_QUICK_SECONDS) })).fix, "ui_ended_no_session");
  // A session that was recorded is never a first-start stop, however short the run.
  assert.equal(endedHelp(facts({ sessionId: "sess-1" })).fix, "ui_ended_with_session");
});

test("a session that was recorded is linked, with the run's length, and nobody is sent to the closed terminal", () => {
  const h = endedHelp(facts({ endedAt: at(125), sessionId: "sess-1" }));
  assert.equal(h.fix, "ui_ended_with_session");
  assert.equal(h.sessionId, "sess-1");
  assert.match(h.lines.join(" "), /The agent ran for 2 minutes 5 seconds, and Observer recorded a session from it\./);
  assert.match(h.lines.join(" "), /Open the session to read what the agent did before it stopped/);
  assert.equal(endedSessionHref("sess-1"), "/sessions?session=sess-1");
  assert.equal(endedSessionHref("a b/c"), "/sessions?session=a%20b%2Fc");
  // With no times, the session is still said and linked.
  const bare = endedHelp(facts({ startedAt: undefined, endedAt: undefined, sessionId: "sess-1" }));
  assert.equal(bare.fix, "ui_ended_with_session");
  assert.match(bare.lines[0], /The agent ran for a while/);
});

test("a long run that left no session says the terminal's screen is gone and what to look at instead", () => {
  const h = endedHelp(facts({ endedAt: at(300) }));
  assert.equal(h.fix, "ui_ended_no_session");
  assert.match(h.lines[0], /The agent ended after 5 minutes before Observer recorded a session from it\./);
  assert.match(h.lines[0], /The terminal's own screen is not kept once it closes, so there is nothing to open there\./);
  assert.match(h.lines[1], /Open Claude Code once in a terminal to see whether it asks anything on first start, then start again\./);
});

test("when Observer could not look for the session, it does not claim there was none", () => {
  for (const sessionChecked of [false, undefined]) {
    const h = endedHelp(facts({ sessionChecked, endedAt: at(3) }));
    assert.equal(h.fix, "ui_ended_unknown", String(sessionChecked));
    assert.doesNotMatch(h.lines.join(" "), /recorded no session/);
    assert.match(h.lines[0], /Observer does not know how the agent ended/);
  }
  // No times and no session check: still one plain sentence and the way on.
  const none = endedHelp({ toolLabel: "Aider" });
  assert.equal(none.fix, "ui_ended_unknown");
  assert.match(none.lines[1], /open Aider once in a terminal/);
});

test("a run the person stopped, or Observer closed at its limit, says that and offers to start again", () => {
  const stopped = endedHelp(facts({ endWhy: "stopped" }));
  assert.equal(stopped.fix, "ui_ended_stopped");
  assert.match(stopped.lines[0], /You stopped this run before the agent wrote anything/);
  // Even a three-second run that was stopped is not read as a first-start stop.
  assert.doesNotMatch(stopped.lines.join(" "), /first-start/);
  const box = endedHelp(facts({ endWhy: "time_box", endedAt: at(2700) }));
  assert.equal(box.fix, "ui_ended_time_box");
  assert.match(box.lines[0], /Observer closed this run at its time limit/);
  assert.match(box.lines.join(" "), /The time limit for each kind is in the Code security settings/);
});

test("no sentence tells anyone to open the closed terminal or its session, and none ends without a next step", () => {
  const cases: EndedFacts[] = [
    facts(),
    facts({ endedAt: at(300) }),
    facts({ sessionId: "s" }),
    facts({ endWhy: "stopped" }),
    facts({ endWhy: "time_box" }),
    facts({ sessionChecked: false }),
    { toolLabel: "Aider" },
  ];
  for (const f of cases) {
    const text = endedHelp(f).lines.join(" ");
    assert.doesNotMatch(text, /terminal session|run's terminal|open the terminal/i, text);
    assert.doesNotMatch(text, /[\u2014\u2013]/, text);
    assert.match(text, /start again|Start again/, text);
  }
});

test("each row of the table has its own row in the table of fixes with the buttons it needs", () => {
  const ui = FIX_SURFACES.ui as readonly FixButton[];
  for (const rule of ENDED_RULES) {
    const key = `ui_ended_${rule.key}`;
    const row = fixRowOf(key);
    assert.ok(row, `${key} has no row`);
    assert.equal(row.who, "you", key);
    const buttons = row.actions.flatMap((a) => (a.kind === "button" ? [a.id] : []));
    assert.ok(buttons.includes("start_again"), `${key} offers Start again`);
    for (const b of buttons) assert.ok(ui.includes(b), `${key}: ${b}`);
  }
  // The first-start rows offer a terminal for the tool.
  for (const key of ["ui_ended_quick_exit", "ui_ended_no_session", "ui_ended_unknown"]) {
    assert.ok(fixRowOf(key)!.actions.some((a) => a.kind === "button" && a.id === "new_terminal"), key);
  }
  // The last row of the table matches anything, so the table always answers.
  assert.equal(ENDED_RULES[ENDED_RULES.length - 1].when({ toolLabel: "x", seconds: undefined, ran: "" }), true);
  assert.equal(ENDED_RUNS_HREF, "/terminals?tab=settings");
});
