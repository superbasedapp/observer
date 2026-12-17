// Component tests of the two dead ends on the Code security > Assessments page
// that the operator's "no dead ends" rule (2026-12-15) closed: the import button
// in the close block of a finding in the model window, and the row of an agent
// run that ended without writing anything. Rendered with react-dom/server under
// node's test runner (no DOM): a click cannot be simulated, so what these prove
// is that each outcome shows its sentence beside the button that moves it on
// (the sentences and the rows are chosen by the pure functions in
// src/lib/secAssessImportAsk.test.ts and secAssessEnded.test.ts), and that a
// button a screen cannot do is not drawn.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessEndedHelp, endedButtons } from "@/components/secassess/AssessEndedHelp";
import { AssessImportResult } from "@/components/secassess/AssessImportResult";
import { AssessImportTurnOn } from "@/components/secassess/AssessImportSwitch";
import type { FixButtons } from "@/components/secassess/AssessReasonFix";
import { AssessReplayBlock, AssessReplayContext, type AssessReplayContextValue } from "@/components/secassess/AssessReplay";
import { AssessRunsList } from "@/components/secassess/AssessRunsList";
import { ASSESS_IMPORT_REASONS, type AssessRun } from "@/lib/secAssess";
import { importAnswerOf, importRefusalOf } from "@/lib/secAssessImportAsk";
import { closesByFinding } from "@/lib/secAssessReplay";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

function text(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/\s+/g, " ");
}

const GOVERNANCE_PATH = buildUrl("/api/governance");
const lists = { hidden_sections: [], read_only_sections: [], hidden_settings: [], read_only_settings: [] };
/** seedGovernance gives the page's posture read an answer (a link renders as a link only once it is known); the hook below takes it away after every test. */
const seedGovernance = () => apiCache.fetch(GOVERNANCE_PATH, async () => ({ active: false, state: "no_grant", version: 0, managed: false, notice: {}, ...lists }));
afterEach(() => apiCache.invalidate(GOVERNANCE_PATH));

const noop = () => undefined;
/** Every button the close block supplies. */
const ALL: FixButtons = {
  recheck: { run: noop },
  import: { run: noop, label: "Import again" },
  turn_on_import: { run: noop },
  check_model: { run: noop },
  run_again: { run: noop },
};

const REC = { at: "2026-12-16T10:00:00Z", prepared: 0, findings: 0, new: 0, with_lineage: 0 };
const answer = (imp: Record<string, unknown>) => ({ run: { id: "r1", import: imp } });

function buttonsIn(html: string): string[] {
  return [...html.matchAll(/data-button="([a-z_]+)"/g)].map((m) => m[1]);
}

// ---- Dead end 1: the import button in the close block ----

test("the import that is off says so and offers Turn on SARIF import, the same button the run list's note uses", () => {
  const r = importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "component_not_selected" }));
  const html = render(<AssessImportResult result={r} stillNotTracked buttons={ALL} />);
  assert.match(html, /data-testid="assess-close-import"/);
  assert.match(html, /data-outcome="unavailable"/);
  assert.match(text(html), /The SARIF import is not turned on/);
  assert.deepEqual(buttonsIn(html), ["turn_on_import"]);
  assert.match(text(html), /Turn on SARIF import/);
  // One flow: the list's note and the close block both draw this component's button (the hook is shared, not copied).
  assert.match(render(<AssessImportTurnOn onChanged={noop} />), /data-testid="assess-import-turn-on"/);
});

test("each outcome that did not import shows its sentence and its own button, never nothing", () => {
  const cases: Array<{ name: string; result: ReturnType<typeof importAnswerOf>; says: RegExp; buttons: string[] }> = [
    { name: "no findings derived", result: importAnswerOf(answer({ ...REC, outcome: "no_findings", derived: { considered: 2, kept: 0, no_location: 2 } })), says: /Nothing was derived to import from 2 candidates/, buttons: ["import"] },
    { name: "model gone", result: importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "model_unavailable" })), says: /stored copy of the checked model is gone/, buttons: ["check_model"] },
    { name: "model too large", result: importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "model_too_large_to_keep" })), says: /too large to keep/, buttons: ["run_again"] },
    { name: "node error", result: importAnswerOf(answer({ ...REC, outcome: "failed", reason: "node_error" })), says: /could not record the findings/, buttons: ["import"] },
    { name: "failed without a reason", result: importAnswerOf(answer({ ...REC, outcome: "failed" })), says: /The import failed\./, buttons: ["import"] },
    { name: "restart needed", result: importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "component_not_selected" }), { afterTurnOn: true }), says: /has not picked it up yet/, buttons: ["import"] },
    { name: "model not checked", result: importRefusalOf({ status: 409, body: JSON.stringify({ error: "check the model first", code: "not_validated" }) }, ""), says: /check the model first/i, buttons: ["check_model"] },
    { name: "no findings file", result: importRefusalOf({ status: 409, body: "the run has no findings file to import yet" }, ""), says: /no findings file to import yet/i, buttons: ["recheck"] },
    { name: "request failed", result: importRefusalOf({ status: 500, body: "boom" }, "Observer answered 500."), says: /Observer answered 500\./, buttons: ["import"] },
    { name: "no answer", result: importAnswerOf(null), says: /did not say whether the import ran/, buttons: ["recheck", "import"] },
  ];
  for (const c of cases) {
    const html = render(<AssessImportResult result={c.result} stillNotTracked buttons={ALL} />);
    assert.match(text(html), c.says, c.name);
    assert.match(html, /role="alert"/, c.name);
    assert.deepEqual(buttonsIn(html), c.buttons, c.name);
  }
});

test("every reason of a failed or unavailable import draws its sentence with a button, or says plainly that nothing here can help", () => {
  for (const reason of Object.keys(ASSESS_IMPORT_REASONS)) {
    for (const outcome of ["failed", "unavailable"]) {
      const result = importAnswerOf(answer({ ...REC, outcome, reason }));
      const html = render(<AssessImportResult result={result} stillNotTracked buttons={ALL} />);
      assert.ok(text(html).includes(ASSESS_IMPORT_REASONS[reason]), `${outcome}/${reason}: ${text(html)}`);
      if (reason === "import_not_in_build") {
        assert.match(html, /data-who="nobody"/);
        assert.equal(buttonsIn(html).length, 0);
      } else {
        assert.ok(buttonsIn(html).length > 0, `${outcome}/${reason} has no button`);
      }
    }
  }
});

test("a button the screen cannot do is not drawn, so a row never promises it", () => {
  const off = importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "component_not_selected" }));
  const html = render(<AssessImportResult result={off} stillNotTracked buttons={{ recheck: { run: noop } }} />);
  assert.deepEqual(buttonsIn(html), []);
  // The sentence is still there.
  assert.match(text(html), /The SARIF import is not turned on/);
});

test("an import that ran says how many findings it took, and when this finding is still not tracked it says why", () => {
  const done = importAnswerOf(answer({ ...REC, outcome: "imported", findings: 2, new: 2 }));
  const ok = render(<AssessImportResult result={done} stillNotTracked={false} buttons={ALL} />);
  assert.match(text(ok), /2 findings imported \(2 new\)/);
  assert.match(ok, /role="status"/);
  assert.match(ok, /data-done="true"/);
  assert.equal(buttonsIn(ok).length, 0);
  const left = render(<AssessImportResult result={done} stillNotTracked buttons={ALL} />);
  assert.match(left, /data-fix="ui_import_still_not_tracked"/);
  assert.match(text(left), /did not take this finding/);
  assert.match(left, /data-setting="security.assessments.import_min_band"/);
  assert.deepEqual(buttonsIn(left), ["import"]);
});

test("the close block of an untracked finding offers the import, and the import's own row is not said twice once an answer is on screen", () => {
  const ctx: AssessReplayContextValue = {
    runId: "00000000000000b2",
    enabled: true,
    byFinding: new Map([["PT-01", [{ id: "rp1", finding: "PT-01", state: "replayed", words: "x", chain: { intact: true, entries: 3 } } as never]]]),
    state: { available: true },
    closes: closesByFinding([{ finding: "PT-01", offered: false, code: "not_tracked", words: "This finding is not tracked in findings, so it cannot be closed here.", status: "open" }]),
    anyRunning: false,
    reload: noop,
  };
  const html = render(
    <AssessReplayContext.Provider value={ctx}>
      <AssessReplayBlock finding="PT-01" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-fix="close_not_tracked"/);
  assert.equal(buttonsIn(html).filter((b) => b === "import").length, 1);
  assert.match(text(html), /Import this run's findings/);
  // Nothing has been pressed, so no result is on screen yet.
  assert.doesNotMatch(html, /assess-close-import/);
});

// ---- Dead end 2: a run that ended without a result ----

function run(over: Partial<AssessRun> = {}): AssessRun {
  return {
    id: "20261216-ab12cd",
    created_at: "2026-12-16T10:00:00Z",
    kind: "pentest_local",
    kind_title: "Penetration test (your own app, local)",
    tool: "claude-code",
    project_root_hash: "h1",
    project_name: "api",
    seeded: true,
    sandboxed: true,
    state: "ended_empty",
    phase: "started",
    files: { report: false, sarif: false, commands: false },
    report_bytes: 0,
    started_at: "2026-12-16T10:00:00Z",
    ended_at: "2026-12-16T10:00:03Z",
    end_why: "terminal_gone",
    session_checked: true,
    can_stop: false,
    ...over,
  } as AssessRun;
}

test("today's case: the agent quit after three seconds and no session was recorded", async () => {
  await seedGovernance();
  const html = render(<AssessEndedHelp run={run()} onStartAgain={noop} />);
  const t = text(html);
  assert.match(html, /data-fix="ui_ended_quick_exit"/);
  assert.match(t, /The agent closed after 3 seconds and Observer recorded no session from it\./);
  assert.match(t, /Open Claude Code once in a terminal, finish its first-start questions, then start again\./);
  assert.match(html, /data-button="start_again"/);
  assert.match(t, /Start again/);
  // Nobody is sent to the closed terminal or to a session that does not exist.
  assert.doesNotMatch(t, /terminal session|run's terminal/);
  assert.doesNotMatch(html, /assess-run-ended-session/);
  // The run history is linked: it holds the exit code of a terminal that has closed.
  assert.match(html, /href="\/terminals\?tab=settings"/);
});

test("a run with a recorded session links that session, and says what it shows", async () => {
  await seedGovernance();
  const html = render(<AssessEndedHelp run={run({ ended_at: "2026-12-16T10:04:00Z", session_id: "sess-9" })} onStartAgain={noop} />);
  assert.match(html, /data-fix="ui_ended_with_session"/);
  assert.match(html, /data-testid="assess-run-ended-session"/);
  assert.match(html, /href="\/sessions\?session=sess-9"/);
  assert.match(text(html), /The agent ran for 4 minutes, and Observer recorded a session from it\./);
  assert.match(html, /data-button="start_again"/);
});

test("a run that was stopped, or closed at its time limit, says so and offers to start again without a history link", () => {
  for (const [end_why, fix, says] of [
    ["stopped", "ui_ended_stopped", /You stopped this run/],
    ["time_box", "ui_ended_time_box", /closed this run at its time limit/],
  ] as const) {
    const html = render(<AssessEndedHelp run={run({ end_why })} onStartAgain={noop} />);
    assert.match(html, new RegExp(`data-fix="${fix}"`), end_why);
    assert.match(text(html), says, end_why);
    assert.match(html, /data-button="start_again"/, end_why);
    assert.doesNotMatch(html, /assess-run-ended-history/, end_why);
  }
});

test("a run whose session Observer could not look up never claims there was none", () => {
  const html = render(<AssessEndedHelp run={run({ session_checked: undefined })} onStartAgain={noop} />);
  assert.match(html, /data-fix="ui_ended_unknown"/);
  assert.doesNotMatch(text(html), /recorded no session/);
  assert.match(text(html), /Start again/);
});

test("Start again is drawn only where the card can open the plan, and the terminal button only where a terminal can be opened", () => {
  const plain = render(<AssessEndedHelp run={run()} />);
  assert.doesNotMatch(plain, /data-button="start_again"/);
  // Without a dock there is no terminal to open from here (the page has no terminal), so no button promises one.
  assert.doesNotMatch(plain, /data-button="new_terminal"/);
  // With both, the buttons run what they say: Start again for this run, and a terminal for this run's tool, named in the label.
  const started: string[] = [];
  const opened: string[] = [];
  const r = run({ tool: "claude-code" });
  const b = endedButtons({ run: r, toolLabel: "Claude Code", onStartAgain: (x) => started.push(x.id), openTerminal: (tool) => opened.push(tool) });
  b.start_again?.run();
  b.new_terminal?.run();
  assert.deepEqual(started, [r.id]);
  assert.deepEqual(opened, ["claude-code"]);
  assert.equal(b.new_terminal?.label, "Open Claude Code");
  assert.deepEqual(Object.keys(endedButtons({ run: r, toolLabel: "x" })), []);
});

test("the runs list shows the facts, the help and the button for an ended agent run (a box run keeps its own words: AssessBox.test.tsx)", () => {
  const html = render(<AssessRunsList importAvailable onReport={noop} runs={[run()]} onStartAgain={noop} />);
  const t = text(html);
  assert.match(t, /The agent wrote nothing into the run folder \(ended when the terminal closed\), so there is nothing to read or check\./);
  assert.match(t, /The agent closed after 3 seconds/);
  assert.match(html, /data-testid="assess-run-ended"/);
  assert.match(html, /data-button="start_again"/);
  assert.doesNotMatch(t, /Open the run's terminal session/);
});
