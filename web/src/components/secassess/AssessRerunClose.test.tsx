// Component tests of "Close from a newer test", the close block of a finding of a
// run Observer made itself (the API access test): there is nothing to replay, so
// the block offers the close from a newer run of the test, or says which
// condition is missing with the button that runs the test again. Rendered with
// react-dom/server under node's test runner (no DOM); what a click sends is the
// same route and confirm token a person uses today (pinned in the Go end-to-end
// tests).

import { test } from "node:test";
import assert from "node:assert/strict";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessReplayBlock, AssessReplayContext, ReplayLine, type AssessReplayContextValue } from "@/components/secassess/AssessReplay";
import { fmtDateTime } from "@/lib/format";
import { CLOSE_WORDS, closesByFinding, type CloseState } from "@/lib/secAssessReplay";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

function text(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/\s+/g, " ");
}

function ctx(close: CloseState, over: Partial<AssessReplayContextValue> = {}): AssessReplayContextValue {
  return { runId: "00000000000000c1", enabled: true, byFinding: new Map(), closes: closesByFinding([close]), anyRunning: false, maker: "observer", reload: () => undefined, onRunAgain: () => undefined, ...over };
}

const BASE: CloseState = { finding: "bola-1", offered: false, status: "open", basis: "rerun" };

test("a run Observer made itself shows no replay, only the close from a newer test", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ ...BASE, offered: true, newer: "run-2", newer_at: "2026-12-16T09:00:00Z" })}>
      <AssessReplayBlock finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  const t = text(html);
  assert.doesNotMatch(t, /Replay this finding|Replays?\b/);
  assert.match(t, new RegExp(CLOSE_WORDS.observer.heading));
  assert.match(html, /data-testid="assess-close-open"/);
  assert.match(t, new RegExp(CLOSE_WORDS.observer.button));
  assert.doesNotMatch(t, /\b(fixed|verified|confirmed)\b/i);
  assert.doesNotMatch(t, /agent/i);
});

test("a refusal says which condition is missing and offers to run the test again", () => {
  for (const [code, words] of [
    ["rerun_no_newer_run", "No newer API access test of the same file and address has finished since this finding was last seen."],
    ["rerun_not_checked", "The newer test (run run-2) could not make this check, so it says nothing about the finding. Add account b."],
    ["rerun_skipped", "The newer test (run run-2) skipped this call, so it says nothing about the finding."],
    ["rerun_not_applicable", "The newer test (run run-2) says this check does not apply to the operation."],
    ["rerun_check_missing", "The newer test (run run-2) has no row for this operation and check."],
    ["rerun_found", "The newer test (run run-2) found this again, so it is still there."],
  ] as const) {
    const html = render(
      <AssessReplayContext.Provider value={ctx({ ...BASE, code, words })}>
        <AssessReplayBlock finding="bola-1" />
      </AssessReplayContext.Provider>,
    );
    assert.doesNotMatch(html, /data-testid="assess-close-open"/, code);
    assert.match(html, new RegExp(`data-fix="close_${code}"`), code);
    assert.match(html, /data-button="run_again"/, code);
    assert.match(text(html), /Run the test again/, code);
    assert.ok(text(html).includes(words), code);
  }
});

test("without a run-again handler the refusal still speaks but draws no button", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ ...BASE, code: "rerun_no_newer_run", words: "No newer test." }, { onRunAgain: undefined })}>
      <AssessReplayBlock finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-fix="close_rerun_no_newer_run"/);
  assert.doesNotMatch(html, /data-button="run_again"/);
});

test("a not tracked finding offers the import", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ ...BASE, code: "not_tracked", words: "This finding is not tracked in findings, so it cannot be closed here." })}>
      <AssessReplayBlock finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-button="import"/);
});

test("a finding a newer test closed offers the undo and says it is one run's reading", () => {
  const notice = "Closed as not reproduced by a newer test (run run-2 of the same file and address, ended 2026-12-16T09:00:00Z), from the dashboard. That says the checks of that run did not find it. It is one run's reading, not a statement that the flaw is gone.";
  const close: CloseState = { ...BASE, status: "not_reproduced", closed: { newer: "run-2", newer_at: "2026-12-16T09:00:00Z", run: "run-1" }, notice };
  const html = render(
    <AssessReplayContext.Provider value={ctx(close)}>
      <AssessReplayBlock finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-fix="ui_closed_by_rerun"/);
  assert.match(html, /data-button="reopen"/);
  assert.ok(text(html).includes(notice.replace("2026-12-16T09:00:00Z", fmtDateTime("2026-12-16T09:00:00Z"))));
  assert.ok(!text(html).includes("2026-12-16T09:00:00Z"));
  const line = render(
    <AssessReplayContext.Provider value={ctx(close)}>
      <ReplayLine finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  assert.match(line, /assess-close-notice-line/);
});

test("a finding that came back after a newer test closed it says so", () => {
  const id = "2ebb7b0bfb0d4cc0";
  const at = "2026-12-16T03:24:28Z";
  const notice = `Came back after a newer test closed it (run ${id}, ended ${at}): a later test found it again, so it is open again.`;
  const html = render(
    <AssessReplayContext.Provider value={ctx({ ...BASE, status: "open", came_back: { newer: id, newer_at: at, run: "run-1" }, notice, code: "rerun_no_newer_run", words: "No newer test." })}>
      <AssessReplayBlock finding="bola-1" />
    </AssessReplayContext.Provider>,
  );
  // The screen writes the run as the History does and the time as the rest of the page does; the stored values and the server's sentence are not changed.
  assert.ok(text(html).includes(`Came back after a newer test closed it (run 2ebb7b0b…, ended ${fmtDateTime(at)}): a later test found it again, so it is open again.`));
  assert.ok(!text(html).includes(id) && !text(html).includes(at));
});

test("an agent's run keeps its replay block and its close words", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ finding: "PT-01", offered: false, status: "open", code: "no_replay", words: "This finding has not been replayed." }, { maker: "agent", state: { available: true }, onRunAgain: undefined })}>
      <AssessReplayBlock finding="PT-01" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-testid="assess-replay-open"/);
  assert.equal(CLOSE_WORDS.agent.button, "Not reproduced by one replay");
});
