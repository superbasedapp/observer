// Component tests of "Replay this finding" (security gap closure plan, lane A2),
// rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM). A click cannot be simulated here; what
// the click sends and how the hold reads are pinned in src/lib/secAssessReplay.test.ts
// and the Go end-to-end test of the route (TestSecurityAssessReplayE2E). These
// prove the components render what the model answer carries: the button only
// where a replay can be asked for, both answers or the reason, a record that
// does not check out shown with no answers, and nothing at all outside a
// finished penetration test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessReplayBlock, AssessReplayContext, ReplayLine, type AssessReplayContextValue } from "@/components/secassess/AssessReplay";
import { FindingBody } from "@/components/secassess/FindingEvidence";
import { fmtDateTime } from "@/lib/format";
import { clearanceRegExp, parseClearanceList } from "@/lib/secAssessBanned";
import { FIXTURE_PT } from "@/lib/secAssessModelFixture";
import { CLOSE_BUTTON_LABEL, CLOSE_NOTE, closesByFinding, REPLAY_BUTTON_LABEL, REPLAY_NOTE, replaysByFinding, type CloseState, type ReplayView } from "@/lib/secAssessReplay";
import type { PTFinding } from "@/lib/secAssessModel";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

function text(html: string): string {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

function repoFile(rel: string): string {
  for (const f of [path.resolve(process.cwd(), "..", rel), path.resolve(process.cwd(), rel)]) {
    try {
      readFileSync(f);
      return f;
    } catch {
      // try the next place
    }
  }
  throw new Error(`${rel} is not found`);
}

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(repoFile("internal/secassess/testdata/clearance_words.json"), "utf8")));
const PT_FINDINGS = FIXTURE_PT.record.result.pt!.findings as PTFinding[];

const WORDS_REPRODUCED =
  "Observer replayed this in a fresh box: the attack answered 200 and the control answered 404. The finding's indicator held on the attack and not on the control, so one replay reproduced it.";

/** A replay that was done, with both answers. */
function done(id: string, finding: string, over: Partial<ReplayView> = {}): ReplayView {
  return {
    id,
    finding,
    started_at: "2026-12-15T10:00:00Z",
    state: "replayed",
    mode: "overlay",
    words: WORDS_REPRODUCED,
    attack: { id: "A", role: "attack", method: "GET", path: "/notes?q=x", sent: true, status: 200, body_excerpt: "admin row" } as never,
    control: { id: "C", role: "control", method: "GET", path: "/notes?q=1", sent: true, status: 404, body_excerpt: "" } as never,
    verdict: { attack_held: true, control_held: false, reproduced: true },
    chain: { entries: 6, intact: true },
    ...over,
  };
}

function ctx(over: Partial<AssessReplayContextValue> = {}, replays: ReplayView[] = []): AssessReplayContextValue {
  return { runId: "00000000000000b2", enabled: true, byFinding: replaysByFinding(replays), state: { available: true }, closes: new Map(), anyRunning: false, reload: () => undefined, ...over };
}

function withReplays(value: AssessReplayContextValue, el: ReactElement): string {
  return render(<AssessReplayContext.Provider value={value}>{el}</AssessReplayContext.Provider>);
}

test("without a provider the block and the row's line render nothing", () => {
  assert.equal(render(<AssessReplayBlock finding="PT-01" />), "");
  assert.equal(render(<ReplayLine finding="PT-01" />), "");
  const f = PT_FINDINGS[0];
  assert.doesNotMatch(render(<FindingBody f={f} />), /assess-replay/);
});

test("outside a finished penetration test nothing renders even with replays", () => {
  const value = ctx({ enabled: false }, [done("rp1", "PT-01")]);
  assert.equal(withReplays(value, <AssessReplayBlock finding="PT-01" />), "");
  assert.equal(withReplays(value, <ReplayLine finding="PT-01" />), "");
});

test("a finding with no replay offers the button and the note, and says nothing was closed", () => {
  const html = withReplays(ctx(), <AssessReplayBlock finding="PT-01" />);
  assert.match(html, /data-testid="assess-replay-open"/);
  const t = text(html);
  assert.ok(t.includes(REPLAY_BUTTON_LABEL));
  assert.ok(t.includes(REPLAY_NOTE));
  assert.doesNotMatch(html, /assess-replay-list|assess-replay-unavailable|assess-replay-held/);
});

test("a replay that was done shows both answers and the server's sentence", () => {
  const html = withReplays(ctx({}, [done("rp1", "PT-01")]), <AssessReplayBlock finding="PT-01" />);
  const t = text(html);
  assert.ok(t.includes(WORDS_REPRODUCED));
  assert.ok(t.includes("The attack answered 200"));
  assert.ok(t.includes("The control answered 404"));
  assert.ok(t.includes("The finding's condition held on this answer."));
  assert.ok(t.includes("The finding's condition did not hold on this answer."));
  assert.ok(t.includes("GET /notes?q=x"));
  assert.ok(t.includes("checks out (6 lines"));
  assert.match(html, /data-state="replayed"/);
  // A replay of another finding is not listed here.
  assert.doesNotMatch(withReplays(ctx({}, [done("rp1", "PT-02")]), <AssessReplayBlock finding="PT-01" />), /assess-replay-entry/);
});

test("a replay that could not be done shows its reason and no answers", () => {
  const v = done("rp2", "PT-01", {
    state: "not_replayed",
    reason: "app_exited",
    words: "Not replayed. The app exited before it answered.",
    attack: undefined,
    control: undefined,
    verdict: undefined,
  });
  const html = withReplays(ctx({}, [v]), <AssessReplayBlock finding="PT-01" />);
  assert.ok(text(html).includes("Not replayed. The app exited before it answered."));
  assert.doesNotMatch(html, /assess-replay-answer/);
  assert.match(html, /data-state="not_replayed"/);
});

test("a record that does not check out says so and shows no answers", () => {
  const v = done("rp3", "PT-01", {
    state: "tampered",
    words: "This replay's record does not check out: a line was changed after Observer wrote it. Its result is not shown and it counts for nothing.",
    attack: undefined,
    control: undefined,
    verdict: undefined,
    chain: { entries: 6, intact: false, why: "a line was changed after Observer wrote it" },
  });
  const html = withReplays(ctx({}, [v]), <AssessReplayBlock finding="PT-01" />);
  const t = text(html);
  assert.ok(t.includes("does not check out"));
  assert.ok(t.includes("a line was changed after Observer wrote it"));
  assert.doesNotMatch(html, /assess-replay-answer/);
});

test("while a replay runs there is no button, for this finding or any other", () => {
  const running = done("rp4", "PT-01", { state: "running", attack: undefined, control: undefined, verdict: undefined, words: "Replaying this in a fresh box now." });
  const value = ctx({ anyRunning: true, state: { available: false, running: "rp4" } }, [running]);
  const mine = withReplays(value, <AssessReplayBlock finding="PT-01" />);
  assert.doesNotMatch(mine, /assess-replay-open/);
  assert.ok(text(mine).includes("Replaying this now"));
  const other = withReplays(value, <AssessReplayBlock finding="PT-02" />);
  assert.doesNotMatch(other, /assess-replay-open/);
  assert.match(other, /assess-replay-other-running/);
});

test("a replay that cannot be asked for says why, in the server's words, and offers no button", () => {
  const words = "A fresh box needs Linux or WSL2, and this machine is neither, so nothing was replayed.";
  const html = withReplays(ctx({ state: { available: false, code: "platform_unsupported", words } }), <AssessReplayBlock finding="PT-01" />);
  assert.doesNotMatch(html, /assess-replay-open/);
  assert.match(html, /data-code="platform_unsupported"/);
  assert.ok(text(html).includes(words));
});

test("the row's line shows the newest replay and the finding's body carries the block", () => {
  const list = [done("rp1", "PT-01", { state: "not_replayed", words: "Not replayed. x." }), done("rp2", "PT-01")];
  const value = ctx({}, list);
  const line = withReplays(value, <ReplayLine finding="PT-01" />);
  assert.ok(text(line).includes("Replay: the attack answered 200 and the control answered 404, reproduced by one replay."));
  assert.equal(withReplays(value, <ReplayLine finding="PT-77" />), "");
  const f: PTFinding = { ...PT_FINDINGS[0], id: "PT-01" };
  assert.match(withReplays(value, <FindingBody f={f} />), /data-testid="assess-replay"/);
});

test("nothing the replay block says reads as a clearance or uses a long dash", () => {
  const stories: ReplayView[][] = [
    [done("a", "PT-01")],
    [done("b", "PT-01", { state: "not_replayed", words: "Not replayed. The app did not answer in time.", attack: undefined, control: undefined, verdict: undefined })],
    [done("c", "PT-01", { state: "incomplete", words: "This replay did not finish: it was stopped part way, so it says nothing about the finding.", attack: undefined, control: undefined, verdict: undefined })],
  ];
  for (const list of stories) {
    const t = text(withReplays(ctx({}, list), <AssessReplayBlock finding="PT-01" />));
    assert.doesNotMatch(t, BANNED, t);
    assert.ok(!t.includes("—"));
    // The replay's own sentence may quote the app; every other sentence is Observer's.
  }
});

const CLOSE_MISSING = "The control request did not answer the way it did when the finding was logged, so the attack failing may only mean the app is broken.";

function closeCtx(c: CloseState, replays: ReplayView[] = [done("rp1", "PT-01", { verdict: { attack_held: false, control_held: false, reproduced: false } })]): AssessReplayContextValue {
  return ctx({ closes: closesByFinding([c]) }, replays);
}

test("the close button is offered only when the server offers it, and says one replay, never that the flaw is gone", () => {
  const html = withReplays(closeCtx({ finding: "PT-01", offered: true, replay: "rp1", replay_at: "2026-12-15T10:00:00Z", status: "open" }), <AssessReplayBlock finding="PT-01" />);
  assert.match(html, /data-testid="assess-close-open"/);
  const t = text(html);
  assert.ok(t.includes(CLOSE_BUTTON_LABEL));
  assert.ok(t.includes(CLOSE_NOTE));
  assert.doesNotMatch(t, /\bfixed\b|\bverified\b|\bconfirmed\b/i);
  assert.doesNotMatch(t, BANNED, t);
  assert.ok(!t.includes("—"));
});

test("a missing condition shows the server's sentence and no button", () => {
  const html = withReplays(closeCtx({ finding: "PT-01", offered: false, code: "control_fails", words: CLOSE_MISSING, status: "open" }), <AssessReplayBlock finding="PT-01" />);
  assert.doesNotMatch(html, /assess-close-open/);
  assert.match(html, /data-testid="assess-close-missing"[^>]*data-code="control_fails"/);
  assert.ok(text(html).includes(CLOSE_MISSING));
});

test("a closed finding and one that came back say so in the server's sentence, with no button for the closed one", () => {
  const closedWords = "Closed as not reproduced by one replay (replay rp1 of run r1, started 2026-12-15T10:00:00Z). That says the attack did not work once, in one fresh copy of the app. It is one replay's reading, not a statement that the flaw is gone.";
  const closed = withReplays(
    closeCtx({ finding: "PT-01", offered: false, code: "not_open", words: "x", status: "not_reproduced", closed: { replay: "rp1", run: "r1", replay_at: "2026-12-15T10:00:00Z" }, notice: closedWords }),
    <AssessReplayBlock finding="PT-01" />,
  );
  assert.doesNotMatch(closed, /assess-close-open/);
  // The screen writes the time the way the rest of the page does (fmtDateTime); the server's sentence keeps the stored value.
  const shown = (words: string) => words.replace("2026-12-15T10:00:00Z", fmtDateTime("2026-12-15T10:00:00Z"));
  assert.ok(text(closed).includes(shown(closedWords)));
  const backWords = "Came back after a replay closed it (replay rp1 of run r1, started 2026-12-15T10:00:00Z): a later test found it again, so it is open again.";
  const back = closeCtx({ finding: "PT-01", offered: false, code: "attack_still_works", words: "x", status: "open", came_back: { replay: "rp1", run: "r1", replay_at: "2026-12-15T10:00:00Z" }, notice: backWords });
  const html = withReplays(back, <AssessReplayBlock finding="PT-01" />);
  assert.ok(text(html).includes(shown(backWords)));
  // The row's line carries the same sentence.
  assert.ok(text(withReplays(back, <ReplayLine finding="PT-01" />)).includes(shown(backWords)));
  for (const t of [text(closed), text(html)]) {
    assert.doesNotMatch(t, /\bfixed\b|\bverified\b|\bconfirmed\b/i);
  }
});

test("a close or a reopen from a sender Observer could not place shows the line that says so", () => {
  const unplaced = "Closed as not reproduced by one replay (replay rp1 of run r1, started 2026-12-15T10:00:00Z), from the dashboard; Observer could not tell which program sent it. That says the attack did not work once, in one fresh copy of the app. It is one replay's reading, not a statement that the flaw is gone.";
  const closed = closeCtx({
    finding: "PT-01", offered: false, code: "not_open", words: "x", status: "not_reproduced",
    closed: { replay: "rp1", run: "r1", replay_at: "2026-12-15T10:00:00Z", by: "unknown", by_words: "from the dashboard; Observer could not tell which program sent it" }, notice: unplaced,
  });
  assert.ok(text(withReplays(closed, <AssessReplayBlock finding="PT-01" />)).includes("Observer could not tell which program sent it"));
  assert.ok(text(withReplays(closed, <ReplayLine finding="PT-01" />)).includes("Observer could not tell which program sent it"));
  const reopenedWords = "Reopened from the dashboard. A replay had closed it as not reproduced; it is open again.";
  const reopened = closeCtx({
    finding: "PT-01", offered: false, code: "replay_stale", words: "x", status: "open",
    reopened: { replay: "rp1", run: "r1", replay_at: "2026-12-15T10:00:00Z", by: "human_dashboard", by_words: "from the dashboard" }, notice: reopenedWords,
  });
  assert.ok(text(withReplays(reopened, <AssessReplayBlock finding="PT-01" />)).includes(reopenedWords));
  assert.ok(text(withReplays(reopened, <ReplayLine finding="PT-01" />)).includes(reopenedWords));
});
