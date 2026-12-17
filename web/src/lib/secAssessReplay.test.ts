import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ASSESS_REPLAY_PATH } from "./secAssess.ts";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import {
  CLOSE_BUSY_WORDS,
  CLOSE_BUTTON_LABEL,
  CLOSE_NOTE,
  closeNoticeLine,
  closeShown,
  REPLAY_BUTTON_LABEL,
  REPLAY_HELD_WORDS,
  REPLAY_NOTE,
  REPLAY_RUNNING_WORDS,
  REPLAY_STATE_LABEL,
  replayAnswerLine,
  replayAnyRunning,
  replayHeld,
  replayOffered,
  replayReadingTone,
  replayRunningFor,
  replayShortLine,
  replaysByFinding,
  shortRunId,
  type CloseState,
  type ReplayAvailability,
  type ReplayView,
} from "./secAssessReplay.ts";

// The pure part of "Replay this finding" (lane A2): the words around the button
// and the small functions the finding's row and its body read the model
// answer's replays with. One row per rule; no sentence may read as a clearance
// (the shared list of internal/secassess/testdata/clearance_words.json).

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));

/** A replay with the fields a case needs. */
function replay(id: string, finding: string, over: Partial<ReplayView> = {}): ReplayView {
  return { id, finding, state: "replayed", words: "w", chain: { entries: 5, intact: true }, ...over };
}

const ANSWERED = { sent: true, status: 200, error: "", refused: "" };

test("the route is the one the server mounts", () => {
  assert.equal(ASSESS_REPLAY_PATH, "/api/security/assessments/replay");
});

test("the held answer is only the one the route's hold sends", () => {
  const rows: [unknown, boolean][] = [
    [{ code: "confirm_required", card: {} }, true],
    [{ code: "something_else" }, false],
    [{ replay: "rp0123456789", state: "running" }, false],
    [null, false],
    ["confirm_required", false],
    [undefined, false],
  ];
  for (const [answer, want] of rows) assert.equal(replayHeld(answer), want, JSON.stringify(answer));
});

test("replays are grouped by finding, newest first", () => {
  const list = [replay("rp1", "PT-01"), replay("rp2", "PT-02"), replay("rp3", "PT-01"), replay("rp4", "")];
  const by = replaysByFinding(list);
  assert.deepEqual([...by.keys()], ["PT-01", "PT-02"]);
  assert.deepEqual(by.get("PT-01")?.map((r) => r.id), ["rp3", "rp1"]);
  assert.equal(replaysByFinding(undefined).size, 0);
  assert.equal(replaysByFinding(null).size, 0);
});

test("running is read from the replays and from the id the state names", () => {
  const running = replay("rp9", "PT-01", { state: "running" });
  const done = replay("rp8", "PT-02");
  assert.equal(replayRunningFor([running], undefined), true);
  assert.equal(replayRunningFor([done], { available: false, running: "rp8" }), true);
  assert.equal(replayRunningFor([done], { available: true }), false);
  assert.equal(replayAnyRunning([done, running], undefined), true);
  assert.equal(replayAnyRunning([done], { available: false, running: "rp7" }), true);
  assert.equal(replayAnyRunning([done], { available: true }), false);
  assert.equal(replayAnyRunning(undefined, undefined), false);
});

test("the button is offered only when a replay can be asked for and none runs", () => {
  const rows: [ReplayAvailability | undefined, boolean, boolean][] = [
    [{ available: true }, false, true],
    [{ available: true }, true, false],
    [{ available: false, code: "platform_unsupported", words: "w" }, false, false],
    [undefined, false, false],
  ];
  for (const [state, running, want] of rows) assert.equal(replayOffered(state, running), want, JSON.stringify([state, running]));
});

test("what a request got is a few plain words", () => {
  const rows: [Parameters<typeof replayAnswerLine>[0], string][] = [
    [ANSWERED, "the attack answered 200"],
    [{ ...ANSWERED, status: 404 }, "the attack answered 404"],
    [{ ...ANSWERED, status: 0 }, "the attack got no answer"],
    [{ ...ANSWERED, sent: false }, "the attack: not sent"],
    [{ ...ANSWERED, refused: "host_not_allowed" }, "the attack: not sent"],
    [undefined, "the attack: no answer was kept"],
  ];
  for (const [rec, want] of rows) assert.equal(replayAnswerLine(rec, "the attack"), want);
});

test("a reproduction draws attention, a broken record warns, and nothing is ever green", () => {
  const rows: [Parameters<typeof replayReadingTone>[0], string][] = [
    [{ state: "replayed", verdict: { attack_held: true, control_held: false, reproduced: true } }, "danger"],
    [{ state: "replayed", verdict: { attack_held: false, control_held: false, reproduced: false } }, "neutral"],
    [{ state: "not_replayed" }, "neutral"],
    [{ state: "running" }, "neutral"],
    [{ state: "incomplete" }, "warn"],
    [{ state: "tampered" }, "warn"],
  ];
  for (const [v, want] of rows) assert.equal(replayReadingTone(v), want, v.state);
});

test("the row's line says the newest replay in one sentence", () => {
  const verdict = { attack_held: true, control_held: false, reproduced: true };
  const rows: [ReplayView[] | undefined, string][] = [
    [undefined, ""],
    [[], ""],
    [[replay("a", "PT-01", { state: "running" })], REPLAY_RUNNING_WORDS],
    [[replay("a", "PT-01", { attack: { id: "A", status: 200, sent: true } as never, control: { id: "C", status: 404, sent: true } as never, verdict })], "Replay: the attack answered 200 and the control answered 404, reproduced by one replay."],
    [[replay("a", "PT-01", { attack: { id: "A", status: 403, sent: true } as never, control: { id: "C", status: 404, sent: true } as never, verdict: { attack_held: false, control_held: false, reproduced: false } })], "Replay: the attack answered 403 and the control answered 404."],
    [[replay("a", "PT-01", { state: "not_replayed" })], "Replay: not replayed."],
    [[replay("a", "PT-01", { state: "incomplete" })], "Replay: did not finish."],
    [[replay("a", "PT-01", { state: "tampered" })], "Replay: the record does not check out."],
  ];
  for (const [list, want] of rows) assert.equal(replayShortLine(list), want);
});

test("no sentence of the replay words reads as a clearance, and none uses a long dash", () => {
  const sentences = [
    REPLAY_BUTTON_LABEL,
    REPLAY_NOTE,
    REPLAY_HELD_WORDS,
    REPLAY_RUNNING_WORDS,
    ...Object.values(REPLAY_STATE_LABEL),
    replayShortLine([replay("a", "PT-01", { state: "running" })]),
    replayShortLine([replay("a", "PT-01", { state: "not_replayed" })]),
    replayShortLine([replay("a", "PT-01", { state: "incomplete" })]),
    replayShortLine([replay("a", "PT-01", { state: "tampered" })]),
    replayAnswerLine(ANSWERED, "the attack"),
    replayAnswerLine(undefined, "the control"),
  ];
  for (const s of sentences) {
    assert.doesNotMatch(s, BANNED, s);
    assert.ok(!s.includes("—"), s);
  }
  // A held replay says it waits for a person, and a replay says it changes no finding itself (lane A6: a person's click closes one).
  assert.match(REPLAY_HELD_WORDS, /confirm/);
  assert.match(REPLAY_NOTE, /changes no finding/);
  // The close button's words never claim the flaw is fixed or checked, and the sentences read as one replay's reading.
  for (const s of [CLOSE_BUTTON_LABEL, CLOSE_NOTE, CLOSE_BUSY_WORDS]) {
    assert.doesNotMatch(s, BANNED, s);
    assert.doesNotMatch(s, /\bfixed\b|\bverified\b|\bconfirmed\b/i, s);
    assert.ok(!s.includes("—"), s);
  }
});

test("the close block's sentences show a run as History does and a time as the page does, and change nothing stored", () => {
  const fmt = (iso: string) => `<${iso.slice(0, 10)} shown>`;
  assert.equal(shortRunId("2ebb7b0bfb0d4cc0"), "2ebb7b0b…");
  assert.equal(shortRunId("run-2"), "run-2");
  const id = "2ebb7b0bfb0d4cc0";
  const at = "2026-12-16T03:24:28Z";
  const cameBack = { finding: "F-1", offered: false, came_back: { newer: id, newer_at: at, run: "0123456789abcdef" }, notice: `Came back after a newer test closed it (run ${id}, ended ${at}): a later test found it again, so it is open again.` } as CloseState;
  assert.equal(closeNoticeLine(cameBack, fmt), "Came back after a newer test closed it (run 2ebb7b0b…, ended <2026-12-16 shown>): a later test found it again, so it is open again.");
  assert.equal(cameBack.came_back?.newer, id);
  assert.ok(cameBack.notice?.includes(at));
  const closed = { finding: "F-1", offered: false, closed: { replay: "rp-0123456789", replay_at: at, run: "0123456789abcdef" }, notice: `Closed as not reproduced by one replay (replay rp-0123456789 of run 0123456789abcdef, started ${at}). That says the attack did not work once.` } as CloseState;
  assert.equal(closeNoticeLine(closed, fmt), "Closed as not reproduced by one replay (replay rp-01234… of run 01234567…, started <2026-12-16 shown>). That says the attack did not work once.");
  const rerun = { finding: "F-1", offered: false, closed: { newer: id, newer_at: at, run: "0123456789abcdef" }, notice: `Closed as not reproduced by a newer test (run ${id} of the same file and address, ended ${at}), from the dashboard.` } as CloseState;
  assert.equal(closeNoticeLine(rerun, fmt), "Closed as not reproduced by a newer test (run 2ebb7b0b… of the same file and address, ended <2026-12-16 shown>), from the dashboard.");
  // A reopen names no run or time; a sentence of a finding that has no close state reads as "".
  const reopened = { finding: "F-1", offered: false, reopened: { run: "0123456789abcdef" }, notice: "Reopened. A newer test had closed it as not reproduced; it is open again." } as CloseState;
  assert.equal(closeNoticeLine(reopened, fmt), reopened.notice);
  assert.equal(closeNoticeLine({ finding: "F-1", offered: false, notice: "x" } as CloseState, fmt), "");
  assert.equal(closeNoticeLine(undefined, fmt), "");
  // A refusal that names the newer test's run reads the same way.
  assert.equal(closeShown(`The newer test (run ${id}) found this again, so it is still there.`, [id], [], fmt), "The newer test (run 2ebb7b0b…) found this again, so it is still there.");
});
