import { createContext, useContext, useState } from "react";
import { CircleSlash, RotateCcw } from "lucide-react";
import { Button, InfoDisclosure, Pill } from "@/components/primitives";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { apiCache } from "@/lib/useApi";
import { ASSESS_CLOSE_PATH, ASSESS_IMPORT_PATH, ASSESS_LIST_PATH, ASSESS_REOPEN_PATH, ASSESS_REPLAY_PATH, ASSESS_VALIDATE_PATH, assessRefusalCode, assessRefusalWords } from "@/lib/secAssess";
import { importAnswerOf, importRefusalOf, type ImportResult } from "@/lib/secAssessImportAsk";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import type { Maker } from "@/lib/secAssessMaker";
import type { ProbeRecord } from "@/lib/secAssessModel";
import {
  CLOSE_WORDS,
  closeNoticeLine,
  closeShown,
  REPLAY_BUTTON_LABEL,
  REPLAY_HELD_WORDS,
  REPLAY_NOTE,
  REPLAY_RUNNING_WORDS,
  REPLAY_STATE_LABEL,
  replayAnswerLine,
  replayHeld,
  replayOffered,
  replayReadingTone,
  replayRunningFor,
  replayShortLine,
  type CloseState,
  type ReplayAvailability,
  type ReplayView,
} from "@/lib/secAssessReplay";
import { AssessImportResult } from "./AssessImportResult";
import { AssessImportSwitchNotes, useAssessImportSwitch } from "./AssessImportSwitch";
import { AssessReasonFix, type FixButtons } from "./AssessReasonFix";
import { SubHeading } from "./modelParts";

// AssessReplay is "Replay this finding" on a finding of a finished penetration
// test (security gap closure plan, lane A2). A person clicks, Observer starts a
// fresh copy of the app in a box with no network, sends the finding's stored
// attack and control requests itself and keeps a hash-chained record; no agent
// runs. The finding then shows both answers and whether its indicator held, or
// the plain reason it could not be replayed, in the words the server wrote. A
// replay is one more observation and a replay that reproduced nothing is not a
// clearance; a person who has read the two answers can close the finding's row
// with "Not reproduced by one replay" (lane A6), offered only when the server
// says every condition holds and otherwise saying which one is missing. The
// rows do not know the run or
// the replays, so the model view provides them once through AssessReplayContext
// (the way AssessFixContext and AssessRetestContext provide theirs); without a
// provider every part renders nothing.

/** AssessReplayContextValue is what the model view tells every finding: the run, the replays by finding (newest first), whether one can be asked for, and how to read the answer again. */
export type AssessReplayContextValue = {
  runId: string;
  /** False outside a finished penetration test: nothing renders. */
  enabled: boolean;
  byFinding: ReadonlyMap<string, ReplayView[]>;
  state?: ReplayAvailability;
  /** The close state of each finding (lane A6). */
  closes: ReadonlyMap<string, CloseState>;
  /** Some replay of the run is running now: one runs at a time. */
  anyRunning: boolean;
  /** Who made the run. A run Observer made itself has nothing to replay: its findings close from a newer run of the test, and the block says so. Absent reads as an agent's. */
  maker?: Maker;
  /** Opens the plan of the test again with the run's inputs filled in (the way on from a refusal to close from a newer test). Absent: no such button. */
  onRunAgain?: () => void;
  /** Reads the model answer again (the replays come with it). */
  reload: () => void;
};

const NO_REPLAYS: ReadonlyMap<string, ReplayView[]> = new Map();
const NO_CLOSES: ReadonlyMap<string, CloseState> = new Map();

/** AssessReplayContext carries the replays of the run on screen. Its default offers nothing. */
export const AssessReplayContext = createContext<AssessReplayContextValue>({ runId: "", enabled: false, byFinding: NO_REPLAYS, closes: NO_CLOSES, anyRunning: false, reload: () => undefined });

/** replayAskWords is the words of a refused ask: the server's own sentence in the reasons table's words (apiReason reads the sentence out of the answer's body). */
function replayAskWords(e: unknown): string {
  return apiReason(e);
}

/** The reasons-table code a refused ask carries, as the key of its row in the table of fixes ("" when it has none or no row). */
function askFixKey(family: "replay" | "close", e: unknown): string {
  const code = assessRefusalCode(e);
  if (code === "") return "";
  const key = fixKeyOf(family, code);
  return fixRowOf(key) ? key : "";
}

/** useReplayAsk is the one way a replay of a finding is asked for: the button of the replay block and the "Replay again" of a reason both use it. */
function useReplayAsk(finding: string) {
  const ctx = useContext(AssessReplayContext);
  const [busy, setBusy] = useState(false);
  const [held, setHeld] = useState(false);
  const [err, setErr] = useState("");
  const [errFix, setErrFix] = useState("");
  async function ask() {
    setBusy(true);
    setErr("");
    setErrFix("");
    setHeld(false);
    try {
      const answer = await fetchJSON<unknown>(ASSESS_REPLAY_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ run: ctx.runId, finding }),
      });
      // A replay an agent asked for is held until a person confirms it; nothing was started.
      if (replayHeld(answer)) setHeld(true);
      else ctx.reload();
    } catch (e) {
      setErr(replayAskWords(e));
      setErrFix(askFixKey("replay", e));
    } finally {
      setBusy(false);
    }
  }
  return { busy, held, err, errFix, ask };
}

/** ReplayLine is the compact line a finding's row carries under its title: the newest replay in one sentence. Renders nothing for a finding with no replay. */
export function ReplayLine({ finding }: { finding: string }) {
  const ctx = useContext(AssessReplayContext);
  if (!ctx.enabled) return null;
  const list = ctx.byFinding.get(finding);
  const text = replayShortLine(list);
  const notice = closeNoticeLine(ctx.closes.get(finding), fmtDateTime);
  if ((!list || text === "") && notice === "") return null;
  const newest = list?.[0];
  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px]" data-testid="assess-replay-line" data-finding-id={finding}>
      {newest && text !== "" && (
        <>
          <Pill variant={replayReadingTone(newest)} case="none">
            {REPLAY_STATE_LABEL[newest.state]}
          </Pill>
          <span className="min-w-0 break-words text-fg-3">{text}</span>
        </>
      )}
      {notice !== "" && (
        <span className="min-w-0 break-words text-fg-2" data-testid="assess-close-notice-line">
          {notice}
        </span>
      )}
    </div>
  );
}

/** One of the two requests of a replay: what was sent, what it got, and whether the finding's condition held for it. */
function ReplayAnswer({ label, rec, held }: { label: string; rec: ProbeRecord | undefined; held: boolean | undefined }) {
  return (
    <div className="min-w-0 space-y-0.5 rounded-2 border border-line-2 bg-bg-1 p-1.5" data-testid="assess-replay-answer" data-role={label.toLowerCase()}>
      <div className="text-[11.5px] font-medium text-fg-1">{replayAnswerLine(rec, `The ${label.toLowerCase()}`)}</div>
      {rec && (
        <div className="break-all font-mono text-[11px] text-fg-3">
          {rec.method} {rec.path}
        </div>
      )}
      {held !== undefined && <div className="text-[11px] text-fg-3">{held ? "The finding's condition held on this answer." : "The finding's condition did not hold on this answer."}</div>}
      {rec?.body_excerpt && (
        <InfoDisclosure summary="Response excerpt">
          <pre className="m-0 max-h-32 overflow-auto whitespace-pre-wrap break-all text-[11px] text-fg-2">{rec.body_excerpt}</pre>
        </InfoDisclosure>
      )}
    </div>
  );
}

/** ReplayEntry is one replay in full: its state, when it ran, the server's sentence, both answers and what the record's hash chain says. */
function ReplayEntry({ v, buttons }: { v: ReplayView; buttons: FixButtons }) {
  return (
    <li className="min-w-0 space-y-1 rounded-2 border border-line-2 bg-bg-2 p-2" data-testid="assess-replay-entry" data-state={v.state}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <Pill variant={replayReadingTone(v)} case="none">
          {REPLAY_STATE_LABEL[v.state]}
        </Pill>
        {v.started_at && <span className="text-[11px] text-fg-3">{fmtDateTime(v.started_at)}</span>}
        {v.mode && <span className="text-[11px] text-fg-3">{v.mode === "overlay" ? "Project laid under a temporary layer" : "Project copied"}</span>}
      </div>
      <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-replay-words">
        {v.state === "running" ? REPLAY_RUNNING_WORDS : v.words}
      </p>
      {v.reason && (v.state === "not_replayed" || v.state === "incomplete") && <AssessReasonFix fix={fixKeyOf("replay", v.reason)} buttons={buttons} />}
      {v.state === "replayed" && (
        <div className="grid gap-1.5 sm:grid-cols-2">
          <ReplayAnswer label="Attack" rec={v.attack} held={v.verdict?.attack_held} />
          <ReplayAnswer label="Control" rec={v.control} held={v.verdict?.control_held} />
        </div>
      )}
      {v.state !== "running" && (
        <p className="m-0 text-[11px] text-fg-3" data-testid="assess-replay-chain">
          {v.chain.intact ? `The record of this replay checks out (${v.chain.entries} lines, each tied to the one before).` : `The record of this replay does not check out${v.chain.why ? `: ${v.chain.why}` : ""}.`}
        </p>
      )}
    </li>
  );
}

/** AssessCloseBlock is "Not reproduced by one replay" on a finding that has been replayed (or "Not reproduced by a newer test" on a finding of a run Observer made itself): the button when the server offers it, else the one condition that is missing in the server's words, plus how the finding's row stands (closed, or came back after it). It never says the flaw is gone. */
function AssessCloseBlock({ finding }: { finding: string }) {
  const ctx = useContext(AssessReplayContext);
  const words = CLOSE_WORDS[ctx.maker ?? "agent"];
  const rerun = ctx.maker === "observer";
  const again = useReplayAsk(finding);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [errFix, setErrFix] = useState("");
  // What the last press of "Import this run's findings" came to. The route answers 200 for every outcome it can reach, so the answer is read, not just its status.
  const [imported, setImported] = useState<ImportResult | null>(null);
  // The person turned the SARIF import on from here: an answer that still says it is off then reads as needing a restart.
  const [turnedOn, setTurnedOn] = useState(false);
  // "Turn on SARIF import" is the same switch and dialog the run list's note uses. Once it is applied, the import the person asked for runs at once.
  const importSwitch = useAssessImportSwitch(() => {
    apiCache.invalidate(ASSESS_LIST_PATH);
    setTurnedOn(true);
    void runImport(true);
  });
  const close = ctx.closes.get(finding);
  if (!close) return null;

  // Each action is a person's click through the same confirm-token route a person uses today.
  async function post(path: string, body: Record<string, unknown>, family: "close" = "close") {
    setBusy(true);
    setErr("");
    setErrFix("");
    try {
      await fetchJSON<unknown>(path, undefined, { method: "POST", headers: await localConfirmHeaders(), body: JSON.stringify(body) });
      setImported(null);
      ctx.reload();
    } catch (e) {
      setErr(replayAskWords(e));
      setErrFix(askFixKey(family, e));
    } finally {
      setBusy(false);
    }
  }
  // Import the run's findings and say what came of it: every outcome that did not import shows its sentence beside the row that moves it on, and one that did reads the model again so this section refreshes by itself.
  async function runImport(afterTurnOn = false) {
    setBusy(true);
    setErr("");
    setErrFix("");
    setImported(null);
    try {
      const answer = await fetchJSON<unknown>(ASSESS_IMPORT_PATH, undefined, { method: "POST", headers: await localConfirmHeaders(), body: JSON.stringify({ run: ctx.runId }) });
      const result = importAnswerOf(answer, { afterTurnOn: afterTurnOn || turnedOn });
      setImported(result);
      apiCache.invalidate(ASSESS_LIST_PATH);
      if (result.done) ctx.reload();
    } catch (e) {
      setImported(importRefusalOf(e, assessRefusalWords(e) ?? apiReason(e)));
    } finally {
      setBusy(false);
    }
  }
  // Check the run's model again (what the run list's Validate does); once it is checked the import is offered again from the row.
  async function checkModel() {
    setBusy(true);
    setErr("");
    setErrFix("");
    try {
      await fetchJSON<unknown>(ASSESS_VALIDATE_PATH, undefined, { method: "POST", headers: await localConfirmHeaders(), body: JSON.stringify({ run: ctx.runId }) });
      setImported(null);
      apiCache.invalidate(ASSESS_LIST_PATH);
      ctx.reload();
    } catch (e) {
      setErr(assessRefusalWords(e) ?? apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  const ask = () => post(ASSESS_CLOSE_PATH, { run: ctx.runId, finding });
  const buttons: FixButtons = {
    recheck: { run: ctx.reload },
    replay: { run: () => void again.ask(), busy: again.busy, label: "Replay again" },
    import: { run: () => void runImport(), busy, ...(imported ? { label: "Import again" } : {}) },
    turn_on_import: { run: importSwitch.start, busy: importSwitch.flow.busy },
    check_model: { run: () => void checkModel(), busy },
    reopen: { run: () => void post(ASSESS_REOPEN_PATH, { run: ctx.runId, finding }), busy, label: "Reopen the finding" },
    ...(ctx.onRunAgain ? { run_again: { run: ctx.onRunAgain } } : {}),
  };

  const done = !!close.closed || !!close.came_back || !!close.reopened;
  const notice = closeNoticeLine(close, fmtDateTime);
  return (
    <div className="space-y-1.5" data-testid="assess-close" data-finding-id={finding} data-offered={close.offered ? "true" : "false"} data-code={close.code ?? ""}>
      <SubHeading>{words.heading}</SubHeading>
      {close.offered && !busy && (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" iconLeft={CircleSlash} data-testid="assess-close-open" onClick={() => void ask()}>
            {words.button}
          </Button>
        </div>
      )}
      {busy && <span className="text-[11.5px] text-fg-3">{words.busy}</span>}
      {close.offered && <p className="m-0 text-[11.5px] text-fg-3">{words.note}</p>}
      {done && notice !== "" && (
        <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-close-notice">
          {notice}
        </p>
      )}
      {close.closed && <AssessReasonFix fix={rerun ? "ui_closed_by_rerun" : "ui_closed_by_replay"} buttons={buttons} />}
      {!close.offered && !close.closed && close.words && (
        <>
          <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-close-missing" data-code={close.code}>
            {closeShown(close.words, [close.newer, close.replay], [], fmtDateTime)}
          </p>
          {/* After an import the answer's own row says what to do next, so the plain "import it" row is not said a second time. */}
          {close.code && !(imported && close.code === "not_tracked") && <AssessReasonFix fix={fixKeyOf("close", close.code)} buttons={buttons} />}
        </>
      )}
      {imported && <AssessImportResult result={imported} stillNotTracked={close.code === "not_tracked"} buttons={buttons} />}
      <AssessImportSwitchNotes flow={importSwitch.flow} />
      {err && (
        <>
          <p role="alert" className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-close-error">
            {err}
          </p>
          {errFix && <AssessReasonFix fix={errFix} buttons={buttons} />}
        </>
      )}
      {again.err && (
        <>
          <p role="alert" className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-close-replay-error">
            {again.err}
          </p>
          {again.errFix && <AssessReasonFix fix={again.errFix} buttons={buttons} />}
        </>
      )}
      {again.held && (
        <p role="status" className="m-0 text-[11.5px] text-fg-2" data-testid="assess-close-replay-held">
          {REPLAY_HELD_WORDS}
        </p>
      )}
    </div>
  );
}

/** AssessReplayBlock is the part of an open finding that offers "Replay this finding" and lists what its replays found. It renders nothing outside a finished penetration test. */
export function AssessReplayBlock({ finding }: { finding: string }) {
  const ctx = useContext(AssessReplayContext);
  const { busy, held, err, errFix, ask } = useReplayAsk(finding);
  if (!ctx.enabled || ctx.runId === "" || finding === "") return null;
  // A run Observer made itself has no replay to offer: nothing of it is stored to send again. Its one block is the close from a newer test.
  if (ctx.maker === "observer") return ctx.closes.get(finding) ? <AssessCloseBlock finding={finding} /> : null;
  const list = ctx.byFinding.get(finding) ?? [];
  const thisRunning = replayRunningFor(list, ctx.state);
  const offered = replayOffered(ctx.state, ctx.anyRunning) && !busy;
  const otherRunning = ctx.anyRunning && !thisRunning;
  // The buttons a reason may offer: check again always, replay again only when a replay can be asked for now.
  const entryButtons: FixButtons = { recheck: { run: ctx.reload }, ...(offered ? { replay: { run: () => void ask(), label: "Replay again" } } : {}) };

  return (
    <div className="space-y-1.5" data-testid="assess-replay" data-finding-id={finding}>
      <SubHeading>{list.length > 1 ? "Replays" : "Replay"}</SubHeading>
      <div className="flex flex-wrap items-center gap-2">
        {offered && (
          <Button size="sm" variant="secondary" iconLeft={RotateCcw} data-testid="assess-replay-open" onClick={() => void ask()}>
            {REPLAY_BUTTON_LABEL}
          </Button>
        )}
        {busy && <span className="text-[11.5px] text-fg-3">Asking Observer to start the replay.</span>}
      </div>
      <p className="m-0 text-[11.5px] text-fg-3">{REPLAY_NOTE}</p>
      {held && (
        <p role="status" className="m-0 text-[11.5px] text-fg-2" data-testid="assess-replay-held">
          {REPLAY_HELD_WORDS}
        </p>
      )}
      {err && (
        <p role="alert" className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-replay-error">
          {err}
        </p>
      )}
      {err && errFix && <AssessReasonFix fix={errFix} buttons={entryButtons} />}
      {otherRunning && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-replay-other-running">
          Another replay of this run is running. One runs at a time.
        </p>
      )}
      {!ctx.state?.available && !ctx.anyRunning && ctx.state?.words && (
        <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-replay-unavailable" data-code={ctx.state.code}>
          {ctx.state.words}
        </p>
      )}
      {!ctx.state?.available && !ctx.anyRunning && ctx.state?.code && <AssessReasonFix fix={fixKeyOf("replay", ctx.state.code)} buttons={entryButtons} />}
      {list.length > 0 && (
        <ul className="m-0 list-none space-y-2 p-0" data-testid="assess-replay-list">
          {list.map((v) => (
            <ReplayEntry key={v.id} v={v} buttons={entryButtons} />
          ))}
        </ul>
      )}
      {(list.length > 0 || ctx.closes.get(finding)?.came_back || ctx.closes.get(finding)?.reopened || ctx.closes.get(finding)?.closed) && <AssessCloseBlock finding={finding} />}
    </div>
  );
}
