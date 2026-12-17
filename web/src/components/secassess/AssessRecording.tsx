import { createContext, useContext } from "react";
import { Pill } from "@/components/primitives";
import {
  recordingCountLines,
  recordingProbe,
  recordingProbeLabel,
  recordingLabel,
  recordingProbeTone,
  recordedAddressWords,
  recordingTone,
  type RecordingView,
} from "@/lib/secAssessRecording";
import { AssessReasonFix } from "./AssessReasonFix";
import { SubHeading } from "./modelParts";

// AssessRecording shows the live recording of a penetration test, red team or
// retest box (security gap closure plan, lane A3). Observer took the recording
// from outside the box, in a file the agent could not see or change, and the
// server wrote every sentence here. The block at the top of a run says how the
// recording stands (recorded, incomplete, does not match its hashes, or not
// recorded, with the reason); next to each request of the agent's own log, a
// line says whether the recording holds the matching request and answer. A
// recording shows that a request went out on the app's port. It does not show
// that the app answered, and a run that is not recorded is not a finding of
// anything. The rows do not know the recording, so the model view provides it
// once through AssessRecordingContext; without a provider every part renders
// nothing.

/** AssessRecordingContext carries the recording of the run on screen. Its default is none. */
export const AssessRecordingContext = createContext<RecordingView | undefined>(undefined);

/** RecordingBlock is the run's recording in full: the label, why, the counts, the connections it cannot read, and what a recording shows and does not. */
export function RecordingBlock() {
  const v = useContext(AssessRecordingContext);
  if (!v) return null;
  const counts = recordingCountLines(v.counters);
  return (
    <div className="space-y-1.5 rounded-2 border border-line-2 bg-bg-2 p-2" data-testid="assess-recording" data-state={v.state}>
      <SubHeading>Recording from outside the box</SubHeading>
      <p className="m-0 flex flex-wrap items-center gap-2 text-[12px] text-fg-1">
        <Pill variant={recordingTone(v.state)} case="none">
          {recordingLabel(v)}
        </Pill>
        {v.detail && v.state !== "not_recorded" && (
          <span className="min-w-0 break-words text-[11.5px] text-fg-2" data-testid="assess-recording-detail">
            {v.detail}
          </span>
        )}
      </p>
      {v.code && <AssessReasonFix fix={v.code} />}
      {v.unreadable_text && (
        <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-recording-unreadable">
          {v.unreadable_text}
        </p>
      )}
      {v.state !== "not_recorded" && (
        <p className="m-0 break-words text-[11.5px] text-fg-3" data-testid="assess-recording-chain">
          {v.chain_intact ? "The recording's hash chain holds to its last line." : `The recording's hash chain does not hold${v.chain_why ? `: ${v.chain_why}` : ""}.`}
        </p>
      )}
      {counts.length > 0 && v.state !== "not_recorded" && (
        <ul className="m-0 list-disc space-y-0.5 pl-4 text-[11.5px] text-fg-3" data-testid="assess-recording-counts">
          {counts.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      )}
      {v.holder_log && (
        <details className="text-fg-2">
          <summary className="cursor-pointer text-[11.5px] font-medium text-fg-3 hover:text-fg-1">What the recorder printed</summary>
          <pre tabIndex={0} aria-label="What the recorder printed" className="m-0 mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-1 border border-line-2 bg-bg-3 px-1.5 py-1 font-mono text-[11px] text-fg-1">
            {v.holder_log}
          </pre>
        </details>
      )}
      {recordedAddressWords(v.addresses) !== "" && (
        <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-recording-addresses">
          {`Addresses recorded: ${recordedAddressWords(v.addresses)}.`}
        </p>
      )}
      <p className="m-0 break-words text-[11px] text-fg-3" data-testid="assess-recording-note">
        {v.note}
      </p>
    </div>
  );
}

/** RecordingProbeLine stands under one request of the agent's own log: whether Observer's recording holds the matching request and answer. It renders nothing when the run has no recording view or the view names no such request. */
export function RecordingProbeLine({ id }: { id: string }) {
  const v = useContext(AssessRecordingContext);
  const m = recordingProbe(v, id);
  if (!v || !m) return null;
  return (
    <p className="m-0 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-fg-2" data-testid="assess-probe-recording" data-probe-id={id} data-state={m.state}>
      <Pill variant={recordingProbeTone(m.state)} case="none">
        {recordingProbeLabel(m.state)}
      </Pill>
      <span className="min-w-0 break-words">{m.words}</span>
    </p>
  );
}

/** RecordingLabel is the one-line label a finding's evidence carries beside Observer's own evidence line. */
export function RecordingLabel() {
  const v = useContext(AssessRecordingContext);
  if (!v) return null;
  return (
    <p className="m-0 flex flex-wrap items-center gap-2 text-[11.5px] text-fg-2" data-testid="assess-finding-recording" data-state={v.state}>
      <Pill variant={recordingTone(v.state)} case="none">
        {recordingLabel(v)}
      </Pill>
      {v.detail && v.state !== "not_recorded" && <span className="min-w-0 break-words text-fg-3">{v.detail}</span>}
    </p>
  );
}
