import { GatedLink } from "@/components/GatedLink";
import { Pill } from "@/components/primitives";
import type { AssessRun } from "@/lib/secAssess";
import {
  BOX_LEFTOVER_PATH,
  boxCleanupLine,
  boxCopyLine,
  boxEndLine,
  boxExtraHostsRunLine,
  boxLeftOutLine,
  boxMorePostureLines,
  boxPostureLine,
  boxProgress,
  boxSourceLine,
  boxStatusLabel,
  boxStatusTone,
  boxStepLine,
  boxUnscannedOf,
} from "@/lib/secAssessBox";

// AssessBoxRun is a box run's part of its row on the runs list (lane
// P4-BOXASSESS): the count of steps while the job goes, how it ended, what was
// copied, what the sandbox reported the box as and whether the rule accepted it,
// each judged step in the server's words, and where the box ended up (deleted, or
// a leftover the person must look at). It words nothing about a finding: the
// findings are on the Findings tab once imported, and the report is a click away.
// A step that is unknown or not run is shown with a caution, never as a result with nothing in it.
// A run that made more than the scan box (a run box for the tests, a fetch box for a repository,
// a review box for a model review) says what each box was read back as and which extra hosts
// they reached; a step of the project's own code reads "observed", never as a scan result, and a
// model's review is labelled as the model's opinion by the server's words.
// Findings are never capped, so a count left out (a result the import could not
// record, a reported finding a step did not use) is always said, with its number.

/** BoxRunDetail renders the box part of a run row, or nothing for a run that is not a box run. */
export function BoxRunDetail({ run }: { run: AssessRun }) {
  const b = run.box;
  if (!b) return null;
  const p = boxProgress(b);
  const running = b.phase === "running";
  const posture = boxPostureLine(b.posture);
  const more = boxMorePostureLines(b.more);
  const source = boxSourceLine(b);
  const hosts = boxExtraHostsRunLine(b);
  const cleanup = boxCleanupLine(b);
  const leftOut = boxLeftOutLine(run.import);
  const unscanned = boxUnscannedOf(b);
  return (
    <div className="space-y-1" data-testid="assess-run-box">
      <div className="text-[11.5px] text-fg-2" data-testid="assess-run-progress">
        {p.text}
      </div>
      {running && (
        <div className="h-1.5 w-full max-w-xs overflow-hidden rounded-full bg-bg-3" role="progressbar" aria-label="Box steps done" aria-valuemin={0} aria-valuemax={100} aria-valuenow={p.pct} aria-valuetext={p.text}>
          <div className="h-full bg-accent" style={{ width: `${p.pct}%` }} />
        </div>
      )}
      {!running && (
        <div className="text-[11.5px] text-fg-2" data-testid="assess-run-box-end">
          {boxEndLine(b)}
        </div>
      )}
      {unscanned && (
        <div className="space-y-0.5 text-[11.5px] text-warn" data-testid="assess-run-box-unscanned">
          <div>{unscanned.words}</div>
          <ul className="m-0 list-none space-y-0.5 p-0" aria-label="Files that were not scanned" data-testid="assess-run-box-unscanned-files">
            {unscanned.files.map((f, i) => (
              <li key={`${i}:${f.name}`}>
                <code className="break-all font-mono text-[11px] text-fg-1">{f.name}</code>: {f.why}.
              </li>
            ))}
          </ul>
          {unscanned.note && <div>{unscanned.note}</div>}
        </div>
      )}
      {source && (
        <div className="text-[11.5px] text-fg-3" data-testid="assess-run-box-source">
          {source}
        </div>
      )}
      <div className="text-[11.5px] text-fg-3" data-testid="assess-run-box-copy">
        {boxCopyLine(b)}
      </div>
      {posture && (
        <div className={`text-[11.5px] ${posture.tone === "danger" ? "text-danger" : "text-fg-3"}`} data-testid="assess-run-box-posture">
          {posture.text}
        </div>
      )}
      {more.map((m) => (
        <div key={m.text} className={`text-[11.5px] ${m.tone === "danger" ? "text-danger" : "text-fg-3"}`} data-testid="assess-run-box-more-posture">
          {m.text}
        </div>
      ))}
      {hosts && (
        <div className="text-[11.5px] text-fg-3" data-testid="assess-run-box-hosts">
          {hosts}
        </div>
      )}
      {b.results && b.results.length > 0 && (
        <ul className="m-0 list-none space-y-0.5 p-0 text-[11.5px]" aria-label="Steps of the box run" data-testid="assess-run-box-steps">
          {b.results.map((r) => (
            <li key={r.step} className={`flex flex-wrap items-center gap-1.5 ${boxStatusTone(r.status) === "warn" ? "text-fg-1" : "text-fg-2"}`}>
              <Pill variant={boxStatusTone(r.status)} case="none">
                {boxStatusLabel(r.status)}
              </Pill>
              <span>{boxStepLine(r)}</span>
            </li>
          ))}
        </ul>
      )}
      {leftOut && (
        <div className="text-[11.5px] text-warn" data-testid="assess-run-box-left-out">
          {leftOut}
        </div>
      )}
      {cleanup && (
        <div className={`text-[11.5px] ${cleanup.tone === "warn" ? "text-warn" : "text-fg-3"}`} data-testid="assess-run-box-cleanup">
          {cleanup.text}{" "}
          {b.box_leftover && (
            <GatedLink to={BOX_LEFTOVER_PATH} className="text-accent hover:underline" data-testid="assess-run-box-leftover-link">
              Open the leftover list
            </GatedLink>
          )}
        </div>
      )}
    </div>
  );
}
