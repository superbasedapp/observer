import { useEffect, useState } from "react";
import { Pill } from "@/components/primitives";
import { clockLabel, asTimed, cellOf, elapsedLabel, jobResultLine, jobStepIds, onlineResultNote, resultsOf, stepLabel } from "@/lib/scanSteps";
import { projectHref, reasonWords, scanJobTotals, scanRunning, type ScanJob, type ScanStep } from "@/lib/codeSecurity";
import { NodeLink } from "./NodeLink";
import { splitReasonCode } from "@/lib/scannerProblems";
import { FixActions } from "@/components/security/FixActions";
import { findingsHref } from "@/lib/codeSecurityApi";
import { leftOutLine } from "@/lib/findingsLabels";

// ScanJobGrid is a scan job as projects x scanners: each cell the step's
// outcome, how long it took, or that it is waiting or running, and, for a
// job that asked for online checks, whether the dependency step checked
// online there or why not. A working surface: calm register, no mascot.

// How each step outcome counts toward the finished scan's one line. A step
// that did not run (unknown, not scanned, skipped, anything unlisted) must
// never read as a clean pass.
const STEP_RAN: Record<string, "ran" | "failed" | "not_run"> = {
  clean: "ran",
  findings: "ran",
  failed: "failed",
  busy: "failed",
};

/** clearedHref lists the findings a finished job cleared: its projects'
 *  findings closed as not reproduced since it started. */
export function clearedHref(job: ScanJob): string {
  return findingsHref({
    status: "not_reproduced",
    cleared: job.started_at,
    project: job.projects.map((p) => p.project_root_hash),
  });
}

/** ScanClearedLink is "3 cleared", a link to that list, after a finished
 *  job's line; nothing when the job cleared none or could not count. */
export function ScanClearedLink({ job }: { job: ScanJob }) {
  if (job.state === "running" || !job.cleared) return null;
  return (
    <>
      {" · "}
      <NodeLink to={clearedHref(job)} variant="text">
        {`${job.cleared} cleared`}
      </NodeLink>
    </>
  );
}

/** ScanLeftOut names, under a finished job's line, the folders the scan
 *  left out of each project because each is another checkout of the
 *  repository (a linked git worktree), and why; nothing when there are none. */
export function ScanLeftOut({ job }: { job: ScanJob }) {
  if (job.state === "running") return null;
  const lines = job.projects
    .map((p) => ({ key: p.project_root_hash, name: p.name, line: leftOutLine(p.steps.flatMap((s) => s.left_out ?? [])) }))
    .filter((x) => x.line);
  if (lines.length === 0) return null;
  return (
    <>
      {lines.map((x) => (
        <p key={x.key} className="m-0 mt-1 text-[11.5px] text-fg-3" data-testid="scan-left-out">
          {job.projects.length > 1 ? `${x.name}: ${x.line}` : x.line}
        </p>
      ))}
    </>
  );
}

/** scanResultLine is a finished job in one line that says what happened:
 *  "no findings" only when every step ran clean; otherwise it also says how
 *  many checks did not run ("nothing new found · 2 of 3 checks did not
 *  run", or "no check ran"). Pure. */
export function scanResultLine(job: ScanJob): string {
  const base = jobResultLine(job);
  let ran = 0;
  let failed = 0;
  let notRun = 0;
  for (const p of job.projects) {
    for (const s of p.steps) {
      const kind = STEP_RAN[s.outcome] ?? "not_run";
      if (kind === "ran") ran++;
      else if (kind === "failed") failed++;
      else notRun++;
    }
  }
  if (notRun === 0) return base;
  // The shared line ends with its own outcome tail: swap just that part.
  const t = scanJobTotals(job);
  const n = (c: number, one: string, many: string) => `${c} ${c === 1 ? one : many}`;
  const oldParts: string[] = [];
  if (t.new > 0) oldParts.push(n(t.new, "new finding", "new findings"));
  else if (t.findings > 0) oldParts.push(`${n(t.findings, "finding", "findings")}, none new`);
  else oldParts.push("no findings");
  if (t.failed > 0) oldParts.push(`${n(t.failed, "scanner", "scanners")} failed`);
  const oldTail = oldParts.join(", ");
  if (!base.endsWith(oldTail)) return base;
  const head = base.slice(0, base.length - oldTail.length);
  if (ran === 0 && failed === 0) return `${head}no check ran`;
  const found =
    t.new > 0
      ? n(t.new, "new finding", "new findings")
      : t.findings > 0
        ? `${n(t.findings, "finding", "findings")}, none new`
        : "nothing new found";
  const parts = [found];
  if (t.failed > 0) parts[0] += `, ${n(t.failed, "scanner", "scanners")} failed`;
  parts.push(`${notRun} of ${ran + failed + notRun} checks did not run`);
  return `${head}${parts.join(" · ")}`;
}

/** stepReasonText is a step's reason in plain words, shown beside its pill:
 *  a snake_case reason is turned into words, free text is kept as is, and
 *  the reason the pill already carries is not repeated. */
export function stepReasonText(reason: string | undefined, pillLabel: string): string {
  const r = (reason ?? "").trim();
  if (!r) return "";
  // A component that is off reads "turned off", never its config key, and
  // a free-text reason drops the code it ends with (shown as the fix).
  const words = /^not selected \(.+\)$/.test(r) ? "turned off" : r.includes(" ") ? splitReasonCode(r).words : reasonWords(r);
  return pillLabel.toLowerCase().includes(words.toLowerCase()) ? "" : words;
}

/** StepFix is the way forward for a step that did not run: a component
 *  that is off goes to its switch, a dependency step's reason to its row
 *  in the fix table; nothing when no row applies. */
function StepFix({ stepId, reason }: { stepId: string; reason: string | undefined }) {
  const r = (reason ?? "").trim();
  if (!r) return null;
  if (/^not selected \(.+\)$/.test(r)) return <FixActions family="family" code="off" showWords={false} className="ml-1 inline-flex" />;
  const code = r.includes(" ") ? splitReasonCode(r).code : r;
  if (!code) return null;
  return <FixActions family={stepId === "deps" ? "deps" : "engine"} code={code} showWords={false} className="ml-1 inline-flex" />;
}

/** useNow is the current time in ms, re-read every second while active. */
export function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active]);
  return now;
}

export function ScanJobGrid({ job, steps }: { job: ScanJob; steps: ScanStep[] }) {
  const timed = asTimed(job);
  const running = scanRunning(job);
  const now = useNow(running);
  if (!timed) return null;
  const cols = jobStepIds(timed);
  if (job.projects.length === 0) {
    return <p className="m-0 text-[12.5px] text-fg-3">No project has started yet.</p>;
  }
  return (
    <div className="min-w-0 overflow-x-auto" data-testid="scan-job-grid">
      <table className="w-full text-[12.5px]">
        <thead className="text-left text-fg-3">
          <tr>
            <th className="py-1.5 pr-3 font-normal">Project</th>
            {cols.map((id) => (
              <th key={id} className="py-1.5 pr-3 font-normal">
                {stepLabel(id, steps)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {job.projects.map((p) => {
            const results = resultsOf(p);
            const leftOut = leftOutLine(p.steps.flatMap((s) => s.left_out ?? []));
            return (
              <tr key={p.project_root_hash} className="border-t border-line-1 align-top">
                <td className="py-1.5 pr-3">
                  <NodeLink to={projectHref(p.project_id)} variant="text">
                    {p.name}
                  </NodeLink>
                  {leftOut && (
                    <div className="mt-0.5 max-w-[22rem] text-[11.5px] text-fg-3" data-testid="scan-job-left-out">
                      {leftOut}
                    </div>
                  )}
                </td>
                {cols.map((id) => {
                  const result = results.find((r) => r.id === id);
                  const here =
                    running && timed.current?.project_root_hash === p.project_root_hash && (timed.current.step_id ?? "") === id;
                  const cell = cellOf({ result, running: here, jobRunning: running });
                  const detail = here
                    ? elapsedLabel(timed.current?.started_at, now)
                    : cell.durationMs != null
                      ? clockLabel(cell.durationMs)
                      : "";
                  const online = result ? onlineResultNote(result) : "";
                  const why = result && !here ? stepReasonText(result.reason, cell.label) : "";
                  return (
                    <td key={id} className="py-1.5 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Pill variant={cell.tone}>{cell.label}</Pill>
                        {detail && <span className="text-fg-3 tabular-nums">{detail}</span>}
                      </div>
                      {why && (
                        <div className="mt-0.5 max-w-[22rem] text-[11.5px] text-fg-3" data-testid="scan-job-reason">
                          {why}
                          <StepFix stepId={id} reason={result?.reason} />
                        </div>
                      )}
                      {online && (
                        <div className="mt-0.5 text-[11.5px] text-fg-3" data-testid="scan-job-online">
                          {online}
                        </div>
                      )}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
