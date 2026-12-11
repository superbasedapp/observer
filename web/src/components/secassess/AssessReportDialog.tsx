import { useEffect, useState } from "react";
import { Button, Modal, Skeleton } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { fmtDateTime } from "@/lib/format";
import { assessReportError, assessReportPath, assessRunLabel, type AssessRun } from "@/lib/secAssess";
import { REDACTION_WRITER_BOX, redactionNote } from "@/lib/secAssessModel";

// AssessReportDialog shows a run's report.md as plain text. The server reads
// it through its confined reader (a regular file inside the run folder, size
// capped) and serves it as text/plain, so what the agent wrote is displayed
// as characters and never interpreted as markup or followed as a link.

type ReportState = { kind: "loading" } | { kind: "text"; text: string; note: string } | { kind: "error"; words: string };

/** The response header that says secrets Observer recognised were hidden in the text, with how many places. */
export const REDACTED_HEADER = "X-Observer-Redacted";

/** reportWriter names who wrote a run's report for the redaction note: the box assessment's kind (no agent and no model are in it), else the run's result contract (the LLM red team's report is Observer's own too). */
export function reportWriter(run: Pick<AssessRun, "contract" | "box"> | null | undefined): string | undefined {
  if (!run) return undefined;
  return run.box ? REDACTION_WRITER_BOX : run.contract;
}

/** reportRedactionNote is the line under the report text: hiding is on when the server sent the header (with a count of places hidden), and off when it did not. `writer` is who wrote the report (reportWriter), so a report Observer wrote is never said to be an agent's. */
export function reportRedactionNote(header: string | null, writer?: string): string {
  if (header === null) return redactionNote({ on: false, hidden: 0 });
  const n = Number.parseInt(header, 10);
  return redactionNote({ on: true, hidden: Number.isFinite(n) && n > 0 ? n : 0 }, writer);
}

/** reportSubtitle is the line under the dialog's title: the project, then where the report is (the path inside the run folder for an agent's run) or, for a box run, which run it is by its name and date (the person never wrote or opened a file). */
export function reportSubtitle(run: AssessRun): string {
  const project = run.project_name || "Unknown project";
  if (run.box) return `${project} · ${assessRunLabel(run.kind_title, run.created_at, fmtDateTime)}`;
  return `${project} · .observer/assessments/${run.id}/report.md`;
}

export function AssessReportDialog({ run, onClose }: { run: AssessRun | null; onClose: () => void }) {
  const [state, setState] = useState<ReportState>({ kind: "loading" });
  const id = run?.id ?? "";
  const writer = reportWriter(run);
  useEffect(() => {
    if (!id) return;
    const ctl = new AbortController();
    setState({ kind: "loading" });
    fetch(assessReportPath(id), { signal: ctl.signal, headers: { Accept: "text/plain" } })
      .then(async (res) => {
        if (!res.ok) {
          // Only a 409 (the run record cannot be used) carries a body worth reading.
          const body = res.status === 409 ? await res.text().catch(() => "") : "";
          setState({ kind: "error", words: assessReportError(res.status, body) });
          return;
        }
        setState({ kind: "text", text: await res.text(), note: reportRedactionNote(res.headers.get(REDACTED_HEADER), writer) });
      })
      .catch((e: unknown) => {
        if ((e as { name?: string })?.name === "AbortError") return;
        setState({ kind: "error", words: "The report could not be read." });
      });
    return () => ctl.abort();
  }, [id, writer]);

  return (
    <Modal
      open={run != null}
      onClose={onClose}
      title={<TitleWithHelp text={run ? `${run.kind_title}: report` : "Report"} helpId="card.code_security_assess_runs" />}
      subtitle={run ? reportSubtitle(run) : undefined}
      width={820}
      bodyClassName="px-5 py-4"
      footer={
        <div className="flex items-center justify-end">
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      <div data-testid="assess-report">
        {state.kind === "loading" && (
          <div className="space-y-2" role="status" aria-label="Loading the report">
            <p className="m-0 text-[12.5px] text-fg-3">Loading the report</p>
            <Skeleton className="h-24 w-full" />
          </div>
        )}
        {state.kind === "error" && (
          <p role="alert" className="m-0 text-[12.5px] text-fg-2">
            {state.words}
          </p>
        )}
        {state.kind === "text" && (
          <div className="space-y-2">
            <pre
              className="m-0 max-h-[60vh] overflow-auto whitespace-pre-wrap break-words rounded-2 border border-line-2 bg-bg-2 p-3 font-mono text-[11.5px] leading-relaxed text-fg-1"
              data-testid="assess-report-text"
            >
              {state.text}
            </pre>
            {state.note && (
              <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-report-redaction">
                {state.note}
              </p>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
