import { useEffect, useRef, useState } from "react";
import { Button, Pill } from "@/components/primitives";
import { pollJob, startJob, twinError, type SecurityJob } from "@/lib/securityTwins";

// SecurityJobButton starts one long code security verb (a database refresh
// or import, the rule pack refresh, an SBOM scan) through its route, then
// polls GET /api/security/cli-jobs until it ends and shows what the verb
// printed. One run of a kind at a time (the route answers 409 otherwise).
//
// Working surface: calm register, zero delight elements.

export function SecurityJobButton({
  label,
  path,
  body,
  disabled,
  check,
  onDone,
  testId,
}: {
  label: string;
  path: string;
  /** The POST body; a function reads the form at click time. */
  body?: unknown | (() => unknown);
  disabled?: boolean;
  /** A refusal before anything is sent ("" or null: go). */
  check?: () => string | null;
  onDone?: (job: SecurityJob) => void;
  testId?: string;
}) {
  const [job, setJob] = useState<SecurityJob | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  function poll(id: string) {
    timer.current = setTimeout(async () => {
      try {
        const j = await pollJob(id);
        setJob(j);
        if (j.status === "running") {
          poll(id);
          return;
        }
        setBusy(false);
        onDone?.(j);
      } catch (e: unknown) {
        setErr(twinError(e));
        setBusy(false);
      }
    }, 1500);
  }

  async function start() {
    const refused = check?.();
    if (refused) {
      setErr(refused);
      return;
    }
    setBusy(true);
    setErr(null);
    setJob(null);
    try {
      const b = typeof body === "function" ? (body as () => unknown)() : body;
      const j = await startJob(path, b ?? {});
      setJob(j);
      poll(j.id);
    } catch (e: unknown) {
      setErr(twinError(e));
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2" data-testid={testId}>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" disabled={busy || disabled} onClick={() => void start()}>
          {busy ? "Running..." : label}
        </Button>
        {job && (
          <Pill variant={job.status === "done" ? "success" : job.status === "failed" ? "danger" : "neutral"}>
            {job.status === "running" ? "Running" : job.status === "done" ? "Done" : "Failed"}
          </Pill>
        )}
        {err && <span className="text-[12px] text-danger">{err}</span>}
      </div>
      {job && (job.output || job.error) && (
        <pre className="m-0 max-h-60 overflow-auto whitespace-pre-wrap rounded border border-line-2 bg-bg-2 p-2 font-mono text-[11.5px] text-fg-2">
          {job.output}
          {job.error ? `${job.output ? "\n" : ""}error: ${job.error}` : ""}
        </pre>
      )}
    </div>
  );
}
