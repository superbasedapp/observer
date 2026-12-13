// SandboxRunReturn is the strip under a terminal's header for a run whose
// changes come back only when it ends (a run in a remote box: the folder was
// uploaded, the agent edits the copy, and the box's changes are saved as a
// diff at the run's end; LaunchIsolation.returns_run names that run). An
// interactive agent does not end on its own when its work is done, so the
// strip says, from the start, that the changes come back at the end, offers
// "Finish and bring the changes back" (POST .../returns/finish: the agent is
// ended in the box, the diff saved, the box deleted, as at any end), and, once
// the run has ended, shows that run's saved diff with the same row and
// choices as Terminals > Settings, Changes from sandboxed runs (review, then
// "Apply to my folder" or "Open as a branch"). Nothing is applied without the
// person's click. The routes are owner-local, so a remote viewer sees no
// strip; a dashboard without the sandbox module answers 404 and the strip
// shows only its words.

import { useState } from "react";
import { ConfirmButton } from "@/components/primitives";
import { HostedDiffRow } from "@/components/SandboxReturnsPanel";
import { ApiError, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { actionError, RUN_RETURN_WORDS, type ReturnsPage } from "@/lib/sandboxReturns";

const RETURNS = "/api/terminal/sandbox/returns";

// The fused agent statuses that read as "the agent is waiting for you", so
// the strip says the agent looks done (a hint, never an automatic end).
const LOOKS_DONE = new Set(["waiting-for-input", "idle"]);

export function SandboxRunReturn({
  run,
  ended,
  agentStatus,
}: {
  /** The sandbox run's own id (LaunchIsolation.returns_run). */
  run: string;
  /** The terminal's run has ended. */
  ended: boolean;
  /** The fused agent status of the terminal, when known. */
  agentStatus?: string;
}) {
  const [finishing, setFinishing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const list = useApi<ReturnsPage>(ended ? RETURNS : null, undefined, [ended]);

  async function finish() {
    setBusy(true);
    setErr(null);
    try {
      await fetchJSON(`${RETURNS}/finish`, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ run }),
      });
      setFinishing(true);
    } catch (e) {
      setErr(e instanceof ApiError ? actionError(e.body, e.message) : e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const strip = "border-b border-info/40 bg-info/10 px-3 py-1.5 text-[11px] leading-relaxed text-fg-1";
  if (!ended) {
    return (
      <div className={strip} data-sandbox-run-return={run}>
        <div className="flex flex-wrap items-center gap-2">
          {LOOKS_DONE.has(agentStatus ?? "") && !finishing && (
            <span className="font-semibold">{RUN_RETURN_WORDS.nudge}</span>
          )}
          <span className="min-w-0 flex-1">{finishing ? RUN_RETURN_WORDS.finishing : RUN_RETURN_WORDS.live}</span>
          {!finishing && (
            <ConfirmButton
              variant="primary"
              armedVariant="primary"
              size="sm"
              disabled={busy}
              loading={busy}
              onConfirm={() => void finish()}
              confirmLabel={RUN_RETURN_WORDS.finishArmed}
              armedNote={RUN_RETURN_WORDS.finishNote}
            >
              {RUN_RETURN_WORDS.finish}
            </ConfirmButton>
          )}
        </div>
        {err && (
          <div className="mt-1 text-danger" role="alert">
            {err}
          </div>
        )}
      </div>
    );
  }

  // Ended: this run's saved diff, with the panel's own row.
  if (list.error instanceof ApiError && list.error.status === 404) return null;
  const diff = list.data?.hosted.find((d) => d.run === run);
  return (
    <div className={strip} data-sandbox-run-return={run}>
      {list.loading && !list.data && <div className="text-fg-2">Looking for this run's changes…</div>}
      {list.data && diff && (
        <div className="space-y-1">
          <div>{RUN_RETURN_WORDS.ended}</div>
          <div className="max-h-[50vh] overflow-auto bg-bg-1">
            <HostedDiffRow d={diff} onChanged={list.reload} />
          </div>
        </div>
      )}
      {list.data && !diff && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="min-w-0 flex-1 text-fg-2">{RUN_RETURN_WORDS.none}</span>
          <button
            type="button"
            className="rounded-2 border border-line-2 px-2 py-0.5 text-[11px] text-fg-1 hover:bg-bg-2"
            onClick={list.reload}
          >
            Check again
          </button>
        </div>
      )}
      {list.error && !(list.error instanceof ApiError && list.error.status === 404) && (
        <div className="text-danger" role="alert">
          {list.error.message}
        </div>
      )}
    </div>
  );
}
