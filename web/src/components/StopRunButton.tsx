import { useState } from "react";
import { Square } from "lucide-react";
import { ConfirmButton } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { TERMINAL_STOP_PATH, postTwin } from "@/lib/cliTwins";

// StopRunButton - Stop on a running terminal: the web twin of `observer
// terminals stop <run>` (T18.3). It goes through the same daemon control
// path as the verb, so the run's end records cli_stop. Only a terminal this
// daemon owns can be stopped; the daemon says so otherwise.

export function StopRunButton({ runId, onStopped }: { runId: string; onStopped?: () => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function stop() {
    setBusy(true);
    setErr("");
    try {
      await postTwin(TERMINAL_STOP_PATH, { run: runId });
      onStopped?.();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="inline-flex items-center gap-1">
      <ConfirmButton
        size="sm"
        variant="secondary"
        iconLeft={Square}
        loading={busy}
        confirmLabel="Stop?"
        armedNote="Ends the terminal and the tool running in it."
        onConfirm={() => void stop()}
      >
        Stop
      </ConfirmButton>
      {err && (
        <span role="status" className="text-danger">
          {err}
        </span>
      )}
    </span>
  );
}
