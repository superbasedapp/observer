import { useState } from "react";
import { RotateCcw } from "lucide-react";
import { Button, ConfirmButton, Input } from "@/components/primitives";
import { Summary } from "@/components/Summary";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";

// UpdateRollbackControls - two update-area actions under Settings > Health
// (T18 web twins):
//
//   Roll back is `observer update rollback`: POST /api/update/apply
//   {"rollback": true}, the body the CLI hands the running daemon. The page
//   asks for the dry run first ({"rollback": true, "dry_run": true}), shows
//   what it would restore, and runs the real one only on a confirmed click.
//
//   Report extension version is `observer update extension-version`: POST
//   /api/update/extension-version {"version"} tells the update check which VS
//   Code extension version is installed (the extension reports it itself on
//   activation; this is for a machine where it cannot).

type ApplyOutcome = {
  state: string;
  reason?: string;
  detail?: string;
  steps?: string[];
  error?: string;
  accepted?: boolean;
};

async function postUpdate<T>(path: string, body: unknown): Promise<T> {
  return fetchJSON<T>(path, undefined, {
    method: "POST",
    headers: await localConfirmHeaders(),
    body: JSON.stringify(body),
  });
}

export function UpdateRollbackControls() {
  const [busy, setBusy] = useState("");
  const [plan, setPlan] = useState<ApplyOutcome | null>(null);
  const [msg, setMsg] = useState("");
  const [ext, setExt] = useState("");

  async function preview() {
    setBusy("preview");
    setMsg("");
    try {
      const out = await postUpdate<ApplyOutcome>("/api/update/apply", { rollback: true, dry_run: true });
      if (out.error) setMsg(out.error);
      else setPlan(out);
    } catch (e) {
      setMsg(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  async function rollback() {
    setBusy("rollback");
    setMsg("");
    try {
      const out = await postUpdate<ApplyOutcome>("/api/update/apply", { rollback: true });
      setPlan(null);
      setMsg(out.error ? out.error : out.detail || "Rollback started. Follow it in the update history.");
    } catch (e) {
      setMsg(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  async function reportExtension() {
    setBusy("ext");
    setMsg("");
    try {
      await postUpdate("/api/update/extension-version", { version: ext.trim() });
      setMsg(`Reported VS Code extension ${ext.trim()} to the update check.`);
      setExt("");
    } catch (e) {
      setMsg(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <details className="mt-3 border-t border-line-1 pt-3 text-[11.5px]">
      <Summary className="w-fit text-fg-3 hover:text-fg-2">Roll back, extension version</Summary>
      <div className="mt-2 space-y-3">
        <div className="space-y-1.5">
          <p className="text-fg-3">
            Roll back restores the binary this machine ran before its last update. When that update changed the database
            schema it also restores the snapshot taken then, which discards every row recorded since.
          </p>
          {!plan ? (
            <Button size="sm" variant="secondary" iconLeft={RotateCcw} loading={busy === "preview"} disabled={busy !== ""} onClick={() => void preview()}>
              Check what a rollback would do
            </Button>
          ) : (
            <div className="space-y-1.5 rounded-2 border border-warn/40 bg-warn-soft px-3 py-2">
              <p className="text-fg-1">{plan.detail || plan.reason || plan.state}</p>
              {plan.steps && plan.steps.length > 0 && (
                <ul className="list-disc pl-5 text-fg-2">
                  {plan.steps.map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ul>
              )}
              <div className="flex gap-2">
                <ConfirmButton
                  size="sm"
                  variant="danger"
                  iconLeft={RotateCcw}
                  confirmLabel="Roll back now?"
                  armedNote="The daemon restarts on the previous version."
                  loading={busy === "rollback"}
                  disabled={busy !== ""}
                  onConfirm={() => void rollback()}
                >
                  Roll back
                </ConfirmButton>
                <Button size="sm" disabled={busy !== ""} onClick={() => setPlan(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <Input label="VS Code extension version" value={ext} onChange={(e) => setExt(e.target.value)} placeholder="1.2.3" mono className="w-32" />
          <Button size="sm" loading={busy === "ext"} disabled={busy !== "" || ext.trim() === ""} onClick={() => void reportExtension()}>
            Report
          </Button>
        </div>
        {msg && (
          <p role="status" className="text-fg-2">
            {msg}
          </p>
        )}
      </div>
    </details>
  );
}
