import { useState } from "react";
import { Button, Modal, Toggle } from "@/components/primitives";
import { ApiError, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { appliedNote, changeFor, classifyFailure, confirmModel, type ComponentChange, type ComponentPreview } from "@/lib/securityComponents";

// ScannerOffSwitch: one scanner's On switch inside another card (the Set up
// scanning card's KICS line), the same flow as the Scanner switches card:
// the switch runs the owner-local components preview (POST
// /api/components/preview), a confirm dialog lists exactly what the preview
// says will happen, and the confirm sends POST /api/components/apply with
// the preview's fingerprint. Nothing is applied without the confirm, and
// guard rule R-165 and the components self-approval rules refuse an agent
// on the same routes.
//
// Working surface: calm register, zero delight elements.

async function post<T>(path: string, body: unknown): Promise<T> {
  return fetchJSON<T>(path, undefined, {
    method: "POST",
    headers: await localConfirmHeaders(),
    body: JSON.stringify(body),
  });
}

function failureOf(e: unknown) {
  if (e instanceof ApiError) return classifyFailure(e.body, e.message);
  return classifyFailure(null, e instanceof Error ? e.message : String(e));
}

/** ScannerOffSwitch turns component `id` (named `name`) off, after a preview and a confirm. */
export function ScannerOffSwitch({ id, name, onChanged, testid }: { id: string; name: string; onChanged: () => void; testid?: string }) {
  const [pending, setPending] = useState<{ change: ComponentChange; preview: ComponentPreview } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [dialogNote, setDialogNote] = useState<string | null>(null);
  const [undoWrites, setUndoWrites] = useState(true);

  async function start() {
    setBusy(true);
    setErr(null);
    setNote(null);
    setDialogNote(null);
    setUndoWrites(true);
    const change = changeFor(id, false);
    try {
      const preview = await post<ComponentPreview>("/api/components/preview", { change });
      setPending({ change, preview });
    } catch (e) {
      setErr(failureOf(e).message);
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setDialogNote(null);
    try {
      const res = await post<{ preview?: ComponentPreview }>("/api/components/apply", {
        change: pending.change,
        fingerprint: pending.preview.fingerprint,
        skip_teardown: !undoWrites,
      });
      setNote(appliedNote(false, name, undefined, res.preview?.restart_required ?? pending.preview.restart_required));
      setPending(null);
      onChanged();
    } catch (e) {
      const f = failureOf(e);
      // A stale or managed refusal carries the server's own preview: show it, never apply it unseen.
      if (f.preview) setPending({ ...pending, preview: f.preview });
      setDialogNote(f.message);
    } finally {
      setBusy(false);
    }
  }

  const model = pending ? confirmModel(pending.preview, { id, name, turnOn: false }) : null;
  return (
    <span className="inline-flex flex-wrap items-center gap-2" data-testid={testid}>
      <Toggle on={true} onChange={(next) => (next ? undefined : void start())} disabled={busy} label="On" ariaLabel={`${name}: on. Turn it off`} />
      {note ? <span className="text-success" role="status">{note}</span> : null}
      {err ? <span className="text-danger" role="alert">{err}</span> : null}
      <Modal
        open={pending != null && model != null}
        onClose={() => (busy ? undefined : setPending(null))}
        dismissible={!busy}
        title={model?.title}
        width={520}
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button size="sm" disabled={busy} onClick={() => setPending(null)}>
              Cancel
            </Button>
            <Button size="sm" variant="primary" disabled={busy || !model?.canApply} onClick={() => void confirm()} data-testid={testid ? `${testid}-apply` : undefined}>
              {model?.applyLabel ?? "Turn off"}
            </Button>
          </div>
        }
      >
        {model && pending ? (
          <div className="space-y-3 text-[13px]">
            {model.sections.length === 0 ? <p className="m-0 text-fg-2">Nothing changes.</p> : null}
            {model.sections.map((s) => (
              <div key={s.heading}>
                <div className={s.tone === "danger" ? "text-danger" : s.tone === "warn" ? "text-warn" : "text-fg-2"}>{s.heading}</div>
                <ul className="m-0 list-disc pl-5 text-fg-1">
                  {s.items.map((it, i) => (
                    <li key={`${i}-${it}`}>{it}</li>
                  ))}
                </ul>
              </div>
            ))}
            {pending.preview.teardown.length > 0 ? (
              <label className="flex items-center gap-2 text-fg-2">
                <input type="checkbox" checked={undoWrites} disabled={busy} onChange={(e) => setUndoWrites(e.target.checked)} />
                Undo those writes now (otherwise they stay until you run the teardown)
              </label>
            ) : null}
            {model.notes.map((n) => (
              <p key={n} className="m-0 text-fg-3">
                {n}
              </p>
            ))}
            {model.blockedReason ? (
              <p className="m-0 text-warn" role="status">
                {model.blockedReason}
              </p>
            ) : null}
            {dialogNote ? (
              <p className="m-0 text-danger" role="alert">
                {dialogNote}
              </p>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </span>
  );
}
