import { useState, type ReactNode } from "react";
import { Button, Modal } from "@/components/primitives";
import { ApiError, fetchJSON, localConfirmHeaders } from "@/lib/api";
import type { CatalogReport } from "@/lib/componentState";
import {
  appliedNote,
  changeFor,
  classifyFailure,
  confirmModel,
  type ComponentChange,
  type ComponentPreview,
} from "@/lib/securityComponents";

// ComponentSwitch: the one preview-and-confirm flow a component switch runs,
// shared by Code security's scanner switches and every "Turn on" a security
// card shows in place of a "turn on the X component in Settings" sentence
// (the no dead ends rule, docs/app-design-system.md "Every reason links to
// its fix"). A press previews the change (POST /api/components/preview), the
// dialog lists exactly what the preview says will happen, and the confirm
// sends POST /api/components/apply with the preview's fingerprint. Nothing is
// applied unseen, and the server (guard rule R-165 and the components
// self-approval rules) refuses an agent that tries the same routes.

/** The component a switch changes. */
export type SwitchTarget = { id: string; name: string; turnOn: boolean };

type Pending = SwitchTarget & { change: ComponentChange; preview: ComponentPreview };

async function post<T>(path: string, body: unknown): Promise<T> {
  return fetchJSON<T>(path, undefined, {
    method: "POST",
    headers: await localConfirmHeaders(),
    body: JSON.stringify(body),
  });
}

/** failureOf reads an ApiError's body into the page's failure shape. */
export function failureOf(e: unknown) {
  if (e instanceof ApiError) return classifyFailure(e.body, e.message);
  return classifyFailure(null, e instanceof Error ? e.message : String(e));
}

/** The switch flow's state and its dialog. */
export type ComponentSwitchFlow = {
  /** start previews turning `t.id` on or off and opens the dialog. */
  start: (t: SwitchTarget) => Promise<void>;
  busy: boolean;
  /** The last failure before the dialog opened, in words. */
  error: string | null;
  /** The last applied change, in words. */
  notice: string | null;
  /** The confirm dialog; render it once. */
  dialog: ReactNode;
};

/** useComponentSwitch runs the preview, the confirm dialog and the apply. */
export function useComponentSwitch({
  nameOf: givenNameOf,
  restartNote,
  onChanged,
  testid = "scanner-switch",
}: {
  nameOf?: (id: string) => string;
  restartNote?: string;
  onChanged?: () => void;
  /** The data-testid prefix of the dialog's parts. */
  testid?: string;
}): ComponentSwitchFlow {
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dialogNote, setDialogNote] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [undoWrites, setUndoWrites] = useState(true);
  // A caller without the catalog at hand (a card's "Turn on") still gets
  // titles, never component ids: the catalog is read with the preview.
  const [titles, setTitles] = useState<Map<string, string> | null>(null);
  const nameOf = givenNameOf ?? ((id: string) => titles?.get(id) ?? id);

  async function start(t: SwitchTarget) {
    setBusy(true);
    setError(null);
    setNotice(null);
    setDialogNote(null);
    setUndoWrites(true);
    const change = changeFor(t.id, t.turnOn);
    try {
      const [preview, catalog] = await Promise.all([
        post<ComponentPreview>("/api/components/preview", { change }),
        givenNameOf || titles ? null : fetchJSON<CatalogReport>("/api/components").catch(() => null),
      ]);
      if (catalog) setTitles(new Map((catalog.components ?? []).map((c) => [c.id, c.title])));
      setPending({ ...t, change, preview });
    } catch (e) {
      setError(failureOf(e).message);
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
      const restart = res.preview?.restart_required ?? pending.preview.restart_required;
      setNotice(appliedNote(pending.turnOn, pending.name, restartNote, restart));
      setPending(null);
      onChanged?.();
    } catch (e) {
      const f = failureOf(e);
      // A stale or managed refusal carries the server's own preview: show it
      // in place of the old one, never apply it unseen.
      if (f.preview) setPending({ ...pending, preview: f.preview });
      setDialogNote(f.message);
    } finally {
      setBusy(false);
    }
  }

  const model = pending ? confirmModel(pending.preview, { id: pending.id, name: pending.name, turnOn: pending.turnOn }, nameOf) : null;

  const dialog = (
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
          <Button size="sm" variant="primary" disabled={busy || !model?.canApply} onClick={() => void confirm()} data-testid={`${testid}-apply`}>
            {model?.applyLabel ?? "Apply"}
          </Button>
        </div>
      }
    >
      {model && pending ? (
        <div className="space-y-3 text-[13px]" data-testid={`${testid}-confirm`}>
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
            <p className="m-0 text-danger" role="alert" data-testid={`${testid}-dialog-note`}>
              {dialogNote}
            </p>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );

  return { start, busy, error, notice, dialog };
}
