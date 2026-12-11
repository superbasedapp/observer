import { useState } from "react";
import { Trash2 } from "lucide-react";
import { Button, ConfirmButton, Input } from "@/components/primitives";
import { TagPill } from "@/components/TagPill";
import { apiReason, manageTags } from "@/lib/api";
import { fmtInt } from "@/lib/format";
import type { TagRollup } from "@/lib/types";

// TagManageList - the Sessions page Tags panel's "Manage" view: rename or
// delete a tag across every session that carries it. The web twin of
// `observer tags rename` and `observer tags rm` (T18): both POST
// /api/sessions/tags/manage (lib/api.ts manageTags) with {rename: {from, to}}
// or {delete: tag}. A delete asks first and names how many sessions lose it.

export function TagManageList({ rows, onChanged }: { rows: TagRollup[]; onChanged: () => void }) {
  const [renaming, setRenaming] = useState<string | null>(null);
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");

  async function run(tag: string, req: Parameters<typeof manageTags>[0], done: (n: number) => string) {
    setBusy(tag);
    setMsg("");
    try {
      const out = await manageTags(req);
      setMsg(done(out.affected));
      setRenaming(null);
      setTo("");
      onChanged();
    } catch (e) {
      setMsg(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-1.5" data-testid="tag-manage-list">
      <ul className="divide-y divide-line-1">
        {rows.map((r) => (
          <li key={r.tag} className="flex flex-wrap items-center gap-2 py-1.5 text-[11.5px]">
            <TagPill tag={r.tag} />
            <span className="font-mono text-[10.5px] text-fg-3">
              {fmtInt(r.sessions)} session{r.sessions === 1 ? "" : "s"}
            </span>
            <span className="flex-1" />
            {renaming === r.tag ? (
              <form
                className="flex items-end gap-1.5"
                onSubmit={(e) => {
                  e.preventDefault();
                  const next = to.trim();
                  if (next && next !== r.tag) {
                    void run(r.tag, { rename: { from: r.tag, to: next } }, (n) => `Renamed ${r.tag} to ${next} on ${fmtInt(n)} sessions.`);
                  }
                }}
              >
                <Input aria-label={`New name for ${r.tag}`} value={to} onChange={(e) => setTo(e.target.value)} className="w-40" autoFocus />
                <Button type="submit" size="sm" variant="primary" loading={busy === r.tag} disabled={busy !== "" || !to.trim() || to.trim() === r.tag}>
                  Rename
                </Button>
                <Button size="sm" variant="ghost" disabled={busy !== ""} onClick={() => setRenaming(null)}>
                  Cancel
                </Button>
              </form>
            ) : (
              <>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy !== ""}
                  onClick={() => {
                    setRenaming(r.tag);
                    setTo(r.tag);
                  }}
                >
                  Rename
                </Button>
                <ConfirmButton
                  size="sm"
                  variant="danger-outline"
                  iconLeft={Trash2}
                  confirmLabel="Delete tag?"
                  armedNote={`Removes ${r.tag} from ${fmtInt(r.sessions)} session${r.sessions === 1 ? "" : "s"}. The sessions stay.`}
                  loading={busy === r.tag}
                  disabled={busy !== ""}
                  onConfirm={() => void run(r.tag, { delete: r.tag }, (n) => `Deleted ${r.tag} from ${fmtInt(n)} sessions.`)}
                >
                  Delete
                </ConfirmButton>
              </>
            )}
          </li>
        ))}
      </ul>
      {msg && (
        <p role="status" className="text-[11px] text-fg-2">
          {msg}
        </p>
      )}
    </div>
  );
}
