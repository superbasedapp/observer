import { useState } from "react";
import { GitCompare, RefreshCw } from "lucide-react";
import { Button, Input } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import {
  GUIDANCE_SCAN_PATH,
  LOC_RECONCILE_PATH,
  guidanceScanWords,
  type GuidanceScanReply,
  type LocReconcileReply,
} from "@/lib/cliTwinsEvalobs";

// ProjectTwinActions - the project detail panel's web twins (T18.3):
// GuidanceRescan is `observer guidance scan --project <root>` (or `--all`),
// LocReconcile is `observer loc reconcile --project <root> --rev <rev>`. Both
// run the verb's own function in the daemon.

export function GuidanceRescan({ root, onDone }: { root: string; onDone?: () => void }) {
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");
  async function scan(all: boolean) {
    setBusy(all ? "all" : "one");
    setNote("");
    try {
      setNote(guidanceScanWords(await postTwin<GuidanceScanReply>(GUIDANCE_SCAN_PATH, all ? { all: true } : { project: root })));
      onDone?.();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy("");
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-[11px] text-fg-2">
      <Button size="sm" variant="secondary" iconLeft={RefreshCw} loading={busy === "one"} disabled={!!busy} onClick={() => void scan(false)}>
        Rescan this project
      </Button>
      <Button size="sm" variant="ghost" loading={busy === "all"} disabled={!!busy} onClick={() => void scan(true)}>
        Rescan all projects
      </Button>
      {note && <span role="status">{note}</span>}
    </div>
  );
}

export function LocReconcile({ root }: { root: string }) {
  const [rev, setRev] = useState("HEAD");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [res, setRes] = useState<LocReconcileReply | null>(null);
  async function run() {
    setBusy(true);
    setErr("");
    try {
      setRes(await postTwin<LocReconcileReply>(LOC_RECONCILE_PATH, { project: root, rev: rev.trim() }));
    } catch (e) {
      setRes(null);
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-1 rounded-2 border border-line-1 p-2 text-[11px] text-fg-2">
      <p className="font-medium text-fg-1">Counted lines vs git</p>
      <p className="text-fg-3">A sanity check, not attribution: git says what changed, never who changed it.</p>
      <div className="flex flex-wrap items-end gap-2">
        <Input label="Git revision" value={rev} mono onChange={(e) => setRev(e.target.value)} className="w-40" />
        <Button size="sm" variant="secondary" iconLeft={GitCompare} loading={busy} onClick={() => void run()}>
          Compare
        </Button>
      </div>
      {err && (
        <p role="status" className="text-danger">
          {err}
        </p>
      )}
      {res && (
        <div role="status" className="font-mono">
          <p>
            git diff --numstat {res.rev}: +{res.git_added} / -{res.git_deleted} lines (net)
          </p>
          <p>Observer counted: {res.counted_line}</p>
          <p className="font-sans text-fg-3">{res.note}</p>
        </div>
      )}
    </div>
  );
}
