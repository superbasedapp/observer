import { useState } from "react";
import { ArchiveRestore, RefreshCw } from "lucide-react";
import { Button, ChartShell, Input } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  ARCHIVE_REHYDRATE_PATH,
  ARCHIVE_STATUS_PATH,
  fmtBytesShort,
  postTwin,
  rehydrateWords,
  type ArchiveStatusReply,
  type RehydrateReply,
} from "@/lib/cliTwins";

// ArchiveStatusCard - Settings > Storage: what is in cold storage. The web
// twin of `observer archive status` and `observer archive rehydrate <path>`
// (T18.3). Renders nothing when the routes are not served (the archive
// component inactive).

export function ArchiveStatusCard() {
  const status = useApi<ArchiveStatusReply>(ARCHIVE_STATUS_PATH);
  const [project, setProject] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  if (!status.data) return null;
  const a = status.data;

  async function rehydrate() {
    setBusy(true);
    setNote("");
    try {
      setNote(rehydrateWords(await postTwin<RehydrateReply>(ARCHIVE_REHYDRATE_PATH, { project: project.trim() })));
      status.reload();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ChartShell
      title="Cold storage"
      sub={a.enabled ? `Archival on · ${a.path}` : "Archival is off. Nothing is moved to cold storage; retention still deletes at its usual ages."}
      right={
        <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={() => status.reload()}>
          refresh
        </Button>
      }
    >
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <p>
          Code index: {a.codeintel_projects_archived} project(s), {a.codeintel_rows_archived} rows · Process capture:{" "}
          {a.process_windows_archived} day(s), {a.process_rows_archived} rows
        </p>
        <p className="text-fg-3">
          Hot database {fmtBytesShort(a.hot_db_bytes)} ({fmtBytesShort(a.hot_db_reclaimable_bytes)} reclaimable)
          {a.archive_db_bytes > 0 && <> · archive database {fmtBytesShort(a.archive_db_bytes)}</>}
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-[240px] flex-1">
            <Input
              label="Restore a project's code index from cold storage"
              placeholder="/absolute/path/to/project"
              mono
              value={project}
              onChange={(e) => setProject(e.target.value)}
            />
          </div>
          <Button size="sm" variant="secondary" iconLeft={ArchiveRestore} loading={busy} disabled={!project.trim()} onClick={() => void rehydrate()}>
            Restore
          </Button>
        </div>
        {note && (
          <p role="status" className="text-fg-2">
            {note}
          </p>
        )}
      </div>
    </ChartShell>
  );
}
