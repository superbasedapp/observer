import { useState } from "react";
import { HelpTooltip } from "@shared/primitives/HelpTooltip";
import { ArchiveRestore, EyeOff, RefreshCw, Trash2 } from "lucide-react";
import { Button, ChartShell, ConfirmButton, CopyOnClick, Table, confirmDialog } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  ARCHIVE_REHYDRATE_PATH,
  INDEX_DELETE_PATH,
  INDEX_IGNORE_PATH,
  INDEX_STATUS_PATH,
  postTwin,
  rehydrateWords,
  type IndexIgnoreReply,
  type IndexStatusReply,
  type RehydrateReply,
} from "@/lib/cliTwins";

// CodeIndexCard - Settings > code intelligence: the per-project index state.
// The web twin of `observer index status`, `observer index delete
// --recursive` and `observer index ignore` (T18.3), and, for a project in
// cold storage, `observer archive rehydrate`. Ignore does not edit
// config.toml: it shows the ignore_paths line to add, as the verb does.
// Renders nothing when the routes are not served.

const COLS = ["indexed", "stale", "pending", "needs_consent", "failed"] as const;

export function CodeIndexCard() {
  const status = useApi<IndexStatusReply>(INDEX_STATUS_PATH);
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState("");
  const [ignoreLine, setIgnoreLine] = useState<IndexIgnoreReply | null>(null);
  if (!status.data) return null;
  const { projects, archived } = status.data;

  async function run(key: string, fn: () => Promise<void>) {
    setBusy(key);
    setNote("");
    try {
      await fn();
      status.reload();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const remove = (path: string) =>
    run(`del:${path}`, async () => {
      const out = await postTwin<{ deleted: string[] }>(INDEX_DELETE_PATH, { path, recursive: true });
      setNote(out.deleted.length === 0 ? `No index at or under ${path}.` : `Deleted the index of ${out.deleted.length} project(s).`);
    });

  const ignore = async (path: string) => {
    const ok = await confirmDialog({
      title: "Un-index this folder?",
      body: [`The index of ${path} and every project under it is deleted.`, "You then get the ignore_paths line to add so it is not indexed again."],
      confirmLabel: "Un-index",
      tone: "danger",
    });
    if (!ok) return;
    await run(`ign:${path}`, async () => {
      setIgnoreLine(await postTwin<IndexIgnoreReply>(INDEX_IGNORE_PATH, { path }));
    });
  };

  const rehydrate = (project: string) =>
    run(`reh:${project}`, async () => {
      setNote(rehydrateWords(await postTwin<RehydrateReply>(ARCHIVE_REHYDRATE_PATH, { project })));
    });

  return (
    <ChartShell
      title="Code index"
      sub="Per-project code-intelligence index state on this machine."
      right={
        <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={() => status.reload()}>
          refresh
        </Button>
      }
    >
      <div className="space-y-2 p-1 text-[11px]">
        {projects.length === 0 && archived.length === 0 ? (
          <p className="text-fg-3">No indexed projects. Run `observer index &lt;path&gt;` to index one.</p>
        ) : (
          <Table
            size="sm"
            maxHeight={280}
            stickyHead
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Project</th>
                {COLS.map((c) => (
                  <th key={c} className="py-1 pr-2 font-medium">
                    {c.replace("_", " ")}
                  </th>
                ))}
                <th className="py-1 font-medium" />
              </tr>
            }
          >
            {projects.map((p) => (
              <tr key={p.project} className="border-t border-line-1 text-fg-2">
                <td className="break-all py-1 pr-2 font-mono">{p.project}</td>
                {COLS.map((c) => (
                  <td key={c} className="py-1 pr-2">
                    {p.counts[c] ?? 0}
                  </td>
                ))}
                <td className="whitespace-nowrap py-1 text-right">
                  <ConfirmButton
                    size="sm"
                    variant="secondary"
                    iconLeft={Trash2}
                    loading={busy === `del:${p.project}`}
                    confirmLabel="Delete index?"
                    armedNote="Deletes the index of this project and every project under it. Indexing again rebuilds it."
                    onConfirm={() => void remove(p.project)}
                  >
                    Delete
                  </ConfirmButton>{" "}
                  <Button size="sm" variant="secondary" iconLeft={EyeOff} loading={busy === `ign:${p.project}`} onClick={() => void ignore(p.project)}>
                    Ignore
                  </Button>
                </td>
              </tr>
            ))}
            {archived.map((m) => (
              <tr key={`a:${m.project}`} className="border-t border-line-1 text-fg-3">
                <td className="break-all py-1 pr-2 font-mono">{m.project}</td>
                <td className="py-1 pr-2" colSpan={COLS.length}>
                  in cold storage · {m.rows_archived} rows
                  {m.last_indexed_at > 0 && <> · last indexed {new Date(m.last_indexed_at * 1000).toISOString().slice(0, 10)}</>}
                </td>
                <td className="py-1 text-right">
                  <Button
                    size="sm"
                    variant="secondary"
                    iconLeft={ArchiveRestore}
                    loading={busy === `reh:${m.project}`}
                    onClick={() => void rehydrate(m.project)}
                  >
                    Restore
                  </Button>
                </td>
              </tr>
            ))}
          </Table>
        )}
        {note && (
          <p role="status" className="text-fg-2">
            {note}
          </p>
        )}
        {ignoreLine && (
          <div className="rounded-2 border border-line-1 bg-overlay-1 p-2 text-fg-2">
            <p>
              Removed {ignoreLine.deleted.length} project index(es) under {ignoreLine.root}.
            </p>
            {ignoreLine.already_ignored ? (
              <p>It is already in the code index ignore list. Nothing to add.</p>
            ) : (
              <p>
                To keep it out, add this line to the code index section of {ignoreLine.config_file}
                <HelpTooltip technical subject="the code index ignore list" content="[codeintel] ignore_paths" className="ml-1 align-middle" />:{" "}
                <CopyOnClick value={ignoreLine.ignore_line ?? ""}>
                  <code className="font-mono">{ignoreLine.ignore_line}</code>
                </CopyOnClick>
              </p>
            )}
          </div>
        )}
      </div>
    </ChartShell>
  );
}
