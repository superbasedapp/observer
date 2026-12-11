import { useState } from "react";
import { RefreshCw, Trash2 } from "lucide-react";
import { Button, ChartShell, ConfirmButton, CopyOnClick, Table } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { WORKSPACES_PATH, WORKSPACE_RM_PATH, postTwin, type WorkspacesReply } from "@/lib/cliTwins";

// ManagedWorkspacesCard - Terminals > Settings: the prepared workspace copies
// sandboxed terminals create (full repository clones). The web twin of
// `observer workspaces ls` and `observer workspaces rm <id>` (T18.3): the
// remove is the verb's guarded delete, which only ever removes a directory
// under the managed root. Renders nothing when the route is not served.

export function ManagedWorkspacesCard() {
  const list = useApi<WorkspacesReply>(WORKSPACES_PATH);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  if (!list.data) return null;
  const { workspaces, return_repos: repos, root } = list.data;

  async function remove(id: string) {
    setBusy(id);
    setErr("");
    try {
      await postTwin(WORKSPACE_RM_PATH, { id });
      list.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <ChartShell
      title="Sandbox workspaces"
      sub={`Prepared workspace copies under ${root}. Each is a full repository copy; remove the ones you no longer need.`}
      right={
        <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={() => list.reload()}>
          refresh
        </Button>
      }
    >
      <div className="space-y-2 p-1 text-[11px]">
        {err && <p className="text-danger">{err}</p>}
        {workspaces.length === 0 ? (
          <p className="text-fg-3">No managed workspaces.</p>
        ) : (
          <Table
            size="sm"
            maxHeight={280}
            stickyHead
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Id</th>
                <th className="py-1 pr-2 font-medium">Source</th>
                <th className="py-1 pr-2 font-medium">Branch</th>
                <th className="py-1 pr-2 font-medium">Created</th>
                <th className="py-1 pr-2 font-medium">Origin</th>
                <th className="py-1 font-medium" />
              </tr>
            }
          >
            {workspaces.map((w) => (
              <tr key={w.id} className="border-t border-line-1 text-fg-2">
                <td className="py-1 pr-2 font-mono">{w.id}</td>
                <td className="py-1 pr-2">{w.source}</td>
                <td className="py-1 pr-2">{w.branch || "-"}</td>
                <td className="whitespace-nowrap py-1 pr-2">{new Date(w.created_at).toLocaleString()}</td>
                <td className="break-all py-1 pr-2 font-mono">
                  {w.origin}
                  {w.kept && <div className="text-fg-3">kept: {w.kept}</div>}
                </td>
                <td className="py-1 text-right">
                  <ConfirmButton
                    size="sm"
                    variant="secondary"
                    iconLeft={Trash2}
                    loading={busy === w.id}
                    confirmLabel="Remove?"
                    armedNote="Deletes this workspace copy and any uncommitted work in it."
                    onConfirm={() => void remove(w.id)}
                  >
                    Remove
                  </ConfirmButton>
                </td>
              </tr>
            ))}
          </Table>
        )}
        {repos.map((r) => (
          <p key={r.id} className="text-fg-3">
            {r.id} returned its commits into {r.repo}. Bring them into your checkout with{" "}
            <CopyOnClick value={r.fetch}>
              <code className="font-mono">{r.fetch}</code>
            </CopyOnClick>
          </p>
        ))}
      </div>
    </ChartShell>
  );
}
