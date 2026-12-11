import { useState } from "react";
import { RefreshCw, Trash2 } from "lucide-react";
import { Button, ChartShell, Select, Table, confirmDialog } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  MCP_AUDIT_DENIED_PATH,
  MCP_AUDIT_LIST_PATH,
  MCP_AUDIT_PURGE_PATH,
  MCP_AUDIT_STATS_PATH,
  MCP_AUDIT_TOP_PATHS_PATH,
  fmtBytesShort,
  postTwin,
  type McpAuditRow,
  type McpAuditStats,
  type McpAuditTopPath,
} from "@/lib/cliTwins";

// McpRetrievalLogCard - Settings > Storage: the MCP retrieval tools' call log
// (the mcp_audit table). The web twin of `observer mcp-audit list | denied |
// stats | top-paths | purge` (T18.3): every read and the purge run the same
// internal/mcp/audit functions the verbs run. Renders nothing when the route
// is not served (the MCP server component inactive).

const WINDOWS = [
  { value: "1h", label: "Last hour" },
  { value: "24h", label: "Last 24 hours" },
  { value: "168h", label: "Last 7 days" },
  { value: "0", label: "All time" },
];

const PURGE_WINDOWS = [
  { value: "168h", label: "older than 7 days" },
  { value: "720h", label: "older than 30 days" },
  { value: "2160h", label: "older than 90 days" },
];

type View = "list" | "denied" | "top-paths";

export function McpRetrievalLogCard() {
  const [since, setSince] = useState("24h");
  const [view, setView] = useState<View>("list");
  const [purgeAge, setPurgeAge] = useState("720h");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const params = { since };
  const stats = useApi<McpAuditStats>(MCP_AUDIT_STATS_PATH, params, [since]);
  const list = useApi<McpAuditRow[]>(view === "top-paths" ? null : view === "denied" ? MCP_AUDIT_DENIED_PATH : MCP_AUDIT_LIST_PATH, params, [since, view]);
  const top = useApi<McpAuditTopPath[]>(view === "top-paths" ? MCP_AUDIT_TOP_PATHS_PATH : null, params, [since, view]);
  if (!stats.data) return null;
  const s = stats.data;

  async function purge() {
    const label = PURGE_WINDOWS.find((w) => w.value === purgeAge)?.label ?? purgeAge;
    const ok = await confirmDialog({
      title: "Delete MCP log rows?",
      body: [`Every MCP retrieval log row ${label} is deleted from this machine.`, "This cannot be undone."],
      confirmLabel: "Delete rows",
      tone: "danger",
    });
    if (!ok) return;
    setBusy(true);
    setNote("");
    try {
      const out = await postTwin<{ deleted: number }>(MCP_AUDIT_PURGE_PATH, { older_than: purgeAge, confirm: true });
      setNote(`Deleted ${out.deleted} row(s).`);
      stats.reload();
      list.reload();
      top.reload();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const byTool = Object.entries(s.ByTool ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <ChartShell
      title="MCP retrieval log"
      sub="Each call an AI tool made to Observer's MCP retrieval tools (file, symbol, relation and stash lookups), with why a call was denied."
      right={
        <Button
          variant="secondary"
          size="sm"
          iconLeft={RefreshCw}
          onClick={() => {
            stats.reload();
            list.reload();
            top.reload();
          }}
        >
          refresh
        </Button>
      }
    >
      <div className="space-y-2 p-1 text-[11px]">
        <div className="flex flex-wrap items-center gap-2">
          <Select aria-label="Window" value={since} onChange={(e) => setSince(e.target.value)} options={WINDOWS} />
          <Select
            aria-label="View"
            value={view}
            onChange={(e) => setView(e.target.value as View)}
            options={[
              { value: "list", label: "Recent calls" },
              { value: "denied", label: "Denied calls" },
              { value: "top-paths", label: "Most requested paths" },
            ]}
          />
          <span className="text-fg-3">
            {s.Total} calls · {s.OK} ok · {s.Denied} denied · {s.Truncated} truncated
            {byTool.length > 0 && <> · {byTool.map(([t, n]) => `${t} ${n}`).join(" · ")}</>}
          </span>
        </div>
        {view === "top-paths" ? (
          <Table
            size="sm"
            maxHeight={280}
            stickyHead
            tableClassName="font-mono"
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Path</th>
                <th className="py-1 pr-2 font-medium">Calls</th>
                <th className="py-1 pr-2 font-medium">OK</th>
                <th className="py-1 pr-2 font-medium">Denied</th>
                <th className="py-1 font-medium">Bytes</th>
              </tr>
            }
          >
            {(top.data ?? []).map((p) => (
              <tr key={p.Path} className="border-t border-line-1 text-fg-2">
                <td className="break-all py-1 pr-2">{p.Path}</td>
                <td className="py-1 pr-2">{p.Calls}</td>
                <td className="py-1 pr-2">{p.OKCalls}</td>
                <td className="py-1 pr-2">{p.DeniedCalls}</td>
                <td className="py-1">{fmtBytesShort(p.TotalBytes)}</td>
              </tr>
            ))}
          </Table>
        ) : (list.data ?? []).length === 0 ? (
          <p className="text-fg-3">No calls in this window.</p>
        ) : (
          <Table
            size="sm"
            maxHeight={280}
            stickyHead
            tableClassName="font-mono"
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Time</th>
                <th className="py-1 pr-2 font-medium">Tool</th>
                <th className="py-1 pr-2 font-medium">Session</th>
                <th className="py-1 pr-2 font-medium">OK</th>
                <th className="py-1 pr-2 font-medium">Bytes</th>
                <th className="py-1 pr-2 font-medium">Path</th>
                <th className="py-1 font-medium">Reason</th>
              </tr>
            }
          >
            {(list.data ?? []).map((r, i) => (
              <tr key={`${r.Ts}-${i}`} className="border-t border-line-1 text-fg-2">
                <td className="whitespace-nowrap py-1 pr-2">{new Date(r.Ts).toLocaleString()}</td>
                <td className="py-1 pr-2">{r.Tool}</td>
                <td className="py-1 pr-2">{r.SessionID ? r.SessionID.slice(0, 12) : "-"}</td>
                <td className={r.ResponseOK ? "py-1 pr-2" : "py-1 pr-2 text-danger"}>{r.ResponseOK ? "yes" : "no"}</td>
                <td className="py-1 pr-2">{fmtBytesShort(r.ResponseBytes)}</td>
                <td className="break-all py-1 pr-2">{r.PathRequested || "-"}</td>
                <td className="py-1">{r.ResponseOK ? "-" : r.Reason || "-"}</td>
              </tr>
            ))}
          </Table>
        )}
        <div className="flex flex-wrap items-center gap-2 border-t border-line-1 pt-2">
          <span className="text-fg-3">Delete rows</span>
          <Select aria-label="Delete rows older than" value={purgeAge} onChange={(e) => setPurgeAge(e.target.value)} options={PURGE_WINDOWS} />
          <Button variant="danger" size="sm" iconLeft={Trash2} loading={busy} onClick={() => void purge()}>
            Delete
          </Button>
          {note && (
            <span role="status" className="text-fg-3">
              {note}
            </span>
          )}
        </div>
      </div>
    </ChartShell>
  );
}
