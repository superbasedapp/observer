import { useState } from "react";
import { Eye, RefreshCw, Shrink } from "lucide-react";
import { Button, ChartShell, Table, confirmDialog } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  PROCESS_COMPACT_PATH,
  PROCESS_STATS_PATH,
  PROCESS_STATUS_PATH,
  fmtBytesShort,
  postTwin,
  type ProcessCompactReply,
  type ProcessStatsReply,
  type ProcessStatusReply,
} from "@/lib/cliTwins";

// ProcessCaptureStatusCard - Settings > process capture: the web twin of
// `observer process status`, `observer process stats` and `observer process
// compact` (T18.3). Compact applies the capture limits to stored rows of idle
// sessions (rollups, then delete); Preview is its --dry-run and writes
// nothing. Renders nothing when the routes are not served.

export function ProcessCaptureStatusCard() {
  const status = useApi<ProcessStatusReply>(PROCESS_STATUS_PATH);
  const stats = useApi<ProcessStatsReply>(PROCESS_STATS_PATH);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ProcessCompactReply | null>(null);
  const [err, setErr] = useState("");
  if (!status.data) return null;
  const st = status.data;

  async function compact(dryRun: boolean) {
    if (!dryRun) {
      const ok = await confirmDialog({
        title: "Compact stored process rows?",
        body: [
          "For each idle session, rows the current capture limits would not keep are rolled up and deleted.",
          "Findings, failures, side effects and tool-linked runs are never deleted. Run Preview first to see what changes.",
        ],
        confirmLabel: "Compact",
        tone: "danger",
      });
      if (!ok) return;
    }
    setBusy(true);
    setErr("");
    try {
      setResult(await postTwin<ProcessCompactReply>(PROCESS_COMPACT_PATH, { dry_run: dryRun }));
      if (!dryRun) {
        status.reload();
        stats.reload();
      }
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const sessions = stats.data?.sessions ?? [];
  return (
    <ChartShell
      title="Process capture status"
      sub={`Capture ${st.enabled ? "on" : "off"} · backend ${st.backend} · retention ${st.retention_days} days`}
      right={
        <Button
          variant="secondary"
          size="sm"
          iconLeft={RefreshCw}
          onClick={() => {
            status.reload();
            stats.reload();
          }}
        >
          refresh
        </Button>
      }
    >
      <div className="space-y-2 p-1 text-[11px]">
        <p className="text-fg-2">
          {st.total} process rows · {st.attributed} attributed · {st.unattributed} unattributed
          {st.derived > 0 && <> · {st.derived} derived from tool records</>}
          {st.long_running_children > 0 && <> · {st.long_running_children} long-running children still alive</>}
          {st.recent_findings > 0 && <> · {st.recent_findings} findings in the last 24h</>}
        </p>
        {st.ebpf_available === false && (
          <p className="text-warn">eBPF capture is not available to this process; capture uses polling and can miss short commands.</p>
        )}
        {stats.data && (
          <p className="text-fg-3">
            Capture limits {stats.data.capture_enabled ? "on" : "off"} · per tool call {stats.data.budget.per_tool_call ?? 0} · per
            session {stats.data.budget.per_session ?? 0} · per minute {stats.data.budget.per_minute ?? 0}
          </p>
        )}
        {sessions.length > 0 && (
          <Table
            size="sm"
            maxHeight={240}
            stickyHead
            tableClassName="font-mono"
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Session</th>
                <th className="py-1 pr-2 font-medium">Rows</th>
                <th className="py-1 pr-2 font-medium">Size</th>
                <th className="py-1 pr-2 font-medium">Rollups</th>
                <th className="py-1 font-medium">Under current limits</th>
              </tr>
            }
          >
            {sessions.map((s) => (
              <tr key={s.session_id} className="border-t border-line-1 text-fg-2">
                <td className="py-1 pr-2">{s.session_id.slice(0, 14)}</td>
                <td className="py-1 pr-2">{s.rows}</td>
                <td className="py-1 pr-2">{fmtBytesShort(s.bytes_estimate)}</td>
                <td className="py-1 pr-2">{s.rollup_rows}</td>
                <td className="py-1">
                  {s.replay_error
                    ? s.replay_error
                    : s.if_replayed
                      ? `keeps ${s.if_replayed.rows_kept}, ${s.if_replayed.rows_removed} into ${s.if_replayed.rollup_groups} rollups`
                      : "-"}
                </td>
              </tr>
            ))}
          </Table>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" iconLeft={Eye} loading={busy} onClick={() => void compact(true)}>
            Preview compact
          </Button>
          <Button size="sm" variant="danger" iconLeft={Shrink} loading={busy} onClick={() => void compact(false)}>
            Compact
          </Button>
          <span className="text-fg-3">Freed space stays in the database file until a reclaim.</span>
        </div>
        {err && <p className="text-danger">{err}</p>}
        {result && (
          <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-2 bg-overlay-1 p-2 font-mono text-fg-2">
            {result.output}
            {result.error ? `\n${result.error}` : ""}
          </pre>
        )}
      </div>
    </ChartShell>
  );
}
