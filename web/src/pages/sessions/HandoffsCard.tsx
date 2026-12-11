import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import { Button, ChartShell, Table } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { HANDOFFS_PATH, type HandoffRow } from "@/lib/cliTwins";

// HandoffsCard - the Sessions area's recorded handoffs, newest first: the web
// twin of `observer handoff list` (T18.3). Like the verb it first links
// handoffs to the target session that booted them. Renders nothing when the
// route is not served.

function SessionCell({ id }: { id?: string }) {
  if (!id) return <span className="text-fg-3">-</span>;
  return (
    <Link to={`/sessions?session=${encodeURIComponent(id)}`} className="font-mono text-accent">
      {id.slice(0, 8)}
    </Link>
  );
}

export function HandoffsCard() {
  const list = useApi<{ handoffs: HandoffRow[]; linked: number }>(HANDOFFS_PATH, { limit: 50 });
  if (!list.data) return null;
  const rows = list.data.handoffs;
  return (
    <ChartShell
      title="Handoffs"
      sub="Sessions handed over to another tool (observer handoff), newest first."
      right={
        <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={() => list.reload()}>
          refresh
        </Button>
      }
    >
      <div className="p-1 text-[11px]">
        {rows.length === 0 ? (
          <p className="text-fg-3">No handoffs recorded yet.</p>
        ) : (
          <Table
            size="sm"
            maxHeight={280}
            stickyHead
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">When</th>
                <th className="py-1 pr-2 font-medium">From</th>
                <th className="py-1 pr-2 font-medium">To</th>
                <th className="py-1 pr-2 font-medium">Carry</th>
                <th className="py-1 pr-2 font-medium">Fork</th>
                <th className="py-1 pr-2 font-medium">Target</th>
                <th className="py-1 font-medium">Doc</th>
              </tr>
            }
          >
            {rows.map((r) => (
              <tr key={r.id} className="border-t border-line-1 text-fg-2">
                <td className="whitespace-nowrap py-1 pr-2">{new Date(r.created_at).toLocaleString()}</td>
                <td className="whitespace-nowrap py-1 pr-2">
                  <SessionCell id={r.source_session_id} /> ({r.source_tool})
                </td>
                <td className="py-1 pr-2">{r.target_tool}</td>
                <td className="py-1 pr-2">{r.carry_mode}</td>
                <td className="py-1 pr-2">{r.fork_message_index ? `msg ${r.fork_message_index}` : r.fork_kind}</td>
                <td className="py-1 pr-2">
                  <SessionCell id={r.target_session_id} />
                </td>
                <td className="break-all py-1 font-mono">{r.delivery_ref}</td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </ChartShell>
  );
}
