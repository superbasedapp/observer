import { useState } from "react";
import { Link } from "react-router-dom";
import { LockOpen, RefreshCw } from "lucide-react";
import { Button, ChartShell, ConfirmButton, Table } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { SESSION_HOLDS_PATH, SESSION_RELEASE_PATH, postTwin, type SessionHoldsReply } from "@/lib/cliTwins";

// HeldSessionsCard - Settings > Storage, retention: the sessions this machine
// keeps past node retention. The web twin of `observer sessions holds` and
// `observer sessions release` (T18.3). Holds are placed from a session's
// detail page. Renders nothing when the route is not served.

export function HeldSessionsCard() {
  const holds = useApi<SessionHoldsReply>(SESSION_HOLDS_PATH);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  if (!holds.data) return null;

  async function release(id: string) {
    setBusy(id);
    setErr("");
    try {
      await postTwin(SESSION_RELEASE_PATH, { session_id: id });
      holds.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const rows = holds.data.holds;
  return (
    <ChartShell
      title="Held sessions"
      sub={holds.data.note}
      right={
        <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={() => holds.reload()}>
          refresh
        </Button>
      }
    >
      <div className="p-1 text-[11px]">
        {err && <p className="mb-1 text-danger">{err}</p>}
        {rows.length === 0 ? (
          <p className="text-fg-3">No held sessions. Hold one from its session page.</p>
        ) : (
          <Table
            size="sm"
            head={
              <tr>
                <th className="py-1 pr-2 font-medium">Session</th>
                <th className="py-1 pr-2 font-medium">Held at</th>
                <th className="py-1 pr-2 font-medium">Note</th>
                <th className="py-1 font-medium" />
              </tr>
            }
          >
            {rows.map((h) => (
              <tr key={h.session_id} className="border-t border-line-1 text-fg-2">
                <td className="py-1 pr-2 font-mono">
                  {h.exists ? (
                    <Link to={`/sessions?session=${encodeURIComponent(h.session_id)}`} className="text-accent">
                      {h.session_id}
                    </Link>
                  ) : (
                    <span>{h.session_id} (no rows left)</span>
                  )}
                </td>
                <td className="whitespace-nowrap py-1 pr-2">{new Date(h.held_at).toLocaleString()}</td>
                <td className="py-1 pr-2">{h.note || "-"}</td>
                <td className="py-1 text-right">
                  <ConfirmButton
                    size="sm"
                    variant="secondary"
                    iconLeft={LockOpen}
                    loading={busy === h.session_id}
                    confirmLabel="Release?"
                    armedNote="Node retention may delete this session on its next pass."
                    onConfirm={() => void release(h.session_id)}
                  >
                    Release
                  </ConfirmButton>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </ChartShell>
  );
}
