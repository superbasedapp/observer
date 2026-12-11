import { useState } from "react";
import { Lock, LockOpen } from "lucide-react";
import { Button, ConfirmButton, Tooltip } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  SESSION_HOLD_PATH,
  SESSION_HOLDS_PATH,
  SESSION_RELEASE_PATH,
  postTwin,
  type SessionHoldsReply,
} from "@/lib/cliTwins";

// SessionHoldButton - the session detail page's retention hold: the web twin
// of `observer sessions hold <id>` and `observer sessions release <id>`
// (T18.3). A hold keeps the session past this machine's retention; it saves
// nothing on an org server. Renders nothing when the route is not served.

export function SessionHoldButton({ sessionId }: { sessionId: string }) {
  const holds = useApi<SessionHoldsReply>(SESSION_HOLDS_PATH);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  if (!holds.data) return null;
  const held = holds.data.holds.some((h) => h.session_id === sessionId);

  async function act(path: string) {
    setBusy(true);
    setNote("");
    try {
      await postTwin(path, { session_id: sessionId });
      holds.reload();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="inline-flex items-center gap-2">
      {held ? (
        <ConfirmButton
          size="sm"
          variant="secondary"
          iconLeft={LockOpen}
          loading={busy}
          confirmLabel="Release hold?"
          armedNote="Node retention may delete this session on its next pass."
          onConfirm={() => void act(SESSION_RELEASE_PATH)}
        >
          Release hold
        </ConfirmButton>
      ) : (
        <Tooltip content={holds.data.note}>
          <Button size="sm" variant="secondary" iconLeft={Lock} loading={busy} onClick={() => void act(SESSION_HOLD_PATH)}>
            Hold
          </Button>
        </Tooltip>
      )}
      {note && (
        <span role="status" className="text-[11px] text-danger">
          {note}
        </span>
      )}
    </span>
  );
}
