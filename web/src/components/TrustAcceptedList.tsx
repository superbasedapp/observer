import { useState } from "react";
import { fetchJSON, apiReason } from "@/lib/api";
import { reasonLine, trustPath, type TrustReply } from "@/lib/trustChip";
import { TRUST_REVOKE_PATH, postTwin } from "@/lib/cliTwins";

// TrustAcceptedList - the trust chip's accepted commands, each with Revoke:
// the web twin of `observer security trust revoke <digest> --dir <dir>`
// (T18.3). Revoking withdraws the accept, so the next launch asks about the
// command again. After a revoke it re-reads the check and hands the reply up.

export function TrustAcceptedList({
  dir,
  reply,
  onReply,
}: {
  dir: string;
  reply: TrustReply | null;
  onReply: (r: TrustReply | null) => void;
}) {
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const accepted = (reply?.reasons ?? []).filter((r) => r.accepted && !!r.digest);
  if (!dir || accepted.length === 0) return null;

  async function revoke(digest: string) {
    setBusy(digest);
    setErr("");
    try {
      await postTwin(TRUST_REVOKE_PATH, { dir, digest });
      onReply(await fetchJSON<TrustReply>(trustPath(dir)));
    } catch (e) {
      setErr(apiReason(e) || "The revoke did not go through.");
    } finally {
      setBusy("");
    }
  }

  return (
    <details data-testid="trust-accepted" className="mt-1.5 text-fg-2">
      <summary className="cursor-pointer font-medium">Accepted ({accepted.length})</summary>
      <ul className="mt-1 space-y-1.5">
        {accepted.map((r) => (
          <li key={r.digest} className="rounded-2 border border-fg-3/20 bg-overlay-1 px-2 py-1">
            <div className="font-mono break-all">{reasonLine(r)}</div>
            <button
              type="button"
              className="mt-1 rounded-2 border border-fg-3/30 px-1.5 py-0.5 disabled:opacity-50"
              disabled={busy !== ""}
              onClick={() => void revoke(r.digest as string)}
            >
              {busy === r.digest ? "Revoking" : "Revoke accept"}
            </button>
          </li>
        ))}
      </ul>
      {err && <p className="mt-1 text-danger">{err}</p>}
    </details>
  );
}
