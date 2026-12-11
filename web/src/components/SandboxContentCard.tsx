// SandboxContentCard.tsx - Terminals > Sandbox settings: the signed sandbox
// content (the container driver's default image descriptor and the Windows
// driver's MXC file manifest). The web twin of `observer sandbox content
// status` and `observer sandbox content fetch`: the same lines the verbs
// print. A kind is fetched only while its driver is active, from the one
// source this machine's enrolment allows; a failed fetch keeps the
// last-known-good. Renders nothing when the route is not served.

import { useState } from "react";
import { CloudDownload, RefreshCw } from "lucide-react";
import { Button } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { SANDBOX_CONTENT_FETCH_PATH, SANDBOX_CONTENT_STATUS_PATH, postSandboxTwin, type SandboxContentReply } from "@/lib/cliTwinsSandbox";

export function SandboxContentCard() {
  const status = useApi<SandboxContentReply>(SANDBOX_CONTENT_STATUS_PATH);
  const [fetched, setFetched] = useState<SandboxContentReply | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  if (!status.data) return null;
  const active = status.data.kinds.some((k) => k.active);

  async function fetchNow() {
    setBusy(true);
    setErr("");
    try {
      setFetched(await postSandboxTwin<SandboxContentReply>(SANDBOX_CONTENT_FETCH_PATH, {}));
      status.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2 rounded-2 border border-line-1 p-3 text-[12px]" data-testid="sandbox-content-card">
      <div className="flex items-center justify-between gap-2">
        <p className="font-medium text-fg-1">Signed sandbox content</p>
        <span className="flex gap-2">
          <Button size="sm" variant="secondary" iconLeft={RefreshCw} onClick={() => status.reload()}>
            refresh
          </Button>
          <Button size="sm" variant="secondary" iconLeft={CloudDownload} loading={busy} disabled={!active} onClick={() => void fetchNow()}>
            Fetch now
          </Button>
        </span>
      </div>
      <p className="text-[11px] text-fg-3">
        {active ? "Fetches the kinds whose driver is active, from your org's mirror or the vendor feed." : "No driver that uses signed content is active, so nothing is fetched."}
      </p>
      {err && (
        <p className="text-danger" role="alert">
          {err}
        </p>
      )}
      <ul className="space-y-0.5 font-mono text-[11px] text-fg-2">
        {(status.data.lines ?? []).map((l) => (
          <li key={l} className="break-words">
            {l}
          </li>
        ))}
      </ul>
      {fetched && (
        <div className="space-y-1">
          {fetched.error && <p className="text-danger">{fetched.error}</p>}
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-2 bg-bg-2 p-2 font-mono text-[11px] text-fg-2">{(fetched.lines ?? []).join("\n")}</pre>
        </div>
      )}
    </div>
  );
}
