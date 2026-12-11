import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { Button, Tooltip } from "@/components/primitives";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { apiCache } from "@/lib/useApi";

// ReloadConfigButton - the Settings header's "Reload config": the web twin of
// `observer config reload` (T18). POST /api/config/reload asks the daemon to
// re-read config.toml (after a hand edit of the file); it changes no value
// itself. The answer says whether this process has a reload hook wired.

export function ReloadConfigButton() {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  async function reload() {
    setBusy(true);
    setNote("");
    try {
      const out = await fetchJSON<{ reloaded: boolean; wired: boolean }>("/api/config/reload", undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: "{}",
      });
      setNote(out.reloaded ? "Reloaded config.toml." : "This dashboard process cannot reload the config; restart the daemon instead.");
      apiCache.refetchActive();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="inline-flex items-center gap-2">
      {note && (
        <span role="status" className="text-[11px] text-fg-3">
          {note}
        </span>
      )}
      <Tooltip content="Re-read config.toml after you edited the file by hand. Changes no value itself.">
        <Button size="sm" iconLeft={RefreshCw} loading={busy} onClick={() => void reload()}>
          Reload config
        </Button>
      </Tooltip>
    </span>
  );
}
