// SandholdOpen is the SandHold card's "Open in SandHold" button: the daemon
// asks the connected node for a portal sign-in link with the connection it
// already has (POST /api/terminal/sandbox/sandhold/open), and the new tab
// goes there. The tab is opened inside the click, so a popup blocker lets
// it open, and sent on once the answer arrives (closed on a refusal). Only
// the one-minute link reaches this page: never the key or a token.

import { useState } from "react";
import { fetchJSON, ApiError } from "@/lib/api";
import { OPEN_PATH, openHelp, openTarget, type SandholdOpenAnswer } from "@/lib/sandholdOpen";

export function SandholdOpen({ node, via, token }: { node?: string; via?: string; token: string }) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<{ error: string; fix?: string } | null>(null);
  if (!node || !/^https?:\/\//.test(node)) return null;

  async function open() {
    setBusy(true);
    setNote("");
    setErr(null);
    // Not window.open(url, "_blank", "noopener"): with noopener the browser
    // returns null, so this page could neither send the tab on once the
    // link arrives nor close it on a refusal. Setting opener to null on the
    // blank tab, before it ever loads the portal, cuts the same link back
    // to this page (the portal cannot reach window.opener), which is all
    // noopener does for a tab opened this way; the referrer is not sent
    // either, since the tab is sent on by assigning location from a blank page.
    const tab = window.open("", "_blank");
    if (tab) tab.opener = null;
    try {
      const a = await fetchJSON<SandholdOpenAnswer>(OPEN_PATH, undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Observer-Confirm": token },
        body: "{}",
      });
      const to = openTarget(a, node);
      if (!to) {
        tab?.close();
        setErr({ error: "The node answered with a link that is not its own portal; it was not opened." });
        return;
      }
      const older = !a.signed_in && a.note ? a.note : "";
      if (tab) {
        tab.location.href = to;
        setNote(older);
      } else {
        setNote(
          [older, "Your browser blocked the new tab. Allow pop-ups for this page, then press Open in SandHold again."]
            .filter(Boolean)
            .join(" "),
        );
      }
    } catch (e) {
      tab?.close();
      if (e instanceof ApiError) {
        let body: { error?: string; fix?: string } = {};
        try {
          body = JSON.parse(e.body) as { error?: string; fix?: string };
        } catch {
          body = {};
        }
        setErr({ error: body.error || e.message, fix: body.fix });
      } else {
        setErr({ error: e instanceof Error ? e.message : String(e) });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-1">
      <button
        type="button"
        className="text-[11px] text-accent hover:underline disabled:opacity-60"
        onClick={() => void open()}
        disabled={busy || !token}
        title={openHelp(via)}
      >
        {busy ? "Opening SandHold" : "Open in SandHold"}
      </button>
      <p className="text-[11px] text-fg-3">{openHelp(via)}</p>
      {note && (
        <p className="text-[11px] text-warn" role="status">
          {note}
        </p>
      )}
      {err && (
        <p className="text-[11px] text-warn" role="alert">
          {err.error}
          {err.fix && <span className="text-fg-3"> To fix: {err.fix}</span>}
        </p>
      )}
    </div>
  );
}
