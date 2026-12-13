// TelemetryViewTokens - "See your own telemetry" on the usage telemetry card
// (Rahul, 2026-12-09: users see only their own telemetry, on the public
// telemetry server, protected with their own token). "Open my telemetry"
// asks the daemon for a one-day view token (POST
// /api/telemetry/view-token/create, the same code as `observer telemetry
// view-token create`) and opens the server's page with the token in the URL
// fragment, which the browser never sends to the server. The list and Revoke
// are the twins of `view-token ls` and `view-token revoke`.
//
// The card mounts this panel only while usage telemetry is on, and the panel
// asks the daemon for nothing until the person clicks (TEL-1): listing the
// tokens talks to the telemetry server, so opening Settings never does.

import { useState } from "react";
import { BarChart3, ExternalLink } from "lucide-react";
import { Button, ConfirmButton, Icon, Pill, SegmentedControl } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { fmtRelative } from "@/lib/format";
import { TELEMETRY_VIEW_PATH, endpointHost, type TelemetryViewMinted, type TelemetryViewState } from "@/lib/telemetryApi";
import { telemetryPost } from "@/lib/telemetryWrite";

type Line = { tone: "success" | "danger" | "warn"; text: string } | null;

export function TelemetryViewTokens({ readOnly }: { readOnly: boolean }) {
  // listed: the person asked to see the tokens (or made one); only then is
  // the list fetched.
  const [listed, setListed] = useState(false);
  const st = useApi<TelemetryViewState>(listed ? TELEMETRY_VIEW_PATH : null, undefined, [listed], { retainErrorOnRefresh: true });
  const [scope, setScope] = useState<"install" | "group">("install");
  const [busy, setBusy] = useState(false);
  const [line, setLine] = useState<Line>(null);
  const [fallback, setFallback] = useState<string | null>(null);
  const v = st.data;

  const open = async () => {
    setBusy(true);
    setLine(null);
    setFallback(null);
    // Open the tab now, inside the click, so a popup blocker lets it through;
    // it gets its address once the token exists.
    const tab = window.open("about:blank", "_blank");
    try {
      const m = await telemetryPost<TelemetryViewMinted>("/api/telemetry/view-token/create", { scope });
      if (!m.open_url) {
        tab?.close();
        setLine({ tone: "warn", text: m.reason ?? "This telemetry server does not offer a web view yet." });
        return;
      }
      if (tab) {
        tab.opener = null;
        tab.location.href = m.open_url;
        setLine({ tone: "success", text: `Opened your telemetry in a new tab. The token (id ${m.info.id}) works for one day; Sign out there or Revoke here ends it.` });
      } else {
        setFallback(m.open_url);
        setLine({ tone: "warn", text: "Your browser blocked the new tab. Use the link below; it works for one day." });
      }
    } catch (e: unknown) {
      tab?.close();
      setLine({ tone: "danger", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      if (listed) st.reload();
      else setListed(true);
    }
  };

  const revoke = async (body: { id?: string; all?: boolean }, ok: string) => {
    setBusy(true);
    setLine(null);
    try {
      await telemetryPost("/api/telemetry/view-token/revoke", body);
      setLine({ tone: "success", text: ok });
      setFallback(null);
    } catch (e: unknown) {
      setLine({ tone: "danger", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      st.reload();
    }
  };

  const live = (v?.tokens ?? []).filter((t) => t.status === "live");
  return (
    <div className="space-y-2 border-t border-line-1 pt-3" data-testid="telemetry-view">
      <div className="flex items-center gap-1.5 text-[12px] font-semibold text-fg-1">
        <Icon icon={BarChart3} size="xs" />
        See your own telemetry
      </div>
      {listed && st.loading && !v ? (
        <p className="text-fg-3">Checking…</p>
      ) : listed && st.error && !v ? (
        <p className="text-danger">{st.error.message}</p>
      ) : v && !v.supported ? (
        <p className="text-fg-3">{v.reason}</p>
      ) : v || !listed ? (
        <>
          <p className="text-fg-3">
            Open a page on {v ? endpointHost(v.endpoint) : "the telemetry server"} with your own usage telemetry: your machines, models and tools,
            errors, your raw events, and reports you can export. It uses a read-only token this machine makes; it shows
            only your telemetry and expires after a day.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <SegmentedControl
              size="sm"
              value={scope}
              onChange={(s) => setScope(s as "install" | "group")}
              options={[
                { value: "install", label: "This machine" },
                { value: "group", label: "My linked machines" },
              ]}
            />
            <Button size="sm" variant="primary" iconRight={ExternalLink} loading={busy} disabled={busy || readOnly} onClick={() => void open()}>
              Open my telemetry
            </Button>
            {!listed && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => setListed(true)} data-testid="telemetry-view-list">
                Show my view tokens
              </Button>
            )}
            {live.length > 1 && (
              <ConfirmButton
                size="sm"
                variant="ghost"
                disabled={busy || readOnly}
                onConfirm={() => void revoke({ all: true }, "Every view token of this machine is revoked.")}
                confirmLabel="Revoke all?"
                armedNote="Every browser signed in with one of them sees nothing more."
              >
                Revoke all
              </ConfirmButton>
            )}
          </div>
          {fallback && (
            <a
              href={fallback}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex items-center gap-1 text-[12px] text-accent underline"
              data-testid="telemetry-view-fallback"
            >
              Open my telemetry <Icon icon={ExternalLink} size={11} />
            </a>
          )}
          {v && v.tokens.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-[11px]" data-testid="telemetry-view-tokens">
                <thead className="text-fg-3">
                  <tr>
                    <th className="py-1 pr-3 text-left font-medium">Token</th>
                    <th className="py-1 pr-3 text-left font-medium">Shows</th>
                    <th className="py-1 pr-3 text-left font-medium">Status</th>
                    <th className="py-1 pr-3 text-left font-medium">Expires</th>
                    <th className="py-1 pr-3 text-left font-medium">Last used</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {v.tokens.map((t) => (
                    <tr key={t.id} className="border-t border-line-1">
                      <td className="py-1 pr-3 font-mono">{t.id}</td>
                      <td className="py-1 pr-3">{t.scope === "group" ? "Linked machines" : "This machine"}</td>
                      <td className="py-1 pr-3">
                        <Pill variant={t.status === "live" ? "success" : "neutral"} case="none">
                          {t.status}
                        </Pill>
                      </td>
                      <td className="py-1 pr-3">{fmtRelative(t.expires_at)}</td>
                      <td className="py-1 pr-3">{t.last_used_at ? fmtRelative(t.last_used_at) : "-"}</td>
                      <td className="py-1 text-right">
                        {t.status === "live" && (
                          <ConfirmButton
                            size="sm"
                            variant="ghost"
                            disabled={busy || readOnly}
                            onConfirm={() => void revoke({ id: t.id }, `Revoked ${t.id}.`)}
                            confirmLabel="Revoke?"
                            armedNote="A browser signed in with it sees nothing more."
                          >
                            Revoke
                          </ConfirmButton>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {line && (
            <p className={line.tone === "danger" ? "text-danger" : line.tone === "warn" ? "text-warn" : "text-success"} role="status">
              {line.text}
            </p>
          )}
          <p className="text-[11px] text-fg-4">
            In a terminal: observer telemetry view-token create (--group for your linked machines), view-token ls, and
            view-token revoke.
          </p>
        </>
      ) : null}
    </div>
  );
}
