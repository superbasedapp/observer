// UsageTelemetryCard - Settings > Account > Usage telemetry (Rahul,
// 2026-12-03): the on/off switch and level, and linked machines. The switch
// goes through the daemon's consent act (POST /api/telemetry/consent, the
// same code as `observer telemetry consent`: purge, server consent sync,
// "collected from" watermark) and takes effect at once, with no restart.
// Linking: one machine makes a link code, the others paste it; the linked
// machines then show together here and on the telemetry server's web page.

import { useState } from "react";
import { Activity, Copy, ExternalLink, Link2 } from "lucide-react";
import { Button, Card, ConfirmButton, Icon, Pill, SegmentedControl, Toggle } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { fmtInt, fmtRelative } from "@/lib/format";
import {
  TELEMETRY_LINK_PATH,
  TELEMETRY_SETTINGS_PATH,
  cleanLinkCode,
  endpointHost,
  machineSystem,
  telemetryPost,
  type TelemetryLinkView,
  type TelemetrySettings,
  type TelemetryTier,
} from "@/lib/telemetryApi";
import { TelemetryControls } from "./TelemetryControls";
import { TelemetryViewTokens } from "./TelemetryViewTokens";

type Line = { tone: "success" | "danger" | "warn"; text: string } | null;

const LEVELS: { value: Exclude<TelemetryTier, "off">; label: string; about: string }[] = [
  { value: "baseline", label: "Standard", about: "Content-free counts, sizes and timings. The default." },
  { value: "enrichment", label: "Enrichment", about: "Reserved for more sharing you opt in to. Today it sends what Standard sends." },
  { value: "deep", label: "Diagnostics", about: "Standard plus shortened, scrubbed command lines and tool arguments, kept 90 days. Only after its own disclosure." },
];

export function UsageTelemetryCard({ readOnly = false }: { readOnly?: boolean }) {
  const st = useApi<TelemetrySettings>(TELEMETRY_SETTINGS_PATH);
  const [busy, setBusy] = useState(false);
  const [line, setLine] = useState<Line>(null);
  const [deepAsk, setDeepAsk] = useState(false);
  const s = st.data;

  const setTier = async (tier: TelemetryTier) => {
    if (!s) return;
    setBusy(true);
    setLine(null);
    try {
      const out = await telemetryPost<{ notes?: string[]; warnings?: string[] }>("/api/telemetry/consent", {
        tier,
        deep_digest: tier === "deep" ? s.deep_digest : undefined,
      });
      const warn = out.warnings?.length ? ` ${out.warnings.join(" ")}` : "";
      setLine({
        tone: warn ? "warn" : "success",
        text: (tier === "off" ? "Usage telemetry is off. Nothing more is sent." : "Usage telemetry is on.") + warn,
      });
      setDeepAsk(false);
    } catch (e: unknown) {
      setLine({ tone: "danger", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      st.reload();
    }
  };

  if (st.status === 404) {
    return (
      <Card title="Usage telemetry" icon={Activity} id="telemetry">
        <p className="text-[12px] text-fg-3">
          This dashboard is not served by the Observer daemon. In a terminal: observer telemetry show, observer telemetry
          consent off or baseline, and observer telemetry link.
        </p>
      </Card>
    );
  }

  const on = !!s?.active;
  const host = endpointHost(s?.endpoint);
  const level = (s && s.tier !== "off" ? s.tier : "baseline") as Exclude<TelemetryTier, "off">;
  return (
    <Card
      title="Usage telemetry"
      icon={Activity}
      id="telemetry"
      actions={
        s && (
          <Toggle
            on={on}
            disabled={busy || readOnly || (!on && s.kill_switch)}
            onChange={(next) => void setTier(next ? (s.tier !== "off" && s.tier !== "deep" ? (s.tier as TelemetryTier) : "baseline") : "off")}
            label={on ? "On" : "Off"}
            ariaLabel="Usage telemetry"
          />
        )
      }
    >
      <div className="space-y-3 text-[12px]" data-testid="usage-telemetry-card" data-state={on ? "on" : "off"}>
        <p className="text-fg-2">
          With usage telemetry on, your machines and your usage show on <span className="font-medium">{host}</span>: link
          your other machines below to see them together from any device and compare sessions, prompts, tool calls and
          tokens over time.
        </p>
        <p className="text-fg-3">
          It sends only content-free counts, sizes and timings, about every 15 minutes, never prompts, code, file paths or
          project names. It is tied to an install id made on this machine, not to your name or email. An organization's
          policy cannot turn it on or change it.
        </p>
        {s?.kill_switch && (
          <p className="text-warn">OBSERVER_TELEMETRY is set in the daemon's environment, which keeps usage telemetry off until it is removed and Observer restarts.</p>
        )}
        {on && s && (
          <div className="space-y-1">
            <span className="text-[11px] font-medium text-fg-3">Level</span>
            <SegmentedControl
              size="sm"
              value={level}
              onChange={(v) => {
                if (v === level || busy || readOnly) return;
                if (v === "deep") setDeepAsk(true);
                else void setTier(v);
              }}
              options={LEVELS.map((l) => ({ value: l.value, label: l.label }))}
            />
            <p className="text-[11px] text-fg-3">{LEVELS.find((l) => l.value === level)?.about}</p>
          </div>
        )}
        {deepAsk && s && (
          <div className="space-y-2 rounded-2 border border-line-2 bg-bg-2 p-3" data-testid="telemetry-deep-ask">
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap text-[11px] text-fg-2">{s.deep_disclosure}</pre>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="primary" loading={busy} onClick={() => void setTier("deep")}>
                I have read this, turn on Diagnostics
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setDeepAsk(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
        {line && (
          <p className={line.tone === "danger" ? "text-danger" : line.tone === "warn" ? "text-warn" : "text-success"} role="status">
            {line.text}
          </p>
        )}
        <p className="text-[11px] text-fg-4">
          Changes take effect at once. The same switch in a terminal: observer telemetry consent off, or consent baseline.
          See what the server holds with observer telemetry data, and delete it with observer telemetry delete --yes.
        </p>
        <LinkedMachines on={on} readOnly={readOnly} />
        {/* Only while telemetry is on, and it fetches on click (TEL-1). */}
        {on && <TelemetryViewTokens readOnly={readOnly} />}
        <TelemetryControls settings={s} readOnly={readOnly} onChanged={st.reload} />
      </div>
    </Card>
  );
}

function LinkedMachines({ on, readOnly }: { on: boolean; readOnly: boolean }) {
  const lv = useApi<TelemetryLinkView>(on ? TELEMETRY_LINK_PATH : null, undefined, [on], { retainErrorOnRefresh: true });
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState("");
  const [line, setLine] = useState<Line>(null);
  const [copied, setCopied] = useState(false);
  const v = lv.data;

  const act = async (path: string, body: unknown, ok: string) => {
    setBusy(true);
    setLine(null);
    try {
      await telemetryPost<TelemetryLinkView>(path, body);
      setLine({ tone: "success", text: ok });
      setCode("");
    } catch (e: unknown) {
      setLine({ tone: "danger", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      lv.reload();
    }
  };
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setLine({ tone: "warn", text: "Copy did not work here: select the code and copy it." });
    }
  };

  return (
    <div className="space-y-2 border-t border-line-1 pt-3" data-testid="telemetry-link">
      <div className="flex items-center gap-1.5 text-[12px] font-semibold text-fg-1">
        <Icon icon={Link2} size="xs" />
        Your machines
      </div>
      {!on ? (
        <p className="text-fg-3">Turn usage telemetry on to link this machine with your others.</p>
      ) : lv.loading && !v ? (
        <p className="text-fg-3">Checking linked machines…</p>
      ) : lv.error && !v ? (
        <p className="text-danger">{lv.error.message}</p>
      ) : v && !v.supported ? (
        <p className="text-fg-3">{v.reason}</p>
      ) : v ? (
        <>
          {v.linked && v.code ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-fg-3">Link code</span>
              <code className="rounded-2 border border-line-2 bg-bg-2 px-2 py-0.5 font-mono text-[12px]" data-testid="telemetry-link-code">
                {v.code}
              </code>
              <Button size="sm" variant="secondary" iconLeft={Copy} onClick={() => void copy(v.code ?? "")}>
                {copied ? "Copied" : "Copy"}
              </Button>
              {v.web_url_with_code && (
                <a
                  href={v.web_url_with_code}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="inline-flex items-center gap-1 rounded-2 border border-accent/40 bg-accent-soft px-2 py-0.5 text-[11px] font-medium text-accent hover:bg-accent/20"
                >
                  Open on the web
                  <Icon icon={ExternalLink} size={11} />
                </a>
              )}
            </div>
          ) : v.linked ? (
            <p className="text-fg-3">This machine is linked. Its link code was made or replaced on another machine; make a new one here to copy it.</p>
          ) : (
            <p className="text-fg-3">
              Make a link code here and paste it on your other machines, or paste a code from one of them. The code shows
              your machines' usage counts on {endpointHost(v.endpoint)} and lets your machines join; it cannot change or
              delete anything.
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <ConfirmButton
              size="sm"
              variant={v.linked ? "secondary" : "primary"}
              armedVariant="primary"
              disabled={busy || readOnly}
              loading={busy}
              onConfirm={() => void act("/api/telemetry/link/new", {}, "A new link code is ready. Any earlier code no longer works.")}
              confirmLabel={v.linked ? "Replace the code?" : "Make a code?"}
              armedNote={v.linked ? "The current code stops working; your linked machines stay linked." : "Creates a link code for this machine."}
            >
              {v.linked ? "New code" : "Make a link code"}
            </ConfirmButton>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="sbl-XXXXX-XXXXX-XXXXX-XXXXX"
              aria-label="Link code from another machine"
              spellCheck={false}
              autoComplete="off"
              className="h-7 min-w-[220px] flex-1 rounded-2 border border-line-2 bg-bg-1 px-2 font-mono text-[12px] text-fg-1 focus:border-accent focus:outline-none"
              disabled={busy || readOnly}
            />
            <Button
              size="sm"
              variant="secondary"
              disabled={busy || readOnly || cleanLinkCode(code) === ""}
              onClick={() => void act("/api/telemetry/link/join", { code: cleanLinkCode(code) }, "This machine is linked.")}
            >
              Link with code
            </Button>
            {v.linked && (
              <ConfirmButton
                size="sm"
                variant="ghost"
                disabled={busy || readOnly}
                onConfirm={() => void act("/api/telemetry/link/leave", {}, "This machine is no longer linked.")}
                confirmLabel="Unlink this machine?"
                armedNote="Its own usage telemetry is unchanged."
              >
                Unlink
              </ConfirmButton>
            )}
          </div>
          {line && (
            <p className={line.tone === "danger" ? "text-danger" : line.tone === "warn" ? "text-warn" : "text-success"} role="status">
              {line.text}
            </p>
          )}
          {v.linked && v.machines.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]" data-testid="telemetry-link-machines">
                <caption className="pb-1 text-left text-[11px] text-fg-3">Last {v.days ?? 30} days</caption>
                <thead className="text-fg-3">
                  <tr>
                    <th scope="col" className="py-1 pr-3 text-left font-medium">Machine</th>
                    <th scope="col" className="py-1 pr-3 text-left font-medium">System</th>
                    <th scope="col" className="py-1 pr-3 text-left font-medium">Last seen</th>
                    <th scope="col" className="py-1 pr-3 text-right font-medium">Active days</th>
                    <th scope="col" className="py-1 pr-3 text-right font-medium">Sessions</th>
                    <th scope="col" className="py-1 pr-3 text-right font-medium">Prompts</th>
                    <th scope="col" className="py-1 pr-3 text-right font-medium">Tool calls</th>
                    <th scope="col" className="py-1 pr-3 text-right font-medium">Tokens</th>
                    <th scope="col" className="py-1 text-right font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {v.machines.map((m) => (
                    <tr key={m.install_id} className="border-t border-line-1">
                      <td className="py-1 pr-3 font-mono">
                        {m.install_id}
                        {m.this && (
                          <Pill variant="info" case="none" className="ml-1.5">
                            This machine
                          </Pill>
                        )}
                      </td>
                      <td className="py-1 pr-3">{machineSystem(m)}</td>
                      <td className="py-1 pr-3">{m.last_seen ? fmtRelative(m.last_seen) : "-"}</td>
                      <td className="py-1 pr-3 text-right tabular-nums">{fmtInt(m.active_days)}</td>
                      <td className="py-1 pr-3 text-right tabular-nums">{fmtInt(m.sessions)}</td>
                      <td className="py-1 pr-3 text-right tabular-nums">{fmtInt(m.prompt_cycles)}</td>
                      <td className="py-1 pr-3 text-right tabular-nums">{fmtInt(m.tool_calls)}</td>
                      <td className="py-1 pr-3 text-right tabular-nums">{fmtInt(m.tokens)}</td>
                      <td className="py-1 text-right">
                        {!m.this && (
                          <ConfirmButton
                            size="sm"
                            variant="ghost"
                            disabled={busy || readOnly}
                            onConfirm={() => void act("/api/telemetry/link/remove", { install_id: m.install_id }, `Removed ${m.install_id}.`)}
                            confirmLabel="Remove?"
                            armedNote="If you did not mean to share the code, make a new one too."
                          >
                            Remove
                          </ConfirmButton>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}
