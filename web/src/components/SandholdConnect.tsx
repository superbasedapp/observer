// SandholdConnect.tsx is the SandHold card of the Sandbox isolation settings
// (Terminals > Settings > Sandboxes): where this machine stands with its
// SandHold node, the Use SandHold, Connect, Disconnect and Open in SandHold
// buttons, Agree for a project (sandboxHosted/SandholdCardConsent.tsx), and
// the editor for [terminal.sandbox.sandhold] (template, box_binary,
// timeout_seconds, max_lifetime_seconds, allow_pause). The settings card
// mounts it with one line and owns the save; this card only edits its own
// block. Until a [components] block selects
// terminals.sandbox.sandhold (the row is beta and off in every distro) the
// card shows only Use SandHold, which turns it on after showing the list of
// changes (SandholdUse.tsx).
//
// Connect asks the daemon to start the node's browser sign-in, the same one
// `observer sandbox connect` runs; the card shows the code, opens the node's
// approval page in a new tab, and asks every few seconds until the person
// approved, refused, or the code ran out. There is no default node: the
// person types theirs (a saved node or SANDHOLD_URL is used when none is
// typed). The key the node gives never reaches this page. The states and
// their words are lib/sandholdConnect.ts's table.

import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/primitives";
import { ApiError, fetchJSON } from "@/lib/api";
import type { ComponentsView } from "@/lib/componentState";
import { useApi } from "@/lib/useApi";
import { SandholdProfiles } from "@/components/SandholdProfiles";
import { SandholdOpen } from "@/components/SandholdOpen";
import { SandholdUse, SandholdUseFetched } from "@/components/SandholdUse";
import { SandholdCardConsent } from "@/components/sandboxHosted/SandholdCardConsent";
import {
  connectBody,
  duration,
  flowFromError,
  flowRow,
  FLOW_POLL_MS,
  lifetimeProblem,
  minutesLeft,
  nodeAddressProblem,
  type SandboxSandHoldConfig,
  type SandholdFlow,
  type SandholdPlace,
} from "@/lib/sandholdConnect";

const BASE = "/api/terminal/sandbox/sandhold";

// SANDHOLD_COMPONENT is the row's catalog id.
const SANDHOLD_COMPONENT = "terminals.sandbox.sandhold";

/** sandholdSelected applies the daemon's opt-in rule (sandboxDriverSelected). */
export function sandholdSelected(view: ComponentsView | undefined): boolean {
  if (!view || !view.configured) return false;
  return view.components.some((c) => c.id === SANDHOLD_COMPONENT && c.state === "active");
}

/**
 * sandholdOffered reports whether this build has the SandHold row and
 * nothing blocks it, so the card offers Use SandHold before it is selected.
 */
export function sandholdOffered(view: ComponentsView | undefined): boolean {
  return !!view && view.components.some((c) => c.id === SANDHOLD_COMPONENT && c.compiled && c.state !== "absent" && c.state !== "blocked");
}

type Refusal = { error: string; fix?: string };

/** SandholdConnect is the Connect and Disconnect buttons over a read place. */
export function SandholdConnect({
  place,
  onChanged,
  compact = false,
}: {
  place: SandholdPlace | null;
  /** Called once the connection changed (connected, or disconnected). */
  onChanged?: () => void;
  /** A smaller form (the New Terminal dialog). */
  compact?: boolean;
}) {
  const [flow, setFlow] = useState<SandholdFlow | null>(place?.connect ?? null);
  const [busy, setBusy] = useState("");
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const [said, setSaid] = useState<string[]>([]);
  const [other, setOther] = useState(false);
  const [node, setNode] = useState("");
  const [now, setNow] = useState(() => Date.now());
  const onChangedRef = useRef(onChanged);
  onChangedRef.current = onChanged;

  // A page reloaded while a sign-in waits picks it up again.
  useEffect(() => {
    if (place?.connect && !flow) setFlow(place.connect);
  }, [place?.connect, flow]);

  const token = place?.confirm_token ?? "";
  const row = flowRow(flow?.state);

  // While the sign-in runs, ask where it stands.
  useEffect(() => {
    if (!row.running || !token) return;
    let stop = false;
    const tick = async () => {
      try {
        const v = await fetchJSON<SandholdFlow>(`${BASE}/connect`, undefined, {
          headers: { "X-Observer-Confirm": token },
        });
        if (stop) return;
        setFlow(v);
        setNow(Date.now());
        if (v.state === "connected") onChangedRef.current?.();
      } catch {
        // A missed poll is tried again on the next tick.
      }
    };
    const id = window.setInterval(() => void tick(), FLOW_POLL_MS);
    return () => {
      stop = true;
      window.clearInterval(id);
    };
  }, [row.running, token]);

  if (!place) return null;

  // With nothing connected and no node saved, the address is required:
  // there is no default node.
  const needsNode = !place.connected && !place.node;
  const typing = other || needsNode;

  const post = async <T,>(path: string, body: string): Promise<T> =>
    fetchJSON<T>(path, undefined, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Observer-Confirm": token },
      body,
    });

  const refused = (e: unknown) => {
    if (e instanceof ApiError) {
      const r = flowFromError(e.body);
      if (r.flow) setFlow(r.flow);
      setRefusal({ error: r.error, fix: r.fix });
    } else {
      setRefusal({ error: e instanceof Error ? e.message : String(e) });
    }
  };

  async function connect() {
    const problem = nodeAddressProblem(typing ? node : "", needsNode);
    if (problem) {
      setRefusal({ error: problem });
      return;
    }
    setBusy("connect");
    setRefusal(null);
    setSaid([]);
    // Opened now, inside the click, so the browser lets it open; it is sent
    // to the approval page once the node gave it, and closed otherwise.
    const tab = window.open("", "_blank");
    if (tab) tab.opener = null;
    try {
      const v = await post<SandholdFlow>(`${BASE}/connect`, connectBody(typing ? node : ""));
      setFlow(v);
      setNow(Date.now());
      if (tab) {
        if (v.open_page && v.page) tab.location.href = v.page;
        else tab.close();
      }
      if (v.state === "connected") onChanged?.();
    } catch (e) {
      tab?.close();
      refused(e);
    } finally {
      setBusy("");
    }
  }

  async function cancel() {
    setBusy("cancel");
    try {
      setFlow(await post<SandholdFlow>(`${BASE}/connect/cancel`, "{}"));
    } catch (e) {
      refused(e);
    } finally {
      setBusy("");
    }
  }

  async function disconnect() {
    setBusy("disconnect");
    setRefusal(null);
    try {
      const r = await post<{ message?: string[] }>(`${BASE}/disconnect`, "{}");
      setSaid(r.message ?? []);
      setFlow(null);
      onChanged?.();
    } catch (e) {
      refused(e);
    } finally {
      setBusy("");
    }
  }

  const textSize = compact ? "text-[11px]" : "text-[12px]";

  if (row.running && flow) {
    const mins = minutesLeft(flow.expires_at, now);
    return (
      <div className="space-y-2" data-connect-state={flow.state}>
        <p className="font-medium text-fg-1">{row.title}</p>
        {row.showCode && flow.user_code && (
          <>
            <p className={`${textSize} text-fg-2`}>
              The page must show this same code:{" "}
              <span className="font-mono text-[14px] font-semibold tracking-wider text-fg-1" data-testid="sandhold-code">
                {flow.user_code}
              </span>
            </p>
            {flow.page && (
              <p className={textSize}>
                <a className="break-all text-accent hover:underline" href={flow.page} target="_blank" rel="noreferrer noopener">
                  Open the approval page
                </a>
                {!flow.same_node && (
                  <span className="text-warn">
                    {" "}
                    (it is not under {flow.node}: open it only if it is your node)
                  </span>
                )}
              </p>
            )}
            {mins > 0 && (
              <p className={`${textSize} text-fg-3`}>
                The code works for {mins} more {mins === 1 ? "minute" : "minutes"}.
              </p>
            )}
          </>
        )}
        <Button size="sm" variant="ghost" onClick={() => void cancel()} disabled={busy !== ""}>
          {busy === "cancel" ? "Stopping" : "Stop"}
        </Button>
      </div>
    );
  }

  const ended = flow && row.tone === "warn";
  return (
    <div className="space-y-2" data-connect-state={flow?.state ?? "idle"}>
      {ended && (
        <p className={`${textSize} text-warn`} role="alert">
          {flow?.message}
          {flow?.fix ? ` ${flow.fix}` : ""}
        </p>
      )}
      {refusal && (
        <p className={`${textSize} text-warn`} role="alert">
          {refusal.error}
          {refusal.fix ? `${/[.!?]$/.test(refusal.error) ? " " : ". "}${refusal.fix}` : ""}
        </p>
      )}
      {said.map((l) => (
        <p key={l} className={`${textSize} text-fg-2`}>
          {l}
        </p>
      ))}
      {(flow?.notes ?? []).map((l) => (
        <p key={l} className={`${textSize} text-fg-3`}>
          {l}
        </p>
      ))}
      {typing && (
        <label className={`block ${textSize} text-fg-3`}>
          Your SandHold node&apos;s address
          <input
            type="url"
            aria-label="SandHold node address"
            className="mt-0.5 block w-full rounded-1 border border-line-2 bg-bg-0 px-2 py-1 font-mono text-[12px] text-fg-1"
            placeholder="https://"
            value={node}
            onChange={(e) => setNode(e.target.value)}
          />
        </label>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {(!place.connected || other) && (
          <Button size="sm" variant="primary" onClick={() => void connect()} disabled={busy !== ""}>
            {busy === "connect" ? "Connecting" : place.connected ? "Connect to this node" : "Connect"}
          </Button>
        )}
        {place.connected && place.via !== "env" && (
          <Button size="sm" variant="danger-outline" onClick={() => void disconnect()} disabled={busy !== ""}>
            {busy === "disconnect" ? "Disconnecting" : "Disconnect"}
          </Button>
        )}
        {!needsNode && (
          <button type="button" className={`${textSize} text-accent hover:underline`} onClick={() => setOther(!other)}>
            {other ? (place.connected ? "Keep this node" : `Use ${place.node}`) : place.connected ? "Connect another node" : "Another node"}
          </button>
        )}
      </div>
      {!place.connected && !compact && (
        <p className={`${textSize} text-fg-3`}>
          Connect asks your node for a sign-in code and opens its approval page in a new tab; you approve this machine there.
          Observer keeps the key the node gives in this machine&apos;s keychain and sends it only to that node. The command
          line does the same: <span className="font-mono">{place.connect_command}</span>.
        </p>
      )}
      {place.connected && place.via === "env" && (
        <p className={`${textSize} text-fg-3`}>
          SANDHOLD_URL and SANDHOLD_API_KEY are set in the daemon&apos;s environment and win over a sign-in here; unset them to
          use a sign-in.
        </p>
      )}
    </div>
  );
}

/**
 * SandholdConnectFetched reads the place itself and shows Connect while this
 * machine is not connected (the New Terminal dialog's SandHold row, and the
 * line after Use SandHold).
 */
export function SandholdConnectFetched({ onChanged }: { onChanged?: () => void }) {
  const place = useApi<SandholdPlace>(BASE);
  if (!place.data || place.data.connected) return null;
  return (
    <SandholdConnect
      place={place.data}
      compact
      onChanged={() => {
        place.reload();
        onChanged?.();
      }}
    />
  );
}

/**
 * OrgConnectionLine says whether the org connection is available and why
 * not; shown when the machine is not connected through its org. A refused
 * or failed last try reads as a warning; the organization requiring the
 * org connection is said too. A machine that is not enrolled with an
 * organization gets no line: the org connection is not for it.
 */
export function OrgConnectionLine({ place }: { place: SandholdPlace }) {
  const oc = place.org_connection;
  if (!oc || oc.reason === "connected" || oc.reason === "not_enrolled") return null;
  const warn = !oc.available && oc.reason !== "not_in_build";
  return (
    <p className={warn ? "text-warn" : "text-fg-3"} data-org-reason={oc.reason}>
      Org connection: {oc.why}
      {oc.required ? " Your organization requires it for sandboxed terminals." : ""}
    </p>
  );
}

/** NodePlace says where this machine stands with its node (local facts only). */
export function NodePlace({ place }: { place: SandholdPlace }) {
  if (place.problem) {
    return (
      <p className="text-[11px] text-warn" role="alert">
        {place.problem}
      </p>
    );
  }
  if (!place.connected) {
    return (
      <div className="space-y-1 text-[11px]">
        <p className="text-fg-2">No node is connected to this machine.</p>
        <OrgConnectionLine place={place} />
      </div>
    );
  }
  const who = place.user ? ` as ${place.user}${place.org ? ` in ${place.org}` : ""}` : "";
  return (
    <div className="space-y-1 text-[11px]">
      <p className="text-fg-2">
        Connected to <span className="font-mono">{place.node}</span>
        {who}.
      </p>
      {place.via === "org" && (
        <p className="text-fg-3">
          Through your Observer org: no key is kept here; each call carries a short-lived token from your org, bound to this
          machine. Disconnect removes the connection.
        </p>
      )}
      {place.via !== "org" && <OrgConnectionLine place={place} />}
      {place.via === "key" && place.key_store && (
        <p className="text-fg-3">
          Key kept in {place.key_store}
          {place.expires_at ? `, ${place.expired ? "expired" : "works until"} ${place.expires_at.slice(0, 10)}` : ""}.
          Disconnect revokes the key at the node.
        </p>
      )}
      {place.expired && <p className="text-warn">The key has expired: connect again.</p>}
      {place.targets_error && <p className="text-warn">The node&apos;s targets could not be read: {place.targets_error}</p>}
      {place.offers.length > 0 ? (
        <ul className="list-disc space-y-0.5 pl-4 text-fg-3" aria-label="Isolation tiers this node offers">
          {place.offers.map((o) => (
            <li key={o.tier}>
              {o.title}
              {o.means ? ` (${o.means})` : ""}: network {o.networks.join(", ") || "none"}
              {o.default ? " (default)" : ""}
              {o.tier === "shared" ? "; never re-attached: a daemon restart or a closed terminal ends the run and deletes its box" : ""}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-fg-3">The node offers this machine no isolation tier yet (`observer sandbox targets` reads them again).</p>
      )}
    </div>
  );
}

const inputClass =
  "w-full rounded-2 border border-line-2 bg-bg-0 px-2 py-1 font-mono text-[11px] text-fg-1 disabled:opacity-50";

/**
 * SandholdPanel is the card in the Sandbox isolation settings: the node,
 * the buttons and the [terminal.sandbox.sandhold] editor.
 */
export function SandholdPanel({
  value,
  view,
  writable,
  onChange,
  onSettled,
}: {
  value: SandboxSandHoldConfig;
  view: ComponentsView | undefined;
  writable: boolean;
  onChange: (next: SandboxSandHoldConfig) => void;
  /** Called once Use SandHold or its undo changed config.toml, so the
   *  settings card reads the file (and the component state) again. */
  onSettled?: () => void;
}) {
  const place = useApi<SandholdPlace>(sandholdSelected(view) ? BASE : null);
  // The Profiles section reads (and polls) the node only while it is open.
  // Every hook stays above every early return (the rules of hooks): a merge
  // that adds an early return puts it below this line.
  const [profilesOpen, setProfilesOpen] = useState(false);
  if (!sandholdSelected(view)) {
    if (!sandholdOffered(view)) return null;
    return (
      <div className="rounded-2 border border-line-2 bg-bg-3 p-3" data-testid="sandhold-off">
        <p className="font-medium text-fg-1">
          SandHold sandboxes <span className="ml-1 rounded-1 border border-line-2 px-1 text-[10px] text-fg-3">beta</span>
        </p>
        <p className="mt-1 text-[11px] text-fg-3">A sandbox on a SandHold node you run. Not turned on here.</p>
        <div className="mt-2">
          <SandholdUseFetched onChanged={onSettled} next={<SandholdConnectFetched />} />
        </div>
      </div>
    );
  }
  const changed = () => {
    place.reload();
    onSettled?.();
  };
  const set = <K extends keyof SandboxSandHoldConfig>(k: K, v: SandboxSandHoldConfig[K]) => onChange({ ...value, [k]: v });
  const num = (s: string) => (s.trim() === "" ? 0 : Math.max(0, Math.floor(Number(s)) || 0));
  const problem = lifetimeProblem(value);
  const timeout = value.timeout_seconds || 900;
  const longest = value.max_lifetime_seconds || 86_400;
  return (
    <details className="rounded-2 border border-line-2 bg-bg-3 p-3" open>
      <summary className="cursor-pointer font-medium text-fg-1">
        SandHold sandboxes <span className="ml-1 rounded-1 border border-line-2 px-1 text-[10px] text-fg-3">beta</span>
      </summary>
      <div className="mt-3 space-y-3">
        <p className="text-[11px] text-fg-3">
          A sandbox on a SandHold node you run. Used only when you pick SandHold in New Terminal, with the isolation tier you
          choose there.
        </p>
        {place.data ? (
          <>
            <NodePlace place={place.data} />
            <SandholdUse place={place.data} onChanged={changed} />
            <SandholdConnect place={place.data} onChanged={() => place.reload()} />
            {place.data.connected && place.data.confirm_token && (
              <details
                className="rounded-2 border border-line-2 bg-bg-2 p-2"
                data-testid="sandhold-profiles-section"
                open={profilesOpen}
                onToggle={(e) => setProfilesOpen(e.currentTarget.open)}
              >
                <summary className="cursor-pointer font-medium text-fg-1">Profiles and secrets</summary>
                {profilesOpen && (
                  <div className="mt-2">
                    <SandholdProfiles confirmToken={place.data.confirm_token} />
                  </div>
                )}
              </details>
            )}
            {place.data.connected && (
              <SandholdOpen node={place.data.node} via={place.data.via} token={place.data.confirm_token} />
            )}
            {/* Agree for a project here, before the first launch (the same
                consent screen and person-only route New Terminal uses). */}
            {place.data.connected && place.data.component_active && <SandholdCardConsent onAgreed={() => place.reload()} />}
          </>
        ) : (
          <p className="text-[11px] text-fg-3">
            {place.error ? `The SandHold status could not be read: ${place.error.message}` : "Reading the SandHold status."}
          </p>
        )}
        <label className="block space-y-1">
          <span className="font-medium text-fg-2">Template</span>
          <input
            aria-label="SandHold template"
            name="template"
            value={value.template}
            disabled={!writable}
            placeholder="empty: the node's default template"
            onChange={(e) => set("template", e.target.value)}
            className={inputClass}
          />
          <span className="block text-[11px] text-fg-3">A template on your node: its setup (isolation, network, size, packages). The agent tool still installs at first start, on the internet tier only.</span>
        </label>
        <label className="block space-y-1">
          <span className="font-medium text-fg-2">Observer binary for the box</span>
          <input
            aria-label="Observer binary for the box"
            name="box_binary"
            value={value.box_binary}
            disabled={!writable}
            placeholder="empty: this observer, when it is a Linux binary of the box's architecture"
            onChange={(e) => set("box_binary", e.target.value)}
            className={inputClass}
          />
        </label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1">
            <span className="font-medium text-fg-2">A box&apos;s lifetime (seconds)</span>
            <input
              aria-label="Box lifetime in seconds"
              name="timeout_seconds"
              type="number"
              min={60}
              max={86400}
              value={value.timeout_seconds || ""}
              placeholder="900"
              disabled={!writable}
              onChange={(e) => set("timeout_seconds", num(e.target.value))}
              className={inputClass}
            />
          </label>
          <label className="block space-y-1">
            <span className="font-medium text-fg-2">Longest life (seconds)</span>
            <input
              aria-label="Longest life in seconds"
              name="max_lifetime_seconds"
              type="number"
              min={60}
              value={value.max_lifetime_seconds || ""}
              placeholder="86400"
              disabled={!writable}
              onChange={(e) => set("max_lifetime_seconds", num(e.target.value))}
              className={inputClass}
            />
          </label>
        </div>
        <p className="text-[11px] text-fg-3">
          A box is created to live {duration(timeout)}; while its run is active Observer extends it through the node, up to{" "}
          {duration(longest)} in all. A refused extension is shown in the terminal, and the box then stops at its last granted
          time.
        </p>
        {problem && (
          <p className="text-[11px] text-warn" role="alert">
            {problem}
          </p>
        )}
        <label className="flex items-start gap-2 text-[11px]">
          <input
            type="checkbox"
            name="allow_pause"
            checked={value.allow_pause}
            disabled={!writable}
            onChange={(e) => set("allow_pause", e.target.checked)}
          />
          <span className="text-fg-2">
            Let the node pause a box. Off by default: Observer never asks to pause an agent&apos;s box, nor one a terminal is
            attached to. SandHold&apos;s API has no pause today, so this changes no request yet.
          </span>
        </label>
      </div>
    </details>
  );
}
