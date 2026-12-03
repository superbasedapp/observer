import { useState } from "react";
import { Button, Callout, ConfirmButton, CopyOnClick, Pill } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { useApi } from "@/lib/useApi";
import { apiReason } from "@/lib/api";
import { fmtInt, fmtRelative } from "@/lib/format";
import {
  CLOUD_RELAY_PATH,
  cloudRelayDisable,
  cloudRelayEnable,
  cloudRelayPull,
  relayEnvLines,
  relayReasonText,
  type CloudRelayEnableResult,
  type CloudRelayEnvelope,
  type CloudRelayStatus,
} from "@/lib/cloudRelay";

// CloudRelayCard - Settings > Account (AI summaries) > "Claude Code cloud
// sessions" (lane CCP-C; docs/cloud-sessions.md "Individual delivery through
// the sealed relay"). The individual's "Add to Claude" step and the relay's
// consent screen.
//
// Off by default: until the owner reads the consent text (served by the node,
// cloudrelay.ConsentPoints, so the page and the stored record agree on one
// version) and accepts it, nothing is sent or collected. Accepting runs
// `observer cloud relay enable --consent <version>` on this machine, which
// creates this computer's relay key and sender secret (keystore), registers
// the key and returns the put token and the sender secret
// ONCE; the card then shows the three steps that put it to work in a Claude
// Code cloud environment. Turning it off deletes the relay inbox, everything
// waiting in it, the key and the sender secret (lane CCP-INT).

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="mt-[1px] flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-bg-3 text-[11px] font-semibold text-fg-2">
        {n}
      </span>
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] font-medium text-fg-1">{title}</div>
        <div className="mt-1 text-[11.5px] leading-relaxed text-fg-3">{children}</div>
      </div>
    </li>
  );
}

function Copyable({ value, label }: { value: string; label: string }) {
  return (
    <CopyOnClick value={value} ariaLabel={label}>
      <pre className="mt-1 max-w-full overflow-x-auto whitespace-pre-wrap break-all rounded-2 border border-line-2 bg-bg-1 px-2 py-1.5 font-mono text-[11px] text-fg-1">
        {value}
      </pre>
    </CopyOnClick>
  );
}

export function AddToClaudeSteps({ setup }: { setup: CloudRelayEnableResult }) {
  return (
    <ol className="mt-3 space-y-3">
      <Step n={1} title="Turn on the superbased plugin for your Claude account">
        Open{" "}
        <a className="text-accent hover:text-accent-strong" href={setup.plugins_url} target="_blank" rel="noreferrer">
          claude.ai plugins
        </a>
        , add the marketplace <code className="font-mono">{setup.marketplace}</code> and turn on{" "}
        <code className="font-mono">{setup.plugin}</code>. It syncs to every cloud session of your account and stays
        silent everywhere else.
      </Step>
      <Step n={2} title="Add these environment variables to each cloud environment you use">
        The key is public: it only lets the plugin lock batches so that this computer alone can open them.{" "}
        <code className="font-mono">SBO_CLOUD_SESSION_RELAY_MAC</code> is the sender secret: shown once, kept on this
        computer and never sent to the relay. This computer refuses any batch not made with it.
        <Copyable value={relayEnvLines(setup.env, setup.env_order)} label="Copy the environment variables" />
        <span className="mt-1 block">
          Optional: <code className="font-mono">SBO_CLOUD_SESSION_GUARD=guard</code> makes the plugin run the observer's built-in guard in the cloud session: prompts that look like they contain a secret are blocked (it asks once), and risky tool calls are recorded but not blocked, unless that observer's own configuration sets enforce. Your organization's guard policy is not delivered to cloud VMs yet. Without it the cloud session only captures.
        </span>
      </Step>
      <Step n={3} title={`Add a network secret for ${setup.network_secret_host}`}>
        Header <code className="font-mono">{setup.network_secret_header}</code>, value below. Shown once: copy it now.
        A network secret stays out of the session (the environment adds it to requests to that host) and lets the host
        through. It can only add locked batches to your relay inbox; it cannot read or delete them, and without the
        sender secret what it adds is refused here.
        <Copyable value={setup.network_secret_value} label="Copy the network secret value" />
      </Step>
    </ol>
  );
}

export function CloudRelayCard({ signedIn, actionsAvailable }: { signedIn: boolean; actionsAvailable: boolean }) {
  const status = useApi<CloudRelayEnvelope<CloudRelayStatus>>(CLOUD_RELAY_PATH, undefined, [], { refreshMs: 30000 });
  const [consentOpen, setConsentOpen] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [setup, setSetup] = useState<CloudRelayEnableResult | null>(null);

  const st = status.data?.result;
  const on = !!st?.on;
  const everOn = !!st?.key_id;

  async function act(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await fn();
    } catch (e) {
      setError(apiReason(e));
    } finally {
      setBusy(false);
      status.reload();
    }
  }

  const enable = (rotate: boolean) =>
    act(async () => {
      if (!st) return;
      const res = await cloudRelayEnable(st.current_consent_version, rotate);
      if (!res.ok || !res.result) {
        throw new Error(res.exit_error || "The relay could not be turned on.");
      }
      setSetup(res.result);
      setConsentOpen(false);
      setAccepted(false);
    });

  const disable = () =>
    act(async () => {
      const res = await cloudRelayDisable();
      setSetup(null);
      if (res.result?.service_error) setNote(res.result.service_error);
    });

  const pullNow = () =>
    act(async () => {
      const res = await cloudRelayPull();
      const r = res.result;
      if (!res.ok && !r) throw new Error(res.exit_error || "Collecting failed.");
      if (r?.skipped) setNote(relayReasonText(r.skipped));
      else if (r?.error_class === "registered_elsewhere") setNote(relayReasonText("registered_elsewhere"));
      else if (r)
        setNote(
          `Collected ${fmtInt(r.frames)} batch(es), ${fmtInt(r.rows)} row(s) recorded, ${fmtInt(r.rejected)} refused, ${fmtInt(r.dropped ?? 0)} dropped.`,
        );
    });

  return (
    <div id="cloud-relay" className="rounded-3 border border-line-2 bg-bg-2 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="text-[13px] font-semibold text-fg-1">Claude Code cloud sessions</div>
        {st && <Pill variant={on ? "success" : "neutral"}>{on ? "on" : "off"}</Pill>}
      </div>
      <p className="mt-1 max-w-[66ch] text-[11.5px] leading-relaxed text-fg-3">
        A Claude Code cloud session cannot reach this computer. With this on, the superbased plugin locks each session's
        capture inside the cloud session so that only this computer can open it, and this computer collects it from the
        SuperBased relay.
      </p>

      <ChartState loading={status.loading && !status.data} error={status.error} denied={status.denied} deniedPermission={status.deniedPermission} empty={false} height={60}>
        {st && (
          <div className="mt-3 space-y-3">
            {!on && <p className="text-[11.5px] text-fg-2">{relayReasonText(st.reason)}</p>}
            {on && (
              <p className="text-[11.5px] text-fg-2">
                Collecting every {Math.round(st.pull_interval_seconds / 60)} minutes while Observer runs.
                {st.last_pull_at && <> Last collected {fmtRelative(st.last_pull_at)}.</>} {fmtInt(st.total_frames)}{" "}
                batch(es), {fmtInt(st.total_rows)} row(s) so far.
                {(st.total_rejected ?? 0) > 0 && (
                  <>
                    {" "}
                    {fmtInt(st.total_rejected ?? 0)} refused ({fmtInt(st.total_rejected_sender_mac ?? 0)} failed the
                    sender check).
                  </>
                )}
                {(st.total_dropped ?? 0) > 0 && <> {fmtInt(st.total_dropped ?? 0)} dropped over the daily landing cap.</>}
                {st.last_error && <> Last error: {st.last_error}.</>}
              </p>
            )}
            {st.pending_revoke_at && (
              <p className="text-[11.5px] text-fg-2">
                Turning the relay off on the service is still pending: Observer retries while it runs. Until then the put
                token can still add locked batches to the inbox, which this computer no longer collects; they are deleted
                after 7 days.
              </p>
            )}

            {!on && !consentOpen && (
              <Button
                variant="primary"
                disabled={!actionsAvailable || !signedIn || busy}
                title={!signedIn ? "Sign in to SuperBased above first" : undefined}
                onClick={() => setConsentOpen(true)}
              >
                {everOn ? "Turn on again" : "Add to Claude"}
              </Button>
            )}

            {consentOpen && (
              <div className="rounded-2 border border-line-2 bg-bg-1 p-3" role="group" aria-label="Relay consent">
                <div className="text-[12.5px] font-semibold text-fg-1">{st.consent_title}</div>
                <ul className="mt-2 list-disc space-y-1.5 pl-5 text-[11.5px] leading-relaxed text-fg-2">
                  {st.consent_points.map((p) => (
                    <li key={p}>{p}</li>
                  ))}
                </ul>
                <label className="mt-3 flex items-start gap-2 text-[11.5px] text-fg-1">
                  <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
                  <span>I have read this and want my Claude Code cloud sessions sent to this computer through the relay.</span>
                </label>
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button variant="primary" disabled={!accepted || busy} loading={busy} onClick={() => enable(false)}>
                    Accept and turn on
                  </Button>
                  <Button variant="secondary" disabled={busy} onClick={() => setConsentOpen(false)}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}

            {setup && <AddToClaudeSteps setup={setup} />}

            {on && (
              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" disabled={!actionsAvailable || busy} onClick={pullNow}>
                  Collect now
                </Button>
                <ConfirmButton
                  variant="secondary"
                  disabled={!actionsAvailable || busy}
                  confirmLabel="Rotate the key?"
                  armedNote="A new key, sender secret and token are registered first; then batches waiting under the old key are deleted and the old token stops working. Update the cloud environment with the new values."
                  onConfirm={() => enable(true)}
                >
                  New key, secret and token
                </ConfirmButton>
                <ConfirmButton
                  disabled={!actionsAvailable || busy}
                  confirmLabel="Turn off?"
                  armedNote="Deletes your relay inbox, everything waiting in it and this computer's relay key and sender secret."
                  onConfirm={disable}
                >
                  Turn off
                </ConfirmButton>
              </div>
            )}

            {note && <p className="text-[11.5px] text-fg-2">{note}</p>}
            {error && (
              <Callout tone="danger" title="That did not work">
                {error}
              </Callout>
            )}
          </div>
        )}
      </ChartState>
    </div>
  );
}
