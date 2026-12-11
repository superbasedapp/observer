// SandholdAccount.tsx - the Account section of Terminals > Sandboxes: the web
// twin of `observer sandbox whoami` (who the connected SandHold node sees for
// this machine) and `observer sandbox key` (make an API key for the SDKs,
// shown once). The daemon reaches the node over this machine's connection, so
// the connection's own key never reaches the page. Only a person makes a key:
// the daemon refuses a request an AI agent's process sent.

import { useState } from "react";
import { KeyRound, UserRound } from "lucide-react";
import { Button, Input, OneTimeSecret } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import {
  SANDHOLD_KEY_PATH,
  SANDHOLD_WHOAMI_PATH,
  getConfirmed,
  postSandboxTwin,
  type SandholdKeyReply,
  type SandholdWhoamiReply,
} from "@/lib/cliTwinsSandbox";

export function SandholdAccount() {
  const [who, setWho] = useState<SandholdWhoamiReply | null>(null);
  const [label, setLabel] = useState("");
  const [days, setDays] = useState("7");
  const [minted, setMinted] = useState<SandholdKeyReply | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");

  async function whoami() {
    setBusy("who");
    setErr("");
    try {
      setWho(await getConfirmed<SandholdWhoamiReply>(SANDHOLD_WHOAMI_PATH));
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  async function mint() {
    setBusy("key");
    setErr("");
    try {
      const d = Number(days);
      const ttl = days.trim() && d > 0 ? `${Math.round(d * 24)}h` : "";
      setMinted(await postSandboxTwin<SandholdKeyReply>(SANDHOLD_KEY_PATH, { name: label.trim(), ttl }));
      setLabel("");
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const w = who?.whoami;
  return (
    <div className="space-y-3 p-1 text-[12px]" data-testid="sandhold-account">
      {err && (
        <p className="text-danger" role="alert">
          {err}
        </p>
      )}
      <div className="space-y-1">
        <Button size="sm" variant="secondary" iconLeft={UserRound} loading={busy === "who"} onClick={() => void whoami()}>
          Who am I on the node?
        </Button>
        {w && (
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px] text-fg-2">
            <dt className="text-fg-3">Node</dt>
            <dd className="break-all font-mono">{who.node}</dd>
            {w.user && (
              <>
                <dt className="text-fg-3">User</dt>
                <dd>
                  {w.name || w.user}
                  {w.email ? ` (${w.email})` : ""}
                </dd>
              </>
            )}
            {(w.orgName || w.org) && (
              <>
                <dt className="text-fg-3">Org</dt>
                <dd>{w.account === "self" ? "your own account" : w.orgName || w.org}</dd>
              </>
            )}
            <dt className="text-fg-3">Admin</dt>
            <dd>{w.admin ? "yes" : "no"}</dd>
            {w.via && (
              <>
                <dt className="text-fg-3">Signed in by</dt>
                <dd>{w.via}</dd>
              </>
            )}
            {w.keyId && (
              <>
                <dt className="text-fg-3">Key id</dt>
                <dd className="font-mono">{w.keyId}</dd>
              </>
            )}
          </dl>
        )}
      </div>

      <div className="space-y-1">
        <p className="font-medium text-fg-1">Make an API key for the SDKs</p>
        <p className="text-[11px] text-fg-3">For code that starts sandboxes on this node with an E2B or Daytona style SDK. The key is shown once.</p>
        {minted ? (
          <OneTimeSecret
            value={minted.key}
            title="Copy the API key now"
            description={`Key id ${minted.id}, expires ${new Date(minted.expires_at).toLocaleString()}.`}
            onDismiss={() => setMinted(null)}
          />
        ) : (
          <div className="flex flex-wrap items-end gap-2">
            <Input label="Label" value={label} placeholder="ci-runner" onChange={(e) => setLabel(e.target.value)} className="w-48" />
            <Input label="Lifetime (days)" value={days} inputMode="decimal" onChange={(e) => setDays(e.target.value)} className="w-28" />
            <Button size="sm" variant="primary" iconLeft={KeyRound} loading={busy === "key"} onClick={() => void mint()}>
              Make key
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
