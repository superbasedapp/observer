// SdkAppSandboxCard.tsx is the App sandbox tokens card of the Sandbox
// isolation settings (Terminals > Settings > Sandboxes): the dashboard twin
// of `observer apps sandbox token mint|list|revoke|consent` and `runs`
// (cmd/observer/sdk_sandbox_routes.go, docs/sdk-sandbox.md). It renders
// nothing unless a [components] block selects apps.sandbox (beta, off in
// every distro).
//
// Minting a token is a person's call: the card shows what the person agrees
// to (the app's files and code leave this machine for the node named) and
// the Mint button stays off until the box is ticked. The token is shown once,
// on this page only, and never again: the daemon keeps its hash. Every write
// carries the confirm token, and the daemon refuses one an AI agent's process
// sent (guard R-165 too).

import { useState } from "react";
import { Button } from "@/components/primitives";
import { ApiError, fetchJSON } from "@/lib/api";
import type { ComponentsView } from "@/lib/componentState";
import { useApi } from "@/lib/useApi";

/** SDK_APPS_PATH is the dashboard's App sandbox route (GET lists). */
export const SDK_APPS_PATH = "/api/sdk/apps";

const BASE = SDK_APPS_PATH;

// APPS_SANDBOX_COMPONENT is the facility's catalog id.
const APPS_SANDBOX_COMPONENT = "apps.sandbox";

/** appsSandboxSelected applies the daemon's opt-in rule (sdkSandboxSelected). */
export function appsSandboxSelected(view: ComponentsView | undefined): boolean {
  if (!view || !view.configured) return false;
  return view.components.some((c) => c.id === APPS_SANDBOX_COMPONENT && c.state === "active");
}

/** SdkAppView is one app as GET /api/sdk/apps lists it (never a token). */
export type SdkAppView = {
  id: string;
  name: string;
  scopes: string[];
  profiles: string[];
  status: string;
  minted_by: string;
  created_at: string;
  revoked_at?: string;
  last_used_at?: string;
  open_boxes: number;
  box_minutes_today: number;
  consent_needed: boolean;
  consent_at?: string;
};

/** SdkRunView is one box an app made. */
export type SdkRunView = {
  run_label: string;
  app: string;
  app_name: string;
  backend: string;
  box_id?: string;
  profile?: string;
  isolation?: string;
  network?: string;
  created_at: string;
  ended_at?: string;
  end_reason?: string;
  minutes: number;
  execs: number;
  last_outcome?: string;
};

/**
 * SdkBackendChoice is one backend that can hold app boxes (the registry's
 * AppBoxes capability), for the App sandbox limits group's backend picker.
 * selected: its driver component is active in this build.
 */
export type SdkBackendChoice = { id: string; label: string; selected: boolean };

/** SdkAppsPlace is GET /api/sdk/apps. */
export type SdkAppsPlace = {
  apps: SdkAppView[];
  runs: SdkRunView[];
  backend: string;
  node: string;
  backend_problem: string;
  /** The backends that can hold app boxes (absent from an older daemon). */
  backend_choices?: SdkBackendChoice[];
  consent_text: string;
  quota: { boxes_at_once: number; runs_per_minute: number; box_minutes_per_day: number };
  lifetime_seconds: number;
  max_lifetime_seconds: number;
  confirm_token: string;
};

/** SdkMinted is POST /api/sdk/apps/mint's answer: the token, shown once. */
export type SdkMinted = { app_id: string; name: string; token: string; env: string; message: string };

/** parseProfiles reads the profiles field: names split by commas or spaces. */
export function parseProfiles(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((p) => p.trim())
    .filter((p) => p !== "");
}

/** consentFor is the consent text for an app name. */
export function consentFor(text: string, name: string): string {
  const n = name.trim() || "this app";
  return text.replace('"<app>"', `"${n}"`).replace("<app>", n);
}

/** refusalMessage reads the daemon's refusal envelope out of an error. */
export function refusalMessage(e: unknown): string {
  if (e instanceof ApiError) {
    try {
      const b = JSON.parse(e.body) as { message?: string };
      if (b.message) return b.message;
    } catch {
      // Not the envelope: the plain text below.
    }
    return e.body.trim() || e.message;
  }
  return e instanceof Error ? e.message : String(e);
}

function when(s?: string): string {
  if (!s) return "";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? s : d.toLocaleString();
}

function minutes(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  return `${Math.round(seconds / 60)} min`;
}

const inputClass =
  "w-full rounded-2 border border-line-2 bg-bg-0 px-2 py-1 font-mono text-[11px] text-fg-1 disabled:opacity-50";

/**
 * AppSandboxTokens is the card's body over a read place: the mint form, the
 * token just minted, the apps and the runs. The writes are callbacks.
 */
export function AppSandboxTokens({
  place,
  minted,
  busy,
  error,
  onMint,
  onRevoke,
  onConsent,
  onDismiss,
}: {
  place: SdkAppsPlace;
  minted: SdkMinted | null;
  busy: string;
  error: string;
  onMint: (name: string, profiles: string[]) => void;
  onRevoke: (id: string) => void;
  onConsent: (id: string) => void;
  onDismiss: () => void;
}) {
  const [name, setName] = useState("");
  const [profiles, setProfiles] = useState("");
  const [agreed, setAgreed] = useState(false);
  const noBackend = place.backend_problem !== "";
  const active = place.apps.filter((a) => a.status === "active");
  return (
    <div className="mt-3 space-y-3 text-[11px]">
      <p className="text-fg-3">
        An AI app you build with a superbased SDK can run code in a short-lived box through this machine. A box lives{" "}
        {minutes(place.lifetime_seconds)} and the app may extend it up to {minutes(place.max_lifetime_seconds)}. Each app may
        have {place.quota.boxes_at_once} boxes open, {place.quota.runs_per_minute} runs a minute and{" "}
        {place.quota.box_minutes_per_day} box-minutes a day.
      </p>
      {noBackend ? (
        <p className="text-warn" role="alert" data-sdk-state="no-backend">
          No backend can hold app boxes: {place.backend_problem}
        </p>
      ) : (
        <p className="text-fg-2" data-sdk-state="backend">
          Boxes are built on <span className="font-mono">{place.backend}</span> at{" "}
          <span className="font-mono">{place.node}</span>.
        </p>
      )}

      {minted && (
        <div className="space-y-1 rounded-2 border border-ok bg-bg-0 p-2" data-sdk-state="minted">
          <p className="font-medium text-fg-1">
            Token for {minted.name}: copy it now, it is shown once and only its hash is kept.
          </p>
          <input aria-label="The app token" readOnly value={minted.token} className={inputClass} onFocus={(e) => e.target.select()} />
          <p className="text-fg-3">
            Give it to the app as <span className="font-mono">{minted.env}</span>. Revoke it below when the app no longer needs it.
          </p>
          <Button size="sm" onClick={onDismiss}>
            I copied it
          </Button>
        </div>
      )}

      <fieldset className="space-y-2 rounded-2 border border-line-2 p-2" disabled={noBackend || busy !== ""}>
        <legend className="px-1 font-medium text-fg-1">Mint an app token</legend>
        <label className="block space-y-1">
          <span className="font-medium text-fg-2">App name</span>
          <input aria-label="App name" name="name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} />
        </label>
        <label className="block space-y-1">
          <span className="font-medium text-fg-2">Profiles the app&apos;s boxes may use</span>
          <input
            aria-label="Profiles"
            name="profiles"
            value={profiles}
            placeholder="empty: the backend's default profile only"
            onChange={(e) => setProfiles(e.target.value)}
            className={inputClass}
          />
        </label>
        <label className="flex items-start gap-2">
          <input type="checkbox" name="consent" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} />
          <span className="text-fg-2">{consentFor(place.consent_text, name)}</span>
        </label>
        <Button
          size="sm"
          disabled={!agreed || name.trim() === "" || noBackend || busy !== ""}
          onClick={() => {
            onMint(name.trim(), parseProfiles(profiles));
            setAgreed(false);
          }}
        >
          {busy === "mint" ? "Minting" : "Agree and mint"}
        </Button>
      </fieldset>

      {error && (
        <p className="text-warn" role="alert">
          {error}
        </p>
      )}

      {place.apps.length === 0 ? (
        <p className="text-fg-3">No app tokens yet. You can also mint one with `observer apps sandbox token mint &lt;name&gt;`.</p>
      ) : (
        <table className="w-full text-left">
          <thead className="text-fg-3">
            <tr>
              <th className="py-1">App</th>
              <th>Status</th>
              <th>Profiles</th>
              <th>Open</th>
              <th>Minutes today</th>
              <th>Minted</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {place.apps.map((a) => (
              <tr key={a.id} className="border-t border-line-2" data-app-id={a.id}>
                <td className="py-1">
                  <span className="text-fg-1">{a.name}</span> <span className="font-mono text-fg-3">{a.id}</span>
                </td>
                <td>{a.status === "active" && a.consent_needed ? "consent needed" : a.status}</td>
                <td className="font-mono">{a.profiles.join(", ")}</td>
                <td>{a.open_boxes}</td>
                <td>{a.box_minutes_today}</td>
                <td>
                  {when(a.created_at)} ({a.minted_by})
                </td>
                <td className="space-x-1 text-right">
                  {a.status === "active" && a.consent_needed && !noBackend && (
                    <Button size="sm" disabled={busy !== ""} onClick={() => onConsent(a.id)}>
                      Agree for this node
                    </Button>
                  )}
                  {a.status === "active" && (
                    <Button size="sm" disabled={busy !== ""} onClick={() => onRevoke(a.id)}>
                      Revoke
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {active.some((a) => a.consent_needed) && !noBackend && (
        <p className="text-fg-3">
          &quot;Agree for this node&quot; records that the app&apos;s files and code may leave this machine for{" "}
          <span className="font-mono">{place.node}</span>.
        </p>
      )}

      {place.runs.length > 0 && (
        <details>
          <summary className="cursor-pointer font-medium text-fg-2">Boxes apps made ({place.runs.length})</summary>
          <table className="mt-1 w-full text-left">
            <thead className="text-fg-3">
              <tr>
                <th className="py-1">App</th>
                <th>Box</th>
                <th>Isolation</th>
                <th>Network</th>
                <th>Started</th>
                <th>Ended</th>
                <th>Minutes</th>
                <th>Runs</th>
              </tr>
            </thead>
            <tbody>
              {place.runs.slice(0, 50).map((r) => (
                <tr key={r.run_label} className="border-t border-line-2">
                  <td className="py-1">{r.app_name}</td>
                  <td className="font-mono">{r.box_id ?? ""}</td>
                  <td>{r.isolation ?? ""}</td>
                  <td>{r.network ?? ""}</td>
                  <td>{when(r.created_at)}</td>
                  <td>{r.ended_at ? `${r.end_reason ?? ""} ${when(r.ended_at)}` : "open"}</td>
                  <td>{r.minutes}</td>
                  <td>
                    {r.execs}
                    {r.last_outcome ? ` (${r.last_outcome})` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </div>
  );
}

/** SdkAppSandboxCard is the card in the Sandbox isolation settings. */
export function SdkAppSandboxCard({ view }: { view: ComponentsView | undefined }) {
  const selected = appsSandboxSelected(view);
  const place = useApi<SdkAppsPlace>(selected ? BASE : null);
  const [minted, setMinted] = useState<SdkMinted | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  if (!selected) return null;

  const post = async <T,>(path: string, body: unknown): Promise<T> =>
    fetchJSON<T>(path, undefined, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Observer-Confirm": place.data?.confirm_token ?? "" },
      body: JSON.stringify(body),
    });
  const run = async (what: string, fn: () => Promise<void>) => {
    setBusy(what);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(refusalMessage(e));
    } finally {
      setBusy("");
      place.reload();
    }
  };

  return (
    <details className="rounded-2 border border-line-2 bg-bg-3 p-3" open>
      <summary className="cursor-pointer font-medium text-fg-1">
        App sandbox tokens <span className="ml-1 rounded-1 border border-line-2 px-1 text-[10px] text-fg-3">beta</span>
      </summary>
      {place.data ? (
        <AppSandboxTokens
          place={place.data}
          minted={minted}
          busy={busy}
          error={error}
          onDismiss={() => setMinted(null)}
          onMint={(name, profiles) =>
            void run("mint", async () => {
              setMinted(await post<SdkMinted>(`${BASE}/mint`, { name, profiles, consent: true }));
            })
          }
          onRevoke={(id) =>
            void run("revoke", async () => {
              await post(`${BASE}/${encodeURIComponent(id)}/revoke`, {});
            })
          }
          onConsent={(id) =>
            void run("consent", async () => {
              await post(`${BASE}/${encodeURIComponent(id)}/consent`, { consent: true });
            })
          }
        />
      ) : (
        <p className="mt-2 text-[11px] text-fg-3">
          {place.error ? `The app tokens could not be read: ${place.error.message}` : "Reading the app tokens."}
        </p>
      )}
    </details>
  );
}
