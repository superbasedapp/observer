// Usage telemetry card and notice (Rahul, 2026-12-03): the switch, the tier,
// and linked machines. The daemon routes live in cmd/observer
// (telemetry_dashboard.go); changing consent goes through the same act as
// `observer telemetry consent`, so the dashboard and the CLI agree.

export const TELEMETRY_SETTINGS_PATH = "/api/telemetry/settings";
export const TELEMETRY_LINK_PATH = "/api/telemetry/link";

/** The config fields the card owns: the raw fields stay off the AI Apps
 *  section so no edit skips the consent act. */
export const TELEMETRY_SWITCH_FIELDS = ["Telemetry.Tier", "Telemetry.Enabled"];

export type TelemetryTier = "off" | "baseline" | "enrichment" | "deep";

export type TelemetrySettings = {
  tier: string;
  enabled: boolean;
  active: boolean;
  kill_switch: boolean;
  endpoint: string;
  endpoint_source: string;
  reporter: boolean;
  choices: TelemetryTier[];
  deep_disclosure: string;
  deep_digest: string;
  live: boolean;
};

export type TelemetryLinkMachine = {
  install_id: string;
  this: boolean;
  os: string;
  arch: string;
  client_version: string;
  last_seen: string;
  active_days: number;
  sessions: number;
  session_hours: number;
  tokens: number;
  tool_calls: number;
  prompt_cycles: number;
  errors: number;
};

export type TelemetryLinkView = {
  supported: boolean;
  reason?: string;
  linked: boolean;
  self?: string;
  days?: number;
  code?: string;
  machines: TelemetryLinkMachine[];
  web_url?: string;
  web_url_with_code?: string;
  endpoint?: string;
};

/** The host a person recognizes for an endpoint URL ("cloud.superbased.app"). */
export function endpointHost(endpoint: string | undefined | null): string {
  if (!endpoint) return "cloud.superbased.app";
  try {
    return new URL(endpoint).host || endpoint;
  } catch {
    return endpoint;
  }
}

/** POSTs JSON to a telemetry route and returns the parsed answer, or throws
 *  an Error carrying the daemon's words. */
export async function telemetryPost<T>(path: string, body: unknown = {}): Promise<T> {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  if (res.status === 404) {
    throw new Error("This dashboard is not served by the Observer daemon, so it cannot change this. In a terminal, run observer telemetry show, observer telemetry consent or observer telemetry link.");
  }
  if (!res.ok) {
    const msg = (parsed as { error?: string } | null)?.error ?? text.trim();
    throw new Error(msg || `Request failed (${res.status}).`);
  }
  return parsed as T;
}

/** A link code as a person may paste it: trimmed; the daemon normalizes it. */
export function cleanLinkCode(raw: string): string {
  return raw.trim().replace(/\s+/g, " ");
}

/** A short, plain label for a machine's system ("linux/amd64"). */
export function machineSystem(m: Pick<TelemetryLinkMachine, "os" | "arch">): string {
  const s = [m.os, m.arch].filter(Boolean).join("/");
  return s || "-";
}

// View tokens (T27): see your own usage telemetry in a browser. The daemon
// routes are cmd/observer/telemetry_view_dashboard.go, twins of
// `observer telemetry view-token ls | create | revoke`.
export const TELEMETRY_VIEW_PATH = "/api/telemetry/view-token";

export type TelemetryViewToken = {
  id: string;
  scope: "install" | "group";
  status: "live" | "expired" | "revoked";
  created_at: string;
  expires_at: string;
  last_used_at?: string;
};

export type TelemetryViewState = {
  supported: boolean;
  reason?: string;
  tokens: TelemetryViewToken[];
  web_url?: string;
  endpoint?: string;
};

export type TelemetryViewMinted = TelemetryViewState & {
  token: string;
  /** The page with the token in the fragment only (never sent to a server). */
  open_url: string;
  info: TelemetryViewToken;
};

/** True when url carries the token only after "#", never in its query. */
export function viewURLKeepsTokenInFragment(url: string, token: string): boolean {
  const hash = url.indexOf("#");
  if (hash < 0) return false;
  return !url.slice(0, hash).includes(token) && url.slice(hash).includes(encodeURIComponent(token));
}
