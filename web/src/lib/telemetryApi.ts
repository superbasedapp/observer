// Usage telemetry card and notice (Rahul, 2026-12-03): the switch, the tier,
// and linked machines. The daemon routes live in cmd/observer
// (telemetry_dashboard.go); changing consent goes through the same act as
// `observer telemetry consent`, so the dashboard and the CLI agree.
//
// Pure (no fetch, no React; node --test imports it). The writes go through
// telemetryPost in telemetryWrite.ts, which carries the confirm token.

export const TELEMETRY_SETTINGS_PATH = "/api/telemetry/settings";
export const TELEMETRY_LINK_PATH = "/api/telemetry/link";

/** The config fields the card owns: the raw fields stay off the AI Apps
 *  section so no edit skips the consent act. */
export const TELEMETRY_SWITCH_FIELDS = ["Telemetry.Tier", "Telemetry.Enabled"];

export type TelemetryTier = "off" | "baseline" | "enrichment" | "deep";

/** What the telemetry server last answered this daemon (v1.49.2). */
export type TelemetryServerAnswer = {
  /** False until the daemon has asked the server. */
  checked: boolean;
  /** RFC 3339, or "" before the first answer. */
  checked_at: string;
  /** The highest tier the server accepts. */
  max_tier: string;
  /** The server is not accepting usage telemetry right now. */
  paused: boolean;
  /** The server lowers the tier but does not stop it. */
  limited: boolean;
  /** The server refused this install. */
  stopped: boolean;
};

export type TelemetrySettings = {
  /** The person's own tier. */
  tier: string;
  enabled: boolean;
  /** True only while this daemon really sends: this machine's settings allow
   *  it and the telemetry server accepts it. (A daemon before v1.49.2 meant
   *  this machine's settings only, and sends no local_active.) */
  active: boolean;
  /** What this machine's own settings allow, before the server's answer. */
  local_active?: boolean;
  /** The tier this daemon sends at now ("off" when it is not sending). */
  effective_tier?: string;
  /** The row that decided, and its plain words. */
  rule?: string;
  reason?: string;
  signed_in?: boolean;
  consented?: boolean;
  server?: TelemetryServerAnswer;
  /** Staged events, not sent yet, that the telemetry server's pause (or a
   *  ceiling below your level) dropped on this machine; never sent. Absent
   *  from a daemon before v1.49.2. */
  pause_dropped?: number;
  /** When it last dropped any (RFC 3339), "" when never. */
  pause_dropped_at?: string;
  /** Non-empty when an endpoint override was refused: why, and what is used. */
  endpoint_warning?: string;
  kill_switch: boolean;
  endpoint: string;
  endpoint_source: string;
  reporter: boolean;
  choices: TelemetryTier[];
  deep_disclosure: string;
  deep_digest: string;
  live: boolean;
};

/** The levels the card offers, with the words every surface uses for them. */
export const TELEMETRY_LEVELS: { value: Exclude<TelemetryTier, "off">; label: string; about: string }[] = [
  { value: "baseline", label: "Standard", about: "Content-free counts, sizes and timings. The default." },
  { value: "enrichment", label: "Enrichment", about: "Reserved for more sharing you opt in to. Today it sends what Standard sends." },
  { value: "deep", label: "Diagnostics", about: "Standard, and room for shortened, scrubbed command lines kept 90 days; this version sends none yet. Only after its own disclosure." },
];

/** tierLabel is the plain name of a tier ("baseline" is "Standard"). */
export function tierLabel(tier: string | undefined | null): string {
  if (!tier || tier === "off") return "Off";
  return TELEMETRY_LEVELS.find((l) => l.value === tier)?.label ?? tier;
}

/** The rules the daemon reports when the telemetry server decides (v1.49.2). */
export const RULE_PAUSED_BY_SERVER = "paused_by_server";
export const RULE_STOPPED_BY_SERVER = "stopped_by_server";
const RULE_NOTICE_PENDING = "notice_pending";

/** What this daemon does now:
 *    sending   it sends at the tier the person chose
 *    limited   it sends, at a lower tier the server allows
 *    paused    the server is not accepting telemetry now; it resumes on its own
 *    stopped   the server refused this install
 *    waiting   the person's setting is on, but nothing is sent yet (the
 *              notice, or the telemetry server has not answered yet)
 *    off       the person's setting (or this machine) keeps it off
 *    unknown   the setting is on, and this daemon does not report the server's answer */
export type TelemetrySending = "sending" | "limited" | "paused" | "stopped" | "waiting" | "off" | "unknown";

export type TelemetryEffective = {
  /** The person's own setting: what the switch shows. */
  localOn: boolean;
  /** The tier the person chose. */
  ownTier: string;
  sending: TelemetrySending;
  /** The tier it sends at now, "off" when it does not send. */
  tier: string;
  /** The daemon's reason as a sentence, "" when it gave none. */
  reason: string;
  /** True when the setting is on and the telemetry server has not answered
   *  yet (a newer daemon only): shown as waiting, never as sending. */
  unchecked: boolean;
};

type EffectiveInput = Pick<TelemetrySettings, "tier" | "active" | "local_active" | "effective_tier" | "rule" | "reason" | "server">;

/** sentence turns the daemon's reason ("off: the consent tier is off") into a
 *  line to show: first letter up, a full stop at the end. */
export function sentence(text: string | undefined | null): string {
  const t = (text ?? "").trim();
  if (!t) return "";
  const s = t[0]!.toUpperCase() + t.slice(1);
  return /[.!?)]$/.test(s) ? s : `${s}.`;
}

/** telemetryEffective is the one reading of the settings every surface uses:
 *  the person's own setting next to what this daemon really does. A server
 *  pause or refusal is never shown as on, and an older daemon's local answer
 *  is never shown as sending. */
export function telemetryEffective(s: EffectiveInput): TelemetryEffective {
  const newer = s.local_active !== undefined || s.effective_tier !== undefined || s.server !== undefined;
  const localOn = s.local_active ?? s.active;
  const ownTier = s.tier || "off";
  const rule = s.rule ?? "";
  let sending: TelemetrySending;
  if (rule === RULE_STOPPED_BY_SERVER || (localOn && s.server?.stopped)) sending = "stopped";
  else if (rule === RULE_PAUSED_BY_SERVER || (localOn && s.server?.paused)) sending = "paused";
  else if (rule === RULE_NOTICE_PENDING) sending = "waiting";
  else if (!localOn) sending = "off";
  else if (!newer) sending = "unknown";
  else if (!s.active) sending = "waiting";
  else if (s.server !== undefined && !s.server.checked) sending = "waiting";
  else if (s.server?.limited && s.effective_tier && s.effective_tier !== ownTier) sending = "limited";
  else sending = "sending";
  const tier = sending === "sending" || sending === "limited" ? s.effective_tier || ownTier : "off";
  return {
    localOn,
    ownTier,
    sending,
    tier,
    reason: sentence(s.reason),
    unchecked: sending === "waiting" && s.active && s.server !== undefined && !s.server.checked,
  };
}

/** sendingLine says in plain words what this daemon does now. */
export function sendingLine(e: TelemetryEffective): string {
  switch (e.sending) {
    case "sending":
      return `On, at the ${tierLabel(e.tier)} level.`;
    case "limited":
      return `On, at the ${tierLabel(e.tier)} level: the telemetry server lowers your ${tierLabel(e.ownTier)} level.`;
    case "paused":
      return "Paused by the telemetry server. It resumes on its own when the server accepts usage telemetry again.";
    case "stopped":
      return "Stopped: the telemetry server refused this install.";
    case "waiting":
      return e.unchecked ? "Not sending yet: waiting for the telemetry server's first answer." : "Not sending yet.";
    case "unknown":
      return "This version of Observer does not report whether the telemetry server accepts it.";
    default:
      return "Off. Nothing is sent.";
  }
}

/** pauseDroppedLine says how many staged events the telemetry server's
 *  pause dropped before they were sent ("" when none, or an older daemon). */
export function pauseDroppedLine(s: Pick<TelemetrySettings, "pause_dropped" | "pause_dropped_at">): string {
  const n = s.pause_dropped ?? 0;
  if (n <= 0) return "";
  const what = n === 1 ? "1 event that was ready to send was" : `${n} events that were ready to send were`;
  const when = s.pause_dropped_at ? ` Last: ${s.pause_dropped_at}.` : "";
  return `${what} dropped because the telemetry server paused or limited usage telemetry first. They are never sent.${when}`;
}

/** telemetryErrorText is the sentence a refused telemetry write shows: the
 *  daemon's own words, or a plain fallback. */
export function telemetryErrorText(status: number, body: string): string {
  if (status === 404) {
    return "This dashboard is not served by the Observer daemon, so it cannot change this. In a terminal, run observer telemetry show, observer telemetry consent or observer telemetry link.";
  }
  let msg = "";
  try {
    msg = (JSON.parse(body) as { error?: string } | null)?.error ?? "";
  } catch {
    msg = "";
  }
  return msg || body.trim() || `Request failed (${status}).`;
}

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
