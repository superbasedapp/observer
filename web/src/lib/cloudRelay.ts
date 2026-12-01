// cloudRelay.ts - the node dashboard's client for the sealed cloud-session
// relay (lane CCP-C, hardened by lane CCP-INT; docs/cloud-sessions.md
// "Individual delivery through the sealed relay"). Every route runs one
// `observer cloud relay <verb> --json` on this machine and relays its JSON as
// `result`.

import { fetchJSON } from "@/lib/api";

export const CLOUD_RELAY_PATH = "/api/cloud/relay";

export interface CloudRelayStatus {
  on: boolean;
  reason?: string;
  consent_version?: string;
  current_consent_version: string;
  consent_title: string;
  consent_points: string[];
  accepted_at?: string;
  key_id?: string;
  public_key?: string;
  registered_at?: string;
  registered_elsewhere_at?: string;
  pending_revoke_at?: string;
  last_pull_at?: string;
  last_pull_frames: number;
  last_landed_rows: number;
  last_rejected_frames: number;
  last_dropped_frames?: number;
  last_error?: string;
  total_frames: number;
  total_rows: number;
  total_rejected?: number;
  total_rejected_sender_mac?: number;
  total_dropped?: number;
  landing_rows_per_day?: number;
  retention_seconds: number;
  pull_interval_seconds: number;
}

export interface CloudRelayEnableResult {
  ok: boolean;
  key_id: string;
  public_key: string;
  token: string;
  /** The sender MAC secret (SBO_CLOUD_SESSION_RELAY_MAC): shown once, never sent to the relay. */
  sender_mac: string;
  relay_url: string;
  relay_host: string;
  env: Record<string, string>;
  /** The paste order of env, as the node gives it. */
  env_order?: string[];
  /** Optional variables (SBO_CLOUD_SESSION_GUARD=guard). */
  optional_env?: Record<string, string>;
  network_secret_host: string;
  network_secret_header: string;
  network_secret_value: string;
  plugins_url: string;
  marketplace: string;
  plugin: string;
  dropped_frames: number;
  token_expires_at?: string;
}

export interface CloudRelayEnvelope<T> {
  ok: boolean;
  result?: T;
  exit_error?: string;
}

// The reasons the pull lane is off (cloudrelay.PullAllowed), in plain words.
export const RELAY_REASON: Record<string, string> = {
  not_opted_in: "Off. Nothing is sent or collected until you accept the relay consent.",
  opted_out: "Off. You turned the relay off.",
  consent_outdated: "Paused. What the relay does changed; read and accept the new text to resume.",
  no_relay_key: "Paused. This computer's relay key or sender secret is missing; turn the relay on again to make new ones.",
  not_registered: "Paused. The relay has not accepted this computer's key yet; turn it on again.",
  registered_elsewhere:
    "Stopped. Another computer on your account turned the relay on (or a newer key replaced this one), so this computer no longer collects. Turn it on again here to take it back.",
  not_signed_in: "Paused. Sign in to SuperBased on this computer (above) so it can collect from the relay.",
};

export function relayReasonText(reason: string | undefined): string {
  if (!reason) return "";
  return RELAY_REASON[reason] ?? reason;
}

// The paste order when the node gives none.
const DEFAULT_ENV_ORDER = [
  "SBO_CLOUD_SESSION_DESTINATION",
  "SBO_CLOUD_SESSION_RELAY_KEY",
  "SBO_CLOUD_SESSION_RELAY_MAC",
  "SBO_CLOUD_SESSION_RELAY_URL",
];

// relayEnvLines renders the environment variables in the order a person
// pastes them.
export function relayEnvLines(env: Record<string, string>, order: string[] = DEFAULT_ENV_ORDER): string {
  return order
    .filter((k) => env[k])
    .map((k) => `${k}=${env[k]}`)
    .join("\n");
}

function post<T>(path: string, body: unknown): Promise<CloudRelayEnvelope<T>> {
  return fetchJSON<CloudRelayEnvelope<T>>(path, undefined, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export function cloudRelayEnable(consentVersion: string, rotate = false) {
  return post<CloudRelayEnableResult>("/api/cloud/relay/enable", { consent_version: consentVersion, rotate });
}

export function cloudRelayDisable() {
  return post<{ ok: boolean; deleted_frames: number; service_error?: string; pending_revoke?: boolean }>(
    "/api/cloud/relay/disable",
    {},
  );
}

export function cloudRelayPull() {
  return post<{
    ok: boolean;
    frames: number;
    rows: number;
    rejected: number;
    rejected_sender_mac?: number;
    dropped?: number;
    kept: number;
    skipped?: string;
    error_class?: string;
  }>("/api/cloud/relay/pull", {});
}
