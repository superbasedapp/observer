// securitySurface.ts: the Domains card's API (component security.surface,
// security gap closure lane C3). Mirrors internal/dashapi/securitysurface.go.

import type { SecFix } from "./reasonFix";

export const SURFACE_PATH = "/api/security/surface";
export const SURFACE_ACTION_PATH = "/api/security/surface/action";

export type SurfaceHost = {
  host: string;
  ticked: boolean;
  state?: string;
  reason?: string;
  address?: string;
  ports?: string[];
  no_answer?: number[];
  requests?: number;
  findings?: number;
};

export type SurfaceRecorded = {
  driver: string;
  outcome: string;
  findings: number;
  new: number;
  closed: number;
  complete: boolean;
};

export type SurfaceDomain = {
  name: string;
  method: "dns" | "file";
  proof_name: string;
  proof_value: string;
  accepted_at: string;
  hosts: SurfaceHost[];
  found?: string[];
  last_run?: string;
  proven: boolean;
  proof_detail?: string;
  limit_stopped?: boolean;
  stopped?: boolean;
  ticks?: string[];
  recorded?: SurfaceRecorded[];
};

export type SurfaceState = {
  compiled: boolean;
  selected: boolean;
  /** The sentence that marks the check as beta: what it was really tested against. */
  beta?: string;
  error?: string;
  domains: SurfaceDomain[];
  running?: { domain: string; started: string; hosts_done: number; hosts: number; stopping: boolean };
  rate_per_second: number;
  per_host: number;
  nuclei_available: boolean;
  nuclei_reason?: string;
  certspotter: boolean;
  templates_installed: boolean;
  templates_installing?: boolean;
  accept_text: string;
  /** The card's reasons with their fixes (the component, nuclei, the
   *  templates). */
  fixes?: SecFix[];
  nuclei_installing?: boolean;
  /** What the person accepts before nuclei is downloaded. */
  nuclei_accept_text?: string;
};

export type SurfaceAction = {
  action:
    | "add_domain"
    | "remove_domain"
    | "add_host"
    | "remove_host"
    | "tick"
    | "untick"
    | "prove"
    | "run"
    | "stop"
    | "install_templates"
    | "certspotter_set"
    | "certspotter_remove"
    | "install_nuclei"
    | "set_limits";
  domain?: string;
  host?: string;
  method?: "dns" | "file";
  accept?: boolean;
  ticks?: string[];
  // key is the person's own Cert Spotter key (certspotter_set only); it goes
  // to the keychain and is never shown again.
  key?: string;
  // set_limits' new limits.
  rate_per_second?: number;
  per_host?: number;
};

export type SurfaceActionResult = { ok: boolean; message?: string };

// hostStateWords says a host's last run in plain words. A host that was not
// checked never reads as clean.
const HOST_STATE_WORDS: Record<string, string> = {
  checked: "checked",
  no_web_port: "checked, no web port is open",
  no_answer: "no web port answered (the host may be down; older findings stay open)",
  no_such_name: "the name does not resolve",
  partial: "partly checked",
  limit: "stopped at the request limit",
  stopped: "stopped",
  third_party: "points at another company's service, not checked",
  refused: "refused, not checked",
  not_proven: "not checked, the domain is not proven",
  not_ticked: "not ticked, not checked",
  dns_failed: "the lookup failed, not checked",
};

export function hostStateWords(state?: string): string {
  if (!state) return "never checked";
  return HOST_STATE_WORDS[state] ?? state;
}

// recordedLine says one engine's record of the last run.
export function recordedLine(r: SurfaceRecorded): string {
  const name = r.driver === "surface" ? "Observer's checks" : r.driver === "surface-nuclei-exposure" ? "nuclei exposures" : "nuclei attack templates";
  const n = `${r.findings} ${r.findings === 1 ? "finding" : "findings"}`;
  if (r.outcome === "not_scanned") return `${name}: not checked.`;
  // Older findings close only where the run checked in full: a port that
  // answered or refused, a name that is gone, a removed host.
  const partial = `${r.closed} older closed where it checked in full, the rest kept`;
  if (r.outcome === "unknown" || r.outcome === "failed") return `${name}: incomplete, ${n}, ${partial}.`;
  const tail = r.complete ? `${r.closed} closed` : partial;
  return `${name}: ${r.outcome === "clean" ? "clean" : n}, ${r.new} new, ${tail}.`;
}
