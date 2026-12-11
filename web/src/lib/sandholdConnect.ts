// sandholdConnect.ts is the pure half of the SandHold card
// (components/SandholdConnect.tsx): the sign-in's states as the daemon names
// them (cmd/observer/sandbox_sandhold_dashboard.go), what the card says in
// each (one table row per state), the request bodies, and the lifetime
// fields of [terminal.sandbox.sandhold]. No fetching here. There is no
// default node: the person names theirs, unless a node is already saved or
// SANDHOLD_URL is set in the daemon's environment.

import type { SandholdUseView } from "./sandholdUse.ts";

/** Where the daemon's sign-in stands (GET /api/terminal/sandbox/sandhold/connect). */
export type SandholdFlow = {
  state: string;
  node?: string;
  user_code?: string;
  page?: string;
  same_node?: boolean;
  open_page?: boolean;
  expires_at?: string;
  message?: string;
  fix?: string;
  notes?: string[];
};

/** How the card shows one state of the sign-in. */
export type FlowRow = {
  state: string;
  /** The sign-in is still going: the card polls and offers Stop. */
  running: boolean;
  /** The card shows the code and the approval page. */
  showCode: boolean;
  /** The card's heading for the state ("" for none). */
  title: string;
  /** "warn" for an end that kept nothing. */
  tone: "" | "warn" | "ok";
};

/** The states, as the daemon names them (sandholdFlow* in Go). */
export const FLOW_ROWS: FlowRow[] = [
  { state: "idle", running: false, showCode: false, title: "", tone: "" },
  { state: "starting", running: true, showCode: false, title: "Asking the node for a sign-in code", tone: "" },
  { state: "waiting", running: true, showCode: true, title: "Approve this machine on the node's page", tone: "" },
  { state: "connected", running: false, showCode: false, title: "Connected", tone: "ok" },
  { state: "denied", running: false, showCode: false, title: "Not connected", tone: "warn" },
  { state: "expired", running: false, showCode: false, title: "Not connected", tone: "warn" },
  { state: "cancelled", running: false, showCode: false, title: "Not connected", tone: "warn" },
  { state: "no_sign_in", running: false, showCode: false, title: "Not connected", tone: "warn" },
  { state: "failed", running: false, showCode: false, title: "Not connected", tone: "warn" },
];

/** flowRow is the row for a state; an unknown state reads as failed. */
export function flowRow(state: string | undefined): FlowRow {
  return FLOW_ROWS.find((r) => r.state === (state || "idle")) ?? FLOW_ROWS[FLOW_ROWS.length - 1];
}

/** How often the card asks where the sign-in stands. */
export const FLOW_POLL_MS = 2_000;

/** connectBody is a connect's body: the node typed, or none. */
export function connectBody(node: string): string {
  const n = node.trim();
  return JSON.stringify(n ? { node: n } : {});
}

/**
 * nodeAddressProblem is what is wrong with a typed node address before it is
 * sent ("" when nothing): the daemon checks it again. required: no node is
 * saved, so one must be typed (there is no default node).
 */
export function nodeAddressProblem(node: string, required: boolean): string {
  const n = node.trim();
  if (!n) return required ? "Type your SandHold node's address, starting with https://" : "";
  if (!/^https?:\/\/[^\s/]+/.test(n)) return "Type the node's address, starting with https://";
  return "";
}

/** minutesLeft is the whole minutes until iso (0 once past or unknown). */
export function minutesLeft(iso: string | undefined, now: number): number {
  if (!iso) return 0;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return 0;
  return Math.max(0, Math.ceil((t - now) / 60_000));
}

/** flowFromError reads the sign-in out of a refusal's body (a 409 or 422 carries it). */
export function flowFromError(body: string): { flow: SandholdFlow | null; error: string; fix?: string; code?: string } {
  try {
    const b = JSON.parse(body) as Record<string, unknown>;
    const flow =
      (b.connect as SandholdFlow | undefined) ?? (typeof b.state === "string" ? (b as unknown as SandholdFlow) : null);
    const error = typeof b.error === "string" ? b.error : flow?.message || "The daemon refused.";
    const fix = typeof b.fix === "string" ? b.fix : flow?.fix;
    const code = typeof b.code === "string" ? b.code : undefined;
    return { flow, error, fix, code };
  } catch {
    return { flow: null, error: body.trim() || "The daemon refused." };
  }
}

/** One isolation the connected node offers this machine (as read at connect). */
export type SandholdOffer = {
  tier: string;
  title: string;
  means?: string;
  networks: string[];
  default?: boolean;
};

/**
 * The org connection (an enrolled member reaching the org's SandHold node
 * with short-lived tokens from the org's Agent Access): reason is one of
 * org_changed, connected, available, not_in_build, not_enrolled,
 * agent_access_off, no_use_sandbox, agent_access_unreachable,
 * key_store_unavailable, registration_refused, org_server_unreachable,
 * node_unreachable, node_refused, no_published_node.
 */
export type SandholdOrgConnection = {
  available: boolean;
  reason: string;
  why: string;
  node?: string;
  required?: boolean;
};

/** GET /api/terminal/sandbox/sandhold: local facts only, never the key. */
export type SandholdPlace = {
  connected: boolean;
  node?: string;
  user?: string;
  org?: string;
  expires_at?: string;
  expired?: boolean;
  key_store?: string;
  from_env?: boolean;
  offers: SandholdOffer[];
  targets_error?: string;
  problem?: string;
  component_active: boolean;
  connect_command: string;
  confirm_token: string;
  template?: string;
  timeout_seconds: number;
  max_lifetime_seconds: number;
  /**
   * "key" (the node's browser sign-in), "org" (short-lived tokens from the
   * organization's Agent Access, no key kept) or "env" (SANDHOLD_API_KEY).
   */
  via?: string;
  /** The org connection's state: available or not and why. */
  org_connection?: SandholdOrgConnection;
  /** The sign-in in progress, when one runs. */
  connect?: SandholdFlow;
  /** How SandHold sandboxes are paid: the usage-credits terms. */
  credits?: string;
  /** Where a card is added and the credit is seen (SuperBased's Billing page). */
  billing_page?: string;
  /** Where the connected account stands, as the node last said. */
  plan?: SandholdPlan;
  /** Where Use SandHold stands (absent from an older daemon). */
  use?: SandholdUseView;
};

/**
 * SandholdPlan is the connected account's plan in usage-credits words
 * (GET /api/terminal/sandbox/sandhold/plan): one bill, SuperBased's, never
 * SandHold's prices or card check.
 */
export type SandholdPlan = {
  /** "starter", "verified" or absent. */
  grant?: string;
  /** The usage-credits terms, or what a node that does not bill says. */
  credits: string;
  grant_line?: string;
  /** What the grant limits a sandbox to (no money in it). */
  limits?: string;
  /** What to do about a card, on the Billing page ("" when nothing). */
  card_line?: string;
  card_needed?: boolean;
  billing_off?: boolean;
  billing_page: string;
  checked_at?: string;
  /** An org connection's plan: the organization's billing line and the
   *  limits only (no grant, card or Billing page). */
  org?: boolean;
  /** An org connection only: what the node says about its charges when it
   *  does not bill or only simulates them. */
  charges?: string;
};

/** [terminal.sandbox.sandhold] as the Settings save carries it. */
export type SandboxSandHoldConfig = {
  template: string;
  box_binary: string;
  timeout_seconds: number;
  max_lifetime_seconds: number;
  allow_pause: boolean;
};

/** The config's bounds (internal/config/sandbox_sandhold.go). */
export const SANDHOLD_TIMEOUT_MIN = 60;
export const SANDHOLD_TIMEOUT_MAX = 86_400;
export const SANDHOLD_LIFETIME_MAX = 30 * 86_400;

/**
 * lifetimeProblem is what the daemon would refuse in the lifetime fields
 * ("" when nothing): the box's create lifetime is 60 to 86400 seconds, and
 * the longest life is at least that and at most 30 days.
 */
export function lifetimeProblem(c: SandboxSandHoldConfig): string {
  const t = c.timeout_seconds || 900;
  const m = c.max_lifetime_seconds || 86_400;
  if (t < SANDHOLD_TIMEOUT_MIN || t > SANDHOLD_TIMEOUT_MAX) return "A box's lifetime is 60 to 86400 seconds.";
  if (m < t) return "The longest life cannot be shorter than a box's lifetime.";
  if (m > SANDHOLD_LIFETIME_MAX) return "The longest life is at most 30 days.";
  return "";
}

/** duration says a number of seconds in words ("15 minutes", "1 day"). */
export function duration(seconds: number): string {
  const unit = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
  if (seconds % 86_400 === 0) return unit(seconds / 86_400, "day");
  if (seconds % 3_600 === 0) return unit(seconds / 3_600, "hour");
  if (seconds % 60 === 0) return unit(seconds / 60, "minute");
  return unit(seconds, "second");
}
