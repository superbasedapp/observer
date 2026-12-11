// cliTwinsSandbox.ts - the web twins of the sandbox and cloud-session CLI
// verbs that had no dashboard route (T18.3, cmd/observer
// cliparity_routes_sandbox2_*.go). Each route runs the same function its verb
// runs. All are owner-local and carry the confirm token. A route answers 404
// while its component is inactive, so a card hides itself on a 404.

import { fetchJSON, localConfirmHeaders } from "@/lib/api";

// ---- routes (spelled out: the parity test scans for these literals) ----

/** GET: `observer sandbox whoami`. */
export const SANDHOLD_WHOAMI_PATH = "/api/terminal/sandbox/sandhold/whoami";
/** POST {name, ttl}: `observer sandbox key` (the key comes back once). */
export const SANDHOLD_KEY_PATH = "/api/terminal/sandbox/sandhold/key";

/** GET: `observer sandbox content status`. */
export const SANDBOX_CONTENT_STATUS_PATH = "/api/terminal/sandbox/content/status";
/** POST {kind}: `observer sandbox content fetch [--kind K]`. */
export const SANDBOX_CONTENT_FETCH_PATH = "/api/terminal/sandbox/content/fetch";

/** GET ?repo=: what `observer sandbox oci devcontainer accept` would accept. */
export const OCI_DEVCONTAINER_PATH = "/api/terminal/sandbox/oci/devcontainer";
/** POST {repo, image}: `observer sandbox oci devcontainer accept --repo R`. */
export const OCI_DEVCONTAINER_ACCEPT_PATH = "/api/terminal/sandbox/oci/devcontainer/accept";
/** POST {repo}: `observer sandbox oci devcontainer revoke --repo R`. */
export const OCI_DEVCONTAINER_REVOKE_PATH = "/api/terminal/sandbox/oci/devcontainer/revoke";
/** POST {socket}: `observer sandbox oci forget-engine [--socket S]`. */
export const OCI_FORGET_ENGINE_PATH = "/api/terminal/sandbox/oci/forget-engine";
/** POST starts, GET polls: `observer sandbox oci image pull`. */
export const OCI_IMAGE_PULL_PATH = "/api/terminal/sandbox/oci/image/pull";
/** POST: `observer sandbox oci image prune`. */
export const OCI_IMAGE_PRUNE_PATH = "/api/terminal/sandbox/oci/image/prune";

/** GET: the agents and choices `observer cloud-session init` takes. */
export const CLOUD_SESSION_AGENTS_PATH = "/api/cloud-session/repo/agents";
/** POST {agent, repo, ..., dry_run}: `observer cloud-session init`. */
export const CLOUD_SESSION_INIT_PATH = "/api/cloud-session/repo/init";
/** POST {agent, repo, dry_run}: `observer cloud-session remove`. */
export const CLOUD_SESSION_REMOVE_PATH = "/api/cloud-session/repo/remove";

// ---- shapes ----

export type SandholdWhoami = {
  org: string;
  user: string;
  admin: boolean;
  via: string;
  keyId: string;
  account?: string;
  name?: string;
  email?: string;
  orgName?: string;
};
export type SandholdWhoamiReply = { node: string; whoami: SandholdWhoami };
export type SandholdKeyReply = { node: string; id: string; key: string; expires_at: string; note: string };

export type SandboxContentKind = { kind: string; component: string; active: boolean };
export type SandboxContentReply = { lines: string[] | null; kinds: SandboxContentKind[]; ok?: boolean; error?: string };

export type DevcontainerView = {
  repo: string;
  image: string;
  env: string[];
  dropped_env: string[];
  ignored: string[];
  accepted: boolean;
  accepted_image: string;
};
export type OciLinesReply = { lines: string[]; ok: boolean; error?: string };
export type OciPullState = {
  state: "" | "running" | "done" | "failed";
  lines: string[] | null;
  error?: string;
  started_at?: string;
  finished_at?: string;
};

export type CloudSessionChoices = {
  agents: string[];
  destinations: string[];
  shares: string[];
  install_sources: string[];
  guard_modes: string[];
};
export type CloudSessionRepoReply = { repo: string; dry_run: boolean; output: string };

// ---- calls ----

/** getConfirmed sends a GET that needs the confirm token's header (a GET
 * that makes the daemon call the SandHold node). */
export async function getConfirmed<T>(path: string): Promise<T> {
  return fetchJSON<T>(path, undefined, { headers: await localConfirmHeaders() });
}

/** postSandboxTwin sends one owner-local write with the confirm token. */
export async function postSandboxTwin<T>(path: string, body: unknown): Promise<T> {
  return fetchJSON<T>(path, undefined, {
    method: "POST",
    headers: await localConfirmHeaders(),
    body: JSON.stringify(body ?? {}),
  });
}
