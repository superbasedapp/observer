// cliTwins.ts - the web twins of CLI verbs that had no dashboard route (T18.3,
// Rahul 2026-12-07: "anything that we do on console, we should also be able to
// do via the web UI"). Each route below runs the same function its verb runs
// (cmd/observer cliparity_routes*.go). All are owner-local; a write carries the
// confirm token (localConfirmHeaders). A route answers 404 while the component
// that owns its verb is inactive, so a card hides itself on a 404.

import { fetchJSON, localConfirmHeaders } from "@/lib/api";

// ---- routes (spelled out: the parity test scans for these literals) ----

/** GET: `observer sessions holds`. */
export const SESSION_HOLDS_PATH = "/api/sessions/holds";
/** POST {session_id, note}: `observer sessions hold`. */
export const SESSION_HOLD_PATH = "/api/sessions/holds/hold";
/** POST {session_id}: `observer sessions release`. */
export const SESSION_RELEASE_PATH = "/api/sessions/holds/release";

/** GET ?session&tool&since&limit: `observer mcp-audit list`. */
export const MCP_AUDIT_LIST_PATH = "/api/mcp-audit/list";
/** GET ?since&limit: `observer mcp-audit denied`. */
export const MCP_AUDIT_DENIED_PATH = "/api/mcp-audit/denied";
/** GET ?since: `observer mcp-audit stats`. */
export const MCP_AUDIT_STATS_PATH = "/api/mcp-audit/stats";
/** GET ?since&limit: `observer mcp-audit top-paths`. */
export const MCP_AUDIT_TOP_PATHS_PATH = "/api/mcp-audit/top-paths";
/** POST {older_than, confirm}: `observer mcp-audit purge --older-than X --yes`. */
export const MCP_AUDIT_PURGE_PATH = "/api/mcp-audit/purge";

/** GET ?limit: `observer handoff list`. */
export const HANDOFFS_PATH = "/api/handoffs";
/** GET: `observer eval scorers` (and `observer obs eval scorers`). */
export const EVAL_SCORERS_PATH = "/api/eval/scorers";

/** GET: `observer process status`. */
export const PROCESS_STATUS_PATH = "/api/process/status";
/** GET ?session&limit: `observer process stats`. */
export const PROCESS_STATS_PATH = "/api/process/stats";
/** POST {session_id, before, dry_run}: `observer process compact`. */
export const PROCESS_COMPACT_PATH = "/api/process/compact";

/** GET: `observer index status`. */
export const INDEX_STATUS_PATH = "/api/codeintel/index/status";
/** POST {path, recursive}: `observer index delete`. */
export const INDEX_DELETE_PATH = "/api/codeintel/index/delete";
/** POST {path}: `observer index ignore`. */
export const INDEX_IGNORE_PATH = "/api/codeintel/index/ignore";

/** GET: `observer archive status`. */
export const ARCHIVE_STATUS_PATH = "/api/storage/archive/status";
/** POST {project}: `observer archive rehydrate`. */
export const ARCHIVE_REHYDRATE_PATH = "/api/storage/archive/rehydrate";

/** POST {run}: `observer terminals stop` (records cli_stop). */
export const TERMINAL_STOP_PATH = "/api/terminal/runs/stop";
/** GET: `observer workspaces ls`. */
export const WORKSPACES_PATH = "/api/terminal/workspaces";
/** POST {id}: `observer workspaces rm`. */
export const WORKSPACE_RM_PATH = "/api/terminal/workspaces/rm";

/** POST {dir, digest}: `observer security trust revoke`. */
export const TRUST_REVOKE_PATH = "/api/security/trust/revoke";

// ---- shapes ----

export type SessionHold = { session_id: string; held_at: string; note: string; exists: boolean };
export type SessionHoldsReply = { holds: SessionHold[]; scope: string; note: string };

// mcp-audit rows are the CLI's --json shape (Go field names).
export type McpAuditRow = {
  Ts: string;
  SessionID: string;
  Tool: string;
  RequestHash: string;
  PathRequested: string;
  ResponseBytes: number;
  ResponseTruncated: boolean;
  ResponseOK: boolean;
  Reason: string;
  Duration: number;
};
export type McpAuditStats = {
  Since: number;
  Total: number;
  OK: number;
  Denied: number;
  Truncated: number;
  ByTool: Record<string, number> | null;
};
export type McpAuditTopPath = { Path: string; Calls: number; TotalBytes: number; OKCalls: number; DeniedCalls: number };

export type HandoffRow = {
  id: number;
  created_at: string;
  source_session_id: string;
  source_tool: string;
  target_tool: string;
  carry_mode: string;
  fork_kind: string;
  fork_message_index?: number;
  target_session_id?: string;
  delivery: string;
  delivery_ref: string;
  project_root?: string;
};

export type ProcessStatusReply = {
  enabled: boolean;
  backend: string;
  retention_days: number;
  total: number;
  attributed: number;
  unattributed: number;
  derived: number;
  by_tool: Record<string, number> | null;
  long_running_children: number;
  recent_findings: number;
  ebpf_available?: boolean;
};
export type CaptureStats = {
  observed: number;
  kept: number;
  folded: number;
  rolled_up: number;
  service_kept: number;
  service_rolled_up: number;
  dropped: number;
};
export type ProcessStatsSession = {
  session_id: string;
  rows: number;
  rollup_rows: number;
  bytes_estimate: number;
  last_activity?: string;
  legacy: boolean;
  if_replayed?: { rows_kept: number; rows_removed: number; rollup_groups: number; bytes_estimate: number };
  replay_error?: string;
};
export type ProcessStatsReply = {
  capture_enabled: boolean;
  budget: Record<string, number>;
  total_rows: number;
  unattributed_rows: number;
  sessions: ProcessStatsSession[];
};
export type ProcessCompactReply = {
  summary: {
    considered: number;
    compacted: number;
    unchanged: number;
    skipped_active: number;
    skipped_before: number;
    failed: number;
    rows_before: number;
    rows_after: number;
    rollup_groups: number;
  };
  output: string;
  dry_run: boolean;
  error?: string;
};

export type IndexStatusReply = {
  projects: { project: string; counts: Record<string, number> }[];
  archived: { project: string; last_indexed_at: number; rows_archived: number }[];
};
export type IndexIgnoreReply = {
  root: string;
  deleted: string[];
  already_ignored: boolean;
  ignore_line?: string;
  config_file: string;
};

export type ArchiveStatusReply = {
  enabled: boolean;
  path: string;
  process_archive_days: number;
  process_windows_archived: number;
  process_rows_archived: number;
  codeintel_projects_archived: number;
  codeintel_rows_archived: number;
  hot_db_bytes: number;
  hot_db_reclaimable_bytes: number;
  archive_db_bytes: number;
};
export type RehydrateReply = {
  project: string;
  result: "restored" | "not-archived" | "already-hot" | "reindex-required" | string;
  rows_restored: number;
  reason: string;
  last_indexed?: string;
};

export type ManagedWorkspace = {
  id: string;
  source: string;
  origin: string;
  branch?: string;
  run_id: string;
  created_at: string;
  kept?: string;
};
export type WorkspacesReply = {
  root: string;
  workspaces: ManagedWorkspace[];
  return_repos: { id: string; repo: string; fetch: string }[];
};

// ---- writes ----

/** postTwin sends one owner-local write with the confirm token. */
export async function postTwin<T>(path: string, body: unknown): Promise<T> {
  return fetchJSON<T>(path, undefined, {
    method: "POST",
    headers: await localConfirmHeaders(),
    body: JSON.stringify(body ?? {}),
  });
}

/** rehydrateWords says what a rehydrate did, in one line. */
export function rehydrateWords(r: RehydrateReply): string {
  switch (r.result) {
    case "restored":
      return `Restored ${r.project} (${r.rows_restored} rows).`;
    case "not-archived":
      return `${r.project} is not archived. Nothing to do.`;
    case "already-hot":
      return `${r.project} was re-indexed after it was archived. Kept the live index and cleared the stale marker.`;
    case "reindex-required":
      return `Cannot replay ${r.project}: ${r.reason}. Run \`observer index ${r.project}\` to rebuild it.`;
  }
  return `${r.project}: ${r.result}`;
}

/** fmtBytesShort renders a byte count (KiB steps). */
export function fmtBytesShort(n: number): string {
  if (!Number.isFinite(n) || n < 1024) return `${Math.max(0, Math.round(n || 0))} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}
