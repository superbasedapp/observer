// cliTwinsMisc.ts - more web twins of CLI verbs that had no dashboard route
// (T18.3, cliTwins.ts's sibling). Each route runs the same function its verb
// runs (cmd/observer cliparity_routes_{cloud,routing,misc}.go). All
// are owner-local; a POST carries the confirm token (postTwin).

// ---- routes (spelled out: the parity test scans for these literals) ----

/** GET: `observer cloud job <id>`. */
export const cloudJobPath = (id: string) => `/api/cloud/jobs/${encodeURIComponent(id)}`;

/** POST {name, content}: `observer routing import-benchmark <file>` (a dry run). */
export const ROUTING_BENCHMARK_CHECK_PATH = "/api/routing/benchmark/check";

/** POST {}: `observer org policy repair`. */
export const POLICY_FAMILIES_REPAIR_PATH = "/api/enrolment/policy-families/repair";
/** GET ?provider&scope&target_os&...: `observer org emit-managed-settings` (prints, never writes). */
export const ORG_MANAGED_SETTINGS_PATH = "/api/org/managed-settings";

/** GET: `observer config migrate --dry-run`; POST {}: `observer config migrate`. */
export const CONFIG_MIGRATE_PATH = "/api/config/migrate";

/** GET ?system: `observer service status`. */
export const SERVICE_STATUS_PATH = "/api/service/status";
/** GET ?system&lines: `observer service logs -n N`. */
export const SERVICE_LOGS_PATH = "/api/service/logs";

// ---- shapes ----

export type CloudJob = {
  id: string;
  state: string;
  terminal_reason?: string;
  feature: string;
  attempts: number;
  created_at: string;
  updated_at: string;
};

export type BenchmarkCheckReply = {
  name: string;
  provenance: string;
  placements: { model: string; tier: string }[];
  note: string;
};

export type PolicyRepairReply = { repaired: boolean; moved_to?: string; note: string };

export type ManagedSettingsReply = { files: { name: string; content: string }[]; text: string; args: string[] };

export const MANAGED_PROVIDERS = ["claude-code", "codex", "cortex-code", "ibm-bob", "claude-desktop", "cursor", "devin"] as const;

export type ConfigMigrateReply = {
  path: string;
  exists: boolean;
  dry_run: boolean;
  migrated: boolean;
  skipped: boolean;
  skip_reason: string;
  from_version: number;
  to_version: number;
  changes: { kind: string; from?: string; to?: string; note?: string }[];
};

/** migrateChangeWords renders one change as the CLI does. */
export function migrateChangeWords(c: ConfigMigrateReply["changes"][number]): string {
  if (c.kind === "rename") return `${c.from} -> ${c.to}${c.note ? ` (${c.note})` : ""}`;
  if (c.kind === "remove") return `${c.from} removed${c.note ? ` (${c.note})` : ""}`;
  return c.note ?? c.kind;
}

/** migrateNeeded reports whether a dry run found something to change. */
export function migrateNeeded(r: ConfigMigrateReply): boolean {
  return r.exists && !r.skipped && r.changes.length > 0;
}

export type ServiceCapture = { command: string; output: string; exit_code: number };
