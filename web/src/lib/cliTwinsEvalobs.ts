// cliTwinsEvalobs.ts - web twins of the eval, admission and report verbs
// (T18.3, Rahul 2026-12-07: "anything that we do on console, we should also
// be able to do via the web UI"). Each route runs the same function its verb
// runs (cmd/observer cliparity_routes_evalobs*.go). All are owner-local; a
// write carries the confirm token (postTwin). A route answers 404 while the
// component that owns its verb is inactive.

// ---- routes (spelled out: the parity test scans for these literals) ----

/** POST {dataset, scorers, name, judge_*}: `observer eval run`. */
export const EVAL_RUN_PATH = "/api/obs/eval/run";
/** POST {name, description, limit}: `observer eval dataset create-from-traces`. */
export const EVAL_FROM_TRACES_PATH = "/api/obs/eval/datasets/from-traces";
/** GET: `observer obs admission lint`. */
export const ADMISSION_LINT_PATH = "/api/obs/admission/lint";
/** POST {limit}: `observer obs admission simulate` (records nothing). */
export const ADMISSION_SIMULATE_PATH = "/api/obs/admission/simulate";
/** POST {}: `observer obs admission verify` (records nothing). */
export const ADMISSION_VERIFY_PATH = "/api/obs/admission/verify";
/** GET ?period=week|month: `observer report share`. */
export const REPORT_SHARE_PATH = "/api/report/share";
/** GET ?days&project&min_sample: `observer model-value --json`. */
export const MODEL_VALUE_PATH = "/api/routing/model-value";
/** POST {project, days, min_failures, apply, targets}: `observer learn`. */
export const LEARN_PATH = "/api/learn";
/** POST {project, rev}: `observer loc reconcile`. */
export const LOC_RECONCILE_PATH = "/api/loc/reconcile";
/** POST {project} or {all}: `observer guidance scan`. */
export const GUIDANCE_SCAN_PATH = "/api/projects/guidance/scan";
/** GET ?table&format&days&project (a download): `observer export`. */
export const EXPORT_ROWS_PATH = "/api/export/rows";
/** GET: `observer contract --json`. */
export const CONTRACT_PATH = "/api/contract";
/** POST {dry_run}: `observer digest send` (dry_run true previews). */
export const DIGEST_SEND_PATH = "/api/digest/send";

// ---- shapes ----

export type EvalRunReply = {
  run_id: number;
  dataset: string;
  total: number;
  passed: number;
  pass_rate: number;
  mean_score: number;
};
export type EvalFromTracesReply = { id: number; name: string; added: number };

export type AdmissionLintReply = { issues: string[]; fatal: boolean; fatal_count: number };
export type AdmissionSimulateReply = {
  disabled: boolean;
  replayed: number;
  policy_hash: string;
  judge_calls: number;
  would_block: number;
  decisions: Record<string, number>;
  per_criterion: Record<string, number>;
};
export type AdmissionVerifyReply = {
  checks: { check: string; status: "PASS" | "FAIL" | "WARN" | "SKIP"; detail: string }[];
  fatal_lint: string[];
  overall: "PASS" | "FAIL";
};

export type ReportShareReply = {
  period: string;
  kind: string;
  total_usd: number;
  turn_count: number;
  markdown: string;
  svg: string;
};

// model-value rows are modelvalue.Report's JSON (only what the card shows).
export type ModelValueCell = {
  model: string;
  turn_kind: string;
  tier?: string;
  turns: number;
  cost_per_turn_usd?: number;
  latency_p50_ms: number;
  error_rate: number;
  tool_failure_rate: number;
};
export type ModelValueDelta = {
  turn_kind: string;
  baseline_model: string;
  candidate_model: string;
  verdict: string;
  verdict_basis?: string;
  project_id?: number;
};
export type ModelValueReply = {
  window_days: number;
  caveat: string;
  global_cells: ModelValueCell[] | null;
  deltas: ModelValueDelta[] | null;
};

export type LearnRule = {
  command_summary: string;
  error_category?: string;
  failure_count: number;
  recovery_count: number;
  edited_files?: string[] | null;
  project?: string;
};
export type LearnReply = {
  rules: LearnRule[];
  applied: boolean;
  targets?: string[];
  written?: { path: string; changed: boolean }[];
  error?: string;
};

export type LocReconcileReply = {
  project: string;
  rev: string;
  git_added: number;
  git_deleted: number;
  counted_line: string;
  note: string;
};

export type GuidanceScanReply = {
  scanned_at: string;
  roots: {
    root: string;
    added: number;
    updated: number;
    tombstoned: number;
    unchanged: number;
    files: number;
    incomplete?: boolean;
    error?: string;
  }[];
  skipped_missing: number;
  skipped_filtered: number;
  incomplete: number;
  not_reached: number;
  duration_ms: number;
};

export type ContractReply = {
  contract_version: number;
  mcp: { server_name: string; tools: { name: string; tier: string; config_gated?: boolean }[] };
  adapters: { tool: string; proxy_route: string; mcp_available: boolean; token_tier: string }[];
};

export type DigestSendReply = { period: string; to: string[]; subject: string; text: string; sent: boolean };

/** guidanceScanWords says what a guidance scan did, in one line. */
export function guidanceScanWords(r: GuidanceScanReply): string {
  if (r.roots.length === 0) return "No project scanned (unknown, filtered out, or not on this machine).";
  const sum = r.roots.reduce(
    (a, x) => ({ files: a.files + x.files, added: a.added + x.added, updated: a.updated + x.updated, gone: a.gone + x.tombstoned }),
    { files: 0, added: 0, updated: 0, gone: 0 },
  );
  const failed = r.roots.filter((x) => x.error).length;
  return (
    `Scanned ${r.roots.length} project(s): ${sum.files} files, ${sum.added} added, ${sum.updated} updated, ${sum.gone} gone` +
    (failed ? `, ${failed} failed` : "") +
    (r.not_reached ? `, ${r.not_reached} not reached (the next pass continues)` : "") +
    "."
  );
}
