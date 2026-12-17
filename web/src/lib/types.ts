import type { DoctorRemediation } from "./remediation";
import type { RequestClassSplitWire } from "./requestClassSplit";
import type { ContextGaugeWire } from "./sessionContextGauge";
// One definition, in the shared design system (shared/lib/types.ts):
// re-exported below where each used to be declared, and imported here for
// the declarations in this file that name them.
import type { CompressionMechStats, Reliability } from "@shared/lib/types";
// TypeScript shapes for the Go dashboard's /api/* responses.
// Field names mirror the Go JSON tags exactly so renaming on the
// backend doesn't silently break the frontend.

// ---------- /api/status ----------

export type ToolActivity = {
  tool: string;
  last_seen_at: string;
  action_count: number;
};

export type SnapshotCounts = {
  projects: number;
  sessions: number;
  actions: number;
  api_turns: number;
  file_state: number;
  failure_context: number;
  action_excerpts: number;
  token_usage: number;
  // Migration-036 cachetrack surface — drives the sidebar Cache badge.
  // Zero on installs that pre-date 036 or have [cachetrack].enabled
  // = false; the backend reads the count tolerantly.
  cache_events: number;
  suggestions: number;
  // Migration-040/041 surfaces — drive the sidebar Security and
  // Routing badges. Optional: absent entirely when the web build is
  // newer than the daemon serving /api/status.
  guard_events?: number;
  router_decisions?: number;
  // Sessions with activity in the last 15 minutes (the /api/live
  // definition, uncapped) — drives the sidebar Live badge.
  live_sessions?: number;
  // The same activity definition over the last 24 hours — drives the
  // sidebar Overview badge. The rest of this block are newer too, so all
  // are optional: an older daemon omits them and the badge hides.
  active_sessions_24h?: number;
  // Rows of project_patterns / plan_accounts / benchmark_runs — the
  // Patterns, Plans & limits and Benchmarks badges.
  project_patterns?: number;
  plan_accounts?: number;
  benchmark_runs?: number;
  // Open security issues as the Code security page header counts them
  // (stamped by the dashboard handler). Absent from the CLI's status, a
  // build without the security module, or when the read failed.
  open_issues?: OpenIssueCounts;
};

// OpenIssueCounts mirrors internal/diag/status.go's OpenIssueCounts: open
// security issues (findings grouped by issue, each issue once), with the
// ones whose worst finding is critical or high split out.
export type OpenIssueCounts = {
  total: number;
  critical: number;
  high: number;
};

export type StatusSnapshot = {
  // version is the build-stamped binary version (e.g. "1.8.2"). Empty
  // string in dev builds — never compare for update available when
  // version is missing or === "dev".
  version?: string;
  db_path: string;
  db_size_bytes: number;
  schema_version: number;
  counts: SnapshotCounts;
  last_action_at?: string;
  last_action_tool?: string;
  per_tool_last_seen: ToolActivity[];
  recent_failures_24h: number;
  // Serving-process identity (stamped by the dashboard handler). The
  // restart-pending banner compares started_at against config-save
  // timestamps to auto-clear after a real restart.
  started_at?: string;
  uptime_seconds?: number;
  // host_os is the DAEMON's runtime.GOOS ("darwin" / "linux" /
  // "windows") — the machine whose PTYs the terminals attach to, which
  // is NOT necessarily the machine running this browser. The terminal
  // key bar labels its modifier keys from it (lib/keyPlatform).
  // Optional on the wire: an older daemon omits it entirely.
  host_os?: string;
  // host_name is the DAEMON's own hostname (T-425): the top bar names the
  // machine when this dashboard is a remote one opened through the instance
  // switcher. Optional: an older daemon omits it.
  host_name?: string;
  // integrity is the persisted verdict of the daemon's background
  // `PRAGMA quick_check` (RES-3, codebase audit 2026-09-16). Absent
  // means the probe has NOT run on this database yet (a fresh install,
  // or one where [observer.db].integrity_check_max_gb size-gated it
  // off) — that is NOT a failure and must never render as one.
  integrity?: IntegrityStatus;
};

// IntegrityStatus mirrors internal/diag/status.go's IntegrityStatus — the
// status-surface projection of db.IntegrityVerdict.
export type IntegrityStatus = {
  // checked_at is when the probe finished (UTC, RFC3339).
  checked_at: string;
  // status is a closed vocabulary: "ok" | "corrupt" | "error". "error"
  // means the probe could not COMPLETE (timeout, locked file) — it says
  // nothing about the data, and must not be rendered as corruption.
  status: "ok" | "corrupt" | "error";
  // message is the pragma's own text, or the error's. Empty when ok.
  message?: string;
};

// ---------- /api/health/watcher ----------

// WatcherHealth mirrors internal/intelligence/dashboard/health.go.
// The sidebar consumes only the rollup counts; the per-file rows are
// typed for the future health panel.
export type WatcherHealthFile = {
  path: string;
  byte_offset: number;
  file_size: number;
  behind_bytes: number;
  last_parsed?: string;
  behind_seconds?: number;
  missing?: boolean;
  orphan_unmatched?: boolean;
  suspected_misrouted?: boolean;
  misroute_reason?: string;
  action_count?: number;
};

export type WatcherHealth = {
  files: WatcherHealthFile[];
  behind_count: number;
  behind_total_bytes: number;
  orphan_count: number;
  suspected_misrouted_count: number;
  // True when this daemon runs the file watcher (`observer start`); false
  // for a standalone dashboard. Absent on an older daemon.
  watcher_running?: boolean;
  checked_at: string;
};

// ---------- /api/status/scoped ----------

// StatusScoped is the window/tool/project-scoped equivalent of
// SnapshotCounts. Used by the Overview + Analysis headline tiles
// (Sessions / API turns / Token rows / Total sessions) so they honor
// the global filters instead of showing all-time numbers under a
// "window 30d" chip.
export type StatusScoped = {
  days: number;
  sessions: number;
  api_turns: number;
  token_usage: number;
  actions: number;
};

// ---------- time-series bucket metadata ----------
// Every time-series endpoint echoes how it bucketed (internal/timebucket
// Spec.Meta; docs/plans/chart-time-granularity-plan-2026-09-29.md): the
// granularity token, its width, the viewer zone it bucketed in (UTC when the
// requested zone was unknown - tz_fallback), whether Auto chose it, and the
// resolved window.
export type BucketGranularity = "5m" | "1h" | "1d" | "1w";

export type BucketMeta = {
  bucket: BucketGranularity;
  bucket_ms: number;
  tz: string;
  tz_fallback?: boolean;
  gran_auto: boolean;
  since: string;
  until: string;
};

/** GridPoint is one entry of a multi-key response's zero-fill `grid`. */
export type GridPoint = { bucket: string; t: number };

// ---------- /api/timeseries/cost ----------

export type CostPoint = {
  bucket: string;
  t: number;
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  cost_usd: number;
  turn_count: number;
  compression_bytes_saved: number;
  compression_tokens_saved_est: number;
  compression_cost_saved_usd_est: number;
  compression_turns: number;
};

export type CostTimeseries = BucketMeta & {
  metric: "cost";
  days: number;
  series: CostPoint[];
};

// ---------- /api/timeseries/actions ----------

export type ActionsPoint = {
  bucket: string;
  t: number;
  total: number;
  failures: number;
  by_tool: Record<string, number>;
};

export type ActionsTimeseries = BucketMeta & {
  metric: "actions";
  days: number;
  series: ActionsPoint[];
};

// ---------- /api/tools ----------

export type { ToolRow, ToolsResponse } from "@shared/lib/types";

// ---------- /api/projects ----------
// docs/plans/projects-page-roi-and-commit-alignment-plan-2026-09-21.md §3.4.
// The composite fields below are all `omitempty` on the wire (R7): an
// installation predating this feature, or a project the commit scanner has
// never touched, simply omits them. `id` absent means this row cannot be
// opened as a detail panel (fall back to the legacy `?root=` guidance
// SlideOver).

// CommitScanInfo is GET /api/project/{id}'s capture.commit_scan: what the
// last scan attempt hit (detail is git's own message), the folder git runs
// in when it differs from the stored root (a Windows path translated for a
// WSL daemon), when the last attempt and the last success were, and whether
// "Rescan now" is available here.
export type CommitScanInfo = {
  kind?: string;
  detail?: string;
  scan_root?: string;
  last_scan_at?: string;
  last_success_at?: string;
  failures: number;
  history_pending: boolean;
  can_rescan: boolean;
};

// CommitRescanResponse is POST /api/project/{id}/commit-scan's body.
export type CommitRescanResponse = {
  done: boolean;
  error?: string;
  capture: ProjectCaptureInfo;
};

export type ProjectCaptureInfo = {
  // The closed capture vocabulary (Go owner: internal/store
  // commitCaptureStates; copy in lib/vocabTones COMMIT_CAPTURE). Each
  // non-ok state names its cause; "error" is refined by commits_kind.
  commits:
    | "ok"
    | "catching_up"
    | "never_scanned"
    | "no_git"
    | "no_folder"
    | "root_missing"
    | "not_repo"
    | "error";
  // The failure kind when commits is "error" (timeout, dubious_ownership,
  // permission_denied, repo_unreadable, output_too_large, other).
  commits_kind?: string;
  // Project detail only: the full scan health behind the banner.
  commit_scan?: CommitScanInfo;
  // "none": no editor-reported human LOC capture for this project (never
  // render an AI share against it). "vscode": the superbased VS Code
  // extension has reported saves for it.
  human_loc: "none" | "vscode";
};

export type ProjectRow = {
  root_path: string;
  session_count: number;
  action_count: number;
  last_seen?: string;
  /**
   * REQUIRED (2026-09-22 rework finding #15): the Go wire always emits
   * `id` (projects.go's projectRow struct has no omitempty on it) — an
   * optional type here let `/api/project/${row.id}` compile against
   * `undefined` and fail only at request time. A project row without a
   * real id is a server-side contract violation, not a case this type
   * should model as valid.
   */
  id: number;
  /**
   * null/absent = no priced-turn activity for this project in the 30d
   * window (render "-"); a present 0 = every turn in the window priced,
   * genuinely to $0.00 (a known-free model — render "$0.00"). See
   * projects.go's projectRow.SpendUSD30d doc comment (finding #13).
   */
  spend_usd_30d?: number | null;
  /** Turns in the 30d window with no recorded cost and no pricing entry; absent when zero. */
  spend_unpriced_turns_30d?: number;
  // AI-authored CODE lines (added + modified, code-category files only
  // since 2026-09-28; docs/config lines used to be counted in).
  ai_code_lines_30d?: number;
  // Code-vs-comment split of the same lines (Go internal/loc.SplitAuthored);
  // absent when the window has no AI-authored lines. Needs no human
  // measurement, so it is honest even where capture.human_loc is "none".
  ai_split_30d?: ProjectAuthoredSplit;
  commits_30d?: number;
  last_commit_at?: string;
  capture?: ProjectCaptureInfo;
  // Where it ran (cloud-agents lane CA-B5). execution_mix is the all-time
  // session count per location ("unknown" = unstamped), absent when nothing
  // on the project was ever stamped. synthetic_cloud marks a
  // "cloud:<remote>" project (a remote-only session's home); cloud_twin_of
  // is the local project it now groups under, cloud_twins the reverse.
  execution_mix?: Partial<Record<"local" | "vendor_cloud" | "customer_worker" | "hosted_sandbox" | "unknown", number>>;
  synthetic_cloud?: boolean;
  cloud_twin_of?: number;
  cloud_twins?: number[];
};

// ---------- /api/project/<id>/cloud (where it ran, lane CA-B5) ----------
// Mirrors internal/cloudlane.Lane plus the handler's envelope. A missing
// figure is ABSENT (tokens / cost_usd), never 0: coverage says why.

/** Coverage of one lane figure: the shared CoverageStatus vocabulary. */
export type CloudLaneCoverage = "full" | "partial" | "none" | "unknown";

export type CloudLaneTokens = {
  input: number;
  output: number;
  cache_read: number;
  cache_write: number;
  reasoning?: number;
  total: number;
};

export type CloudLaneLedgerFigure = {
  connector: string;
  unit: string;
  value_type: string;
  measurement_source: string;
  monetary_status: string;
  rollup: "sum" | "latest_per_session" | "latest";
  value: number;
  entries: number;
  sessions: number;
  coverage: CloudLaneCoverage;
};

export type CloudLaneBucket = {
  location: "local" | "vendor_cloud" | "customer_worker" | "hosted_sandbox" | "unknown";
  sessions: number;
  sessions_with_tokens: number;
  tokens?: CloudLaneTokens;
  token_coverage: CloudLaneCoverage;
  cost_usd?: number;
  // Sessions with at least one turn; one without leaves cost partial.
  sessions_with_turns: number;
  turns: number;
  unpriced_turns?: number;
  cost_coverage: CloudLaneCoverage;
  provenance?: { source: string; turns: number }[];
  ledger?: CloudLaneLedgerFigure[];
};

export type CloudLaneProject = { id: number; root_path: string; synthetic?: boolean };

export type CloudLaneResponse = {
  buckets: CloudLaneBucket[];
  off_machine_sessions: number;
  unknown_sessions: number;
  accounts?: { connector: string; provider: string; coverage_state?: string; last_error_class?: string }[];
  projects: CloudLaneProject[];
  folded_into?: CloudLaneProject;
  ledger_truncated?: boolean;
  // Turns the CA-D12 precedence set aside because a better rail reported
  // the same session (lane CA-C1); absent when none.
  superseded_turns?: number;
  since: string;
  until: string;
  window_days: number;
};

// ProjectAuthoredSplit is the code-vs-comment split every Projects surface
// carries beside an AI line count, rendered ONLY through
// @shared/primitives/CodeCommentSplit (no share arithmetic in the UI).
export type ProjectAuthoredSplit =
  import("@shared/primitives/CodeCommentSplit").AuthoredSplit;

// window is present when the request carried the global window: the
// spend / code / commit fields (named *_30d for compatibility) then cover it.
export type ProjectsResponse = { rows: ProjectRow[]; window?: { since: string; until?: string } };

// ---------- /api/project/<id> (Projects ROI + commit-alignment detail) ----------
// §3.4 of the plan above. Everything under here is `secProjects` (detail
// endpoints), unlike the list above.

// ProjectCostBucketRow is the shared per-row shape for every grouping this
// arc renders: spend.by_tool / spend.by_model and the `/cost?by=` rows.
// `label` is a friendlier display string than `key` when the server has
// one (e.g. a model's short name); `turns` / `count` are grouping-specific
// and both optional.
export type ProjectCostBucketRow = {
  key: string;
  label?: string;
  cost_usd: number;
  turns?: number;
  count?: number;
  // turns in this bucket with no price (no recorded cost, no pricing entry):
  // cost_usd is a floor whenever this is > 0. Absent when every turn priced.
  unpriced_turns?: number;
  // /cost?by=session rows only: the session's AI code-vs-comment split
  // (code-category files only); absent with no AI-authored lines.
  ai_split?: ProjectAuthoredSplit;
  // /cost?by=session rows only: where the session ran (lane CA-C1); absent
  // when nothing stamped it (unknown, never local).
  execution_location?: string;
};

export type ProjectSpendByDay = {
  day: string;
  cost_usd: number;
  // 2026-09-22 rework finding S5: turns this day with no recorded cost
  // and no pricing entry for their model; cost_usd is a floor whenever
  // this is > 0. Absent when every turn that day priced.
  unpriced_turns?: number;
};

export type ProjectSpendBySession = {
  id: string;
  tool: string;
  started_at: string;
  cost_usd: number;
  turns: number;
  prompts: number;
  // AI-authored CODE lines (code-category files only).
  ai_lines: number;
  ai_split: ProjectAuthoredSplit;
  commits_linked: number;
  // 2026-09-22 rework finding S5: same honesty contract as
  // ProjectSpendByDay.unpriced_turns, scoped to this session.
  unpriced_turns?: number;
  // Where the session ran; absent when nothing stamped it (lane CA-C1).
  execution_location?: string;
};

// ProjectSpendLocations is the local/cloud split of the Spend figures
// (decision CA-D21, lane CA-C1). Its buckets are built from the SAME folded
// rows as total_usd (the project plus any folded "cloud:<remote>" twin), so
// their dollars add up to it. Provider ledger figures stay in their own unit
// beside the dollars and are never converted. Absent for a project that
// never ran off this machine and folds no twin.
export type ProjectSpendLocations = {
  buckets: CloudLaneBucket[];
  folded?: CloudLaneProject[];
  superseded_turns?: number;
  ledger_truncated?: boolean;
};

export type ProjectDetailSpend = {
  total_usd: number;
  /** Turns with no recorded cost and no pricing entry for their model; absent when zero. */
  unpriced_turns?: number;
  by_tool: ProjectCostBucketRow[];
  by_model: ProjectCostBucketRow[];
  by_day: ProjectSpendByDay[];
  by_session: ProjectSpendBySession[];
  locations?: ProjectSpendLocations;
};

// ProjectRoiTile is one row of the `roi[]` array — one proxy metric, always
// carrying its own formula and (when applicable) a caveat naming what it
// can't see. `available=false` means the tile has nothing to compute yet
// (e.g. no commit capture) — render the caveat, not a fabricated zero.
export type ProjectRoiTile = {
  key: string;
  label: string;
  value: number;
  unit: string;
  formula: string;
  caveat?: string;
  available: boolean;
};

export type ProjectDetail = {
  project: {
    id: number;
    root_path: string;
    git_remote?: string;
    name?: string;
    tools: string[];
    first_seen?: string;
    last_seen?: string;
  };
  spend: ProjectDetailSpend;
  loc: {
    // AI-authored CODE lines (code-category files only since 2026-09-28).
    ai_added: number;
    ai_modified: number;
    // AI-added comment lines over the same rows, and the split of the two.
    ai_comment: number;
    ai_split: ProjectAuthoredSplit;
    // See ProjectCaptureInfo.human_loc — "none" means unmeasured, never
    // zero; no AI share may be derived when this is "none".
    human_capture: "none" | "vscode";
  };
  commits: {
    count: number;
    ai_touched: number;
    with_spend_usd: number;
  };
  tasks: {
    total: number;
    done: number;
    cost_usd: number;
    // false = the lifecycle task rollup could not be loaded; total/done
    // are a degraded fallback and cost_usd is 0. Render "unavailable",
    // never "0 tasks" (SOL-F11).
    available: boolean;
  };
  roi: ProjectRoiTile[];
  capture: ProjectCaptureInfo;
  window_days: number;
  // truncated=true when a composed list (prompts/commits) hit its request-
  // time cap (R11: last 500) — render "showing the last N" rather than
  // implying the corpus is smaller than it is.
  truncated?: boolean;
};

// ProjectTruncationMeta is the additive truncation signal the three
// secondary Projects-page endpoints (/commits, /prompts, /cost?by=commit)
// carry on their `{rows: ...}` payload when one of their capped loaders
// (promptLinkCap/editLinkCap/commitLinkCap server-side) actually hit its
// cap — SOL-F10 of the 2026-09-22 rework: these endpoints used to return
// only `rows`, so a tab could present partial prompt-to-commit linkage
// (commits linked, AI-touched files/lines, attributed spend, status) as
// complete with no signal at all. Every field is absent (never a
// fabricated `false`/`[]`) on an untruncated response — check `truncated`
// before reading the other two.
export type ProjectTruncationMeta = {
  truncated?: boolean;
  // Which capped input(s) actually hit their cap, e.g. ["prompts","edits"].
  truncated_inputs?: string[];
  // Which OUTPUT fields on this response's rows are a known undercount/
  // partial view as a result, e.g. ["ai_lines","spend_usd"].
  affects?: string[];
};

// ---------- /api/project/<id>/commits ----------

export type ProjectCommitPrompt = {
  action_id: number;
  session_id: string;
  at: string;
  preview: string;
};

export type ProjectCommitRow = {
  id: number;
  sha: string;
  subject: string;
  committed_at: string;
  author_hash: string;
  is_merge: boolean;
  // reachable=false means this sha fell out of `git rev-list HEAD` on a
  // later reachability revalidation pass (R2) — the row is kept (never
  // deleted) and still carries its attribution, but is flagged so the page
  // can say so rather than imply every listed commit is on the current
  // branch.
  reachable: boolean;
  files: number;
  added: number;
  deleted: number;
  ai_files: number;
  // AI-authored CODE lines (added + modified, code files only) this commit
  // carried, the added comment lines over the same pairs, and their split.
  ai_lines: number;
  ai_comment_lines: number;
  ai_split: ProjectAuthoredSplit;
  spend_usd: number;
  prompts: ProjectCommitPrompt[];
  // Which session owned this commit (docs/projects-page.md "Commit
  // ownership"). Always present; session_id is absent when nobody does.
  owner: ProjectCommitOwner;
};

// ProjectCommitOwnerReason mirrors internal/projectroi's reason constants
// verbatim. The first four mean "no owner" and are never a guess.
export type ProjectCommitOwnerReason =
  | "merge"
  | "unreachable"
  | "foreign_author"
  | "no_ai_edits"
  | "sole_contributor"
  | "most_code_lines"
  | "most_files"
  | "earliest_prompt"
  | "session_id"
  // Cloud-agent credit (lane CA-C5): a cloud session's PR or branch
  // produced the commit (docs/projects-page.md "Cloud-agent credit").
  | "cloud_pr_commit"
  | "cloud_pr_landing"
  | "cloud_pr_subject";

export type ProjectCommitShareBasis = "code_lines" | "files" | "cloud_claim";

export type ProjectCommitContributor = {
  session_id: string;
  // Share of the commit on the owner's share_basis; contributors sum to 1.
  share: number;
  code_lines: number;
  comment_lines: number;
  split: ProjectAuthoredSplit;
  files: number;
  prompts: number;
  first_prompt_at?: string;
};

export type ProjectCommitOwner = {
  session_id?: string;
  reason: ProjectCommitOwnerReason;
  share_basis?: ProjectCommitShareBasis;
  // Ranked by the ownership rule; contributors[0] is the owner.
  contributors: ProjectCommitContributor[];
};

// ---------- /api/session/<id>/commits ----------
// The session side of the same ownership fold: every commit this session's
// prompts reached, and whether this session owns it.

export type SessionCommitRow = {
  id: number;
  sha: string;
  subject: string;
  committed_at: string;
  reachable: boolean;
  is_merge: boolean;
  // true when THIS session owns the commit.
  owner: boolean;
  owner_session_id?: string;
  reason: ProjectCommitOwnerReason;
  share_basis?: ProjectCommitShareBasis;
  share: number;
  // What this session's carried prompts contributed to the commit.
  files: number;
  code_lines: number;
  comment_lines: number;
  split: ProjectAuthoredSplit;
  prompts: number;
};

export type SessionCommitsResponse = {
  session_id: string;
  project_id?: number;
  link_window_days: number;
  // The project's commit-capture state; absent when the session has no project.
  commit_capture?: ProjectCaptureInfo["commits"];
  rows: SessionCommitRow[];
} & ProjectTruncationMeta;

export type ProjectCommitsResponse = { rows: ProjectCommitRow[] } & ProjectTruncationMeta;

// ---------- /api/project/<id>/prompts ----------

export type ProjectPromptEdits = {
  // files counts every AI-touched file (docs/config too: file-level reach);
  // added/modified/comment are CODE-file lines only.
  files: number;
  added: number;
  modified: number;
  comment: number;
  split: ProjectAuthoredSplit;
};

export type ProjectPromptCommitRef = {
  id: number;
  sha: string;
  subject: string;
  committed_at: string;
  // share is this prompt's file-count share of the commit's attributed
  // files (R4.6) — a fraction in [0,1], not a dollar amount.
  share: number;
};

// ProjectPromptStatus mirrors R4.5's ordered status table.
export type ProjectPromptStatus =
  | "committed"
  | "partial"
  | "uncommitted"
  | "superseded"
  | "no_edits";

export type ProjectPromptAlignment = {
  tier: "local" | "judge" | "cloud";
  delivered: string[];
  missed: string[];
  extra: string[];
  confidence?: number;
  graded_at?: string;
  model?: string;
};

// ProjectPromptGradeAvailable tells the Grade button which tiers it may
// offer for THIS prompt (§3.6); `reason` explains an unavailable tier
// (e.g. "judge disabled" / "hosted kind not deployed") so the UI can show
// it verbatim rather than just greying the button out.
export type ProjectPromptGradeAvailable = {
  judge: boolean;
  cloud: boolean;
  reason?: string;
  /** Where the judge tier is turned on while it is off (needsSetting.fixOf). */
  settings?: string;
  settings_label?: string;
};

export type ProjectPromptRow = {
  action_id: number;
  session_id: string;
  tool: string;
  at: string;
  preview: string;
  edits: ProjectPromptEdits;
  commits: ProjectPromptCommitRef[];
  status: ProjectPromptStatus;
  // status_uncertain=true means the edits and/or commits inputs this
  // prompt's chain was linked against were themselves capped in this
  // response (truncated_inputs will name which) — status is computed
  // correctly over what WAS loaded, but a missing edit or commit outside
  // the cap could change it (most visibly: a real "committed"/"partial"
  // prompt reading as "uncommitted" because its carrying commit fell
  // outside the cap). Render a caveat rather than trusting status at face
  // value when this is true.
  status_uncertain?: boolean;
  alignment: ProjectPromptAlignment | null;
  grade_available?: ProjectPromptGradeAvailable;
};

export type ProjectPromptsResponse = { rows: ProjectPromptRow[] } & ProjectTruncationMeta;

// ---------- /api/project/<id>/cost?by=session|tool|model|day|task|commit ----------

export type ProjectCostRowsResponse = { rows: ProjectCostBucketRow[] } & ProjectTruncationMeta;

export type ProjectCostBy = "session" | "tool" | "model" | "day" | "task" | "commit";

// ---------- /api/project/<id>/skills ----------
//
// Three facts about a skill (a .claude/skills/<name>/SKILL.md, project or
// home-scoped) are kept structurally separate and never merged: what a
// hook snapshot OBSERVED on disk at session start, what the project's git
// HEAD held at that time per the reflog (NOT the working copy), and what
// was actually INVOKED via the Skill tool. A version is an 8-hex git blob
// id prefix plus an ordinal, rendered "#<ordinal> <id>" by
// `lib/skills.ts::versionLabel`.

export type SkillGitCaptureState = "not_scanned" | "ok" | "partial";

export type SkillGitCapture = {
  state: SkillGitCaptureState;
  scanned_at: string;
  reflog_since: string;
  shallow: boolean;
  ignore_case: boolean;
  object_format: string;
  error: string;
  // Repository probes whose answer is unknown (the probe failed with no
  // earlier answer); the matching field above is then NOT a fact.
  probe_unknown: string[];
};

export type ProjectSkillsCapture = {
  observed_since: string;
  snapshot_capable: Record<string, boolean>;
  invocations_measurable: Record<string, boolean>;
  git: SkillGitCapture;
};

// SkillCommit.status: A/M/D for the SKILL.md path in that commit, derived
// from the commit's tree and the version chain ("" when the commit touched
// the skill's directory but not its SKILL.md, "?" when it cannot be said:
// the tree is not resolved yet, an earlier commit's is not, or the commit
// shares a second with an unrelated commit touching the same skill).
export type SkillCommitStatus = "A" | "M" | "D" | "" | "?";

export type SkillCommit = {
  sha: string;
  committed_at: string;
  subject: string;
  reachable: boolean;
  is_merge: boolean;
  status: SkillCommitStatus;
  skill_md_changed: boolean;
  files: number;
  version: string;
};

export type SkillVersion = {
  id: string;
  blob_oid: string;
  ordinal: number;
  first_seen: string;
  introduced_by: SkillCommit | null;
  reintroduced_in: string[];
  in_commits: boolean;
  observed_first: string;
  observed_last: string;
  sessions_available: number;
  invocations: number;
};

export type SkillCurrentInGit =
  | "committed"
  | "removed"
  | "not_committed"
  | "not_in_project_git"
  | "unknown";

export type SkillWorktreeState =
  | ""
  | "modified"
  | "deleted"
  | "renamed"
  | "renamed_away"
  | "unmerged"
  | "untracked"
  | "ignored"
  | "added";

// SkillCannotMatch names why versions can't be matched to commits for this
// skill's directory ("" when matching is possible).
export type SkillCannotMatch = "" | "symlink" | "submodule" | "sha256_repo";

export type SkillCurrent = {
  in_git: SkillCurrentInGit;
  worktree: SkillWorktreeState;
  head_version: string;
  cannot_match: SkillCannotMatch;
};

export type SkillMovedFrom = { from_dir: string; sha: string };

export type SkillInvocationsSummary = { measurable: boolean; count: number; last: string };

export type ProjectSkill = {
  key: string;
  scope: "project" | "user";
  dir: string;
  name: string;
  names: string[];
  present: boolean;
  tools: string[];
  ambiguous: boolean;
  current: SkillCurrent;
  moved_from: SkillMovedFrom | null;
  versions: SkillVersion[];
  commits: SkillCommit[];
  invocations: SkillInvocationsSummary;
};

export type SkillSessionRelation = "" | "subagent" | "fork";

export type SkillSession = {
  id: string;
  tool: string;
  started_at: string;
  relation: SkillSessionRelation;
  parent_id: string;
  parent_in_window: boolean;
};

export type SkillObservedState =
  | "n/a"
  | "not_measurable"
  | "not_captured"
  | "observed"
  | "changed_during_session"
  | "absent"
  | "unknown"
  | "home_unresolved"
  | "observed_after_start";

// SkillObserved.changed (only populated in the changed_during_session
// state) is a list of version ids INTERLEAVED WITH non-version state words
// ("absent"/"unknown"/"unreadable"/"home_unresolved") - a version id looks like an 8-hex string;
// `lib/skills.ts::observedLabel` tells the two apart structurally rather
// than trusting a parallel flag.
export type SkillObserved = {
  state: SkillObservedState;
  version: string;
  changed: string[];
  line_endings: boolean;
  // source: the first snapshot's SessionStart source when state is
  // "observed_after_start" (resume, compact). reason: "subagent" on a
  // not_captured sub-agent session.
  source: string;
  reason: string;
};

export type SkillHeadState =
  | "n/a"
  | "not_in_project_git"
  | "git_unavailable"
  | "reflog_unavailable"
  | "head_moved_near_start"
  | "pending"
  | "commit_unavailable"
  | "committed"
  | "absent_in_commit";

export type SkillHead = {
  state: SkillHeadState;
  version: string;
  sha: string;
  candidates: string[];
  reason: string;
};

// SkillSpan is one run of consecutive sessions (for one skill) that share
// the same observed+head resolution, oldest-to-newest within the wire
// array across all skills; `lib/skills.ts::sessionsForSkill` filters to one
// skill and reverses to newest-first for display.
export type SkillSpan = {
  skill_key: string;
  from_session: string;
  to_session: string;
  from: string;
  to: string;
  sessions: number;
  observed: SkillObserved;
  head: SkillHead;
};

export type SkillInvokedState = "version" | "version_not_captured" | "not_measurable" | "unknown";

export type SkillInvokedEvent = { at: string; state: SkillInvokedState; version: string };

// SkillCell is a SPARSE per-(skill,session) notable-cell entry — not every
// skill x session pair gets one, only the ones worth calling out (e.g. an
// invocation happened, or the resolution differs from the enclosing span).
export type SkillCell = {
  skill_key: string;
  session_id: string;
  observed: SkillObserved;
  head: SkillHead;
  invoked: SkillInvokedEvent[];
};

export type SkillUnmatchedInvocation = { tool: string; name: string; count: number };

export type SkillAmbiguousInvocation = {
  tool: string;
  name: string;
  count: number;
  candidates: string[];
};

export type ProjectSkillsResponse = {
  project_id: number;
  root_path: string;
  window_days: number;
  truncated: boolean;
  capture: ProjectSkillsCapture;
  skills: ProjectSkill[];
  sessions: SkillSession[];
  spans: SkillSpan[];
  cells: SkillCell[];
  unmatched_invocations: SkillUnmatchedInvocation[];
  ambiguous_invocations: SkillAmbiguousInvocation[];
};

// ---------- POST /api/project/<id>/prompts/<action_id>/grade ----------

export type ProjectPromptGradeTier = "judge" | "cloud";

export type ProjectPromptGradeRequest = {
  tier: ProjectPromptGradeTier;
};

// ProjectPromptGradeResponse — §3.6: "not_available" always carries a
// `reason` (signed out, tier disabled, hosted kind not deployed); "queued"
// is the async cloud path (a grade is not yet ready); "ok" carries the
// finished alignment inline.
export type ProjectPromptGradeResponse = {
  status: "ok" | "not_available" | "queued";
  reason?: string;
  /** Where the judge tier is turned on (read with needsSetting.fixOf). */
  settings?: string;
  settings_label?: string;
  alignment?: ProjectPromptAlignment;
};

// ---------- /api/models (cost.Summary) ----------

export type TokenBundle = {
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  cache_creation_1h: number;
  reasoning: number;
  web_search_requests: number;
};

export type CompressionStats = {
  original_bytes: number;
  compressed_bytes: number;
  compressed_count: number;
  dropped_count: number;
  marker_count: number;
  turns: number;
  tokens_saved_est: number;
  cost_saved_usd_est: number;
};

export type { Reliability };

export type CostRow = {
  key: string;
  tokens: TokenBundle;
  cost_usd: number;
  ai_cost_usd: number;
  tool_cost_usd: number;
  turn_count: number;
  source: "proxy" | "jsonl" | "mixed" | "";
  reliability: Reliability;
  unknown_models?: string[];
  pricing_source?: string;
  /** Model id -> the similar model whose price was used, when the model has
   *  no price of its own (an estimate). */
  estimated_from?: Record<string, string>;
  compression: CompressionStats;
  // Fast-tier (Opus 4.8 speed:"fast") subset of this group's turns.
  // fast_cost_usd already carries the 2x FastMultiplier premium.
  fast_turn_count?: number;
  fast_cost_usd?: number;
  // Calls OpenCode Zen's free tier answered through the keyless pass-through:
  // inside turn_count, $0, no token counts, never in cost_usd.
  free_call_count?: number;
};

export type CostSummary = {
  group_by: string;
  source: string;
  days?: number;
  since?: string;
  rows: CostRow[];
  total_tokens: TokenBundle;
  total_cost_usd: number;
  turn_count: number;
  reliability: Reliability;
  unknown_model_count?: number;
  total_compression: CompressionStats;
  // Window-wide fast-tier totals (Opus 4.8 speed:"fast"). Rendered as a
  // small stat line when fast_turn_count > 0.
  fast_turn_count?: number;
  total_fast_cost_usd?: number;
  // Window-wide free OpenCode Zen calls (inside turn_count, $0, not spend).
  free_call_count?: number;
  // Per-row cache annotations (spec §13 cost-view-annotation). Keyed by
  // row.key (model name or session_id depending on group_by). Absent when
  // the grouping isn't indexable by cache_events (project / tool) or when
  // no rows have cache events. The frontend looks up cache_by_key[row.key]
  // and renders a small cache pill when the entry exists.
  cache_by_key?: Record<string, SessionCacheAnnotation>;
};

// ---------- /api/sessions ----------

export type SessionRow = {
  id: string;
  tool: string;
  project: string;
  started_at: string;
  last_seen_at?: string;
  duration_seconds: number;
  total_actions: number;
  sidechain_action_count: number;
  // Lines-of-code authorship
  // (docs/plans/lines-of-code-tracking-plan-2026-09-07.md). ai_code_lines is
  // agent-authored CODE lines: added + modified, with comments, blank lines
  // and whitespace-only reflows excluded and deleted lines deliberately NOT
  // included. It covers every AI row stored under THIS session id (main line
  // plus inline subagent edits), not subagent child sessions, which list as
  // their own rows; the session card splits main from subagent and folds
  // child sessions in, so this equals the card's two AI figures summed, and
  // only when there are no child sessions. human_code_lines is its editor-reported counterpart.
  //
  // BOTH are omitempty on the wire, so ABSENT MEANS "NOT COUNTED", NEVER
  // ZERO — a corpus that has never run `observer backfill --loc`, or a
  // daemon predating the feature, simply omits the keys. Render absent as a
  // dash plus the backfill hint; rendering it as 0 would present an absence
  // of measurement as a measurement.
  //
  // Never derive an "AI share" from these two alone: with no editor capture
  // the human side is unmeasured, not zero, so the share would read 100% AI.
  // /api/loc/summary is the only surface that carries the human_capture flag
  // that makes a share legitimate.
  ai_code_lines?: number;
  human_code_lines?: number;
  // Code-vs-comment split of the same AI rows ai_code_lines sums. Absent
  // (omitempty) when the session has no AI code or comment lines.
  ai_split?: LOCAuthoredSplit;
  quality_score?: number;
  error_rate?: number;
  redundancy_ratio?: number;
  // Spec §14.1 wasteful-subset of redundancy_ratio. Populated only
  // when the session has cache_events (Tier 3 / pre-backfill stay
  // null). Frontend renders as "0.30 (0.20 wasteful)" on the
  // Sessions table when present.
  redundancy_ratio_wasteful?: number;
  stale_reads_wasteful?: number;
  stale_reads_necessary?: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_creation_tokens: number;
  // 1h-ephemeral-tier subset of cache_creation_tokens; the rest is 5m
  // tier. Anthropic-only (non-Anthropic providers always 0).
  cache_creation_1h_tokens: number;
  reasoning_tokens?: number;
  web_search_requests?: number;
  total_tokens: number;
  cost_usd: number;
  ai_cost_usd: number;
  tool_cost_usd: number;
  cost_reliability?: Reliability;
  // Distinct model identifiers seen in this session's api_turns +
  // token_usage rows, ordered by turn count desc (heaviest first).
  // Empty when no proxy/JSONL capture preserved model info.
  models?: string[];
  // Session classification (docs/plans/session-classification-tags-plan-2026-07-31.md).
  // All three are `omitempty` on the wire — an untagged session, or an
  // older daemon that predates the feature, simply omits them. Never
  // assume presence; treat absent as "no tags / not favorited / no note".
  tags?: string[];
  favorite?: boolean;
  has_note?: boolean;
  // Overall session rating, 1-10 (absent/0 = unrated). omitempty on the wire.
  rating?: number;
  // title is the developer's OWN session title (migration 116) — distinct
  // from cloud_title below (the AI-generated one) and always wins over it
  // wherever the UI renders an "effective title". omitempty — absent means
  // no developer title has been set (fall back to cloud_title, then the
  // ordinary tool/project fallback text).
  title?: string;
  // Cloud-enrichment presence (personal plane). cloud_enriched=true when a
  // non-superseded cloud_results row exists for the session; cloud_title is the
  // AI-suggested title. Both omitempty — absent on non-enriched sessions.
  cloud_enriched?: boolean;
  cloud_enrichment?: CloudEnrichmentProgress;
  // enrich_plane is "org" when the session was captured while enrolled (its
  // data-authority stamp is org), so its Enrich button opens the org plane
  // (Cloud Intelligence parity ruling Q3). Absent = the personal plane.
  enrich_plane?: "org";
  cloud_title?: string;
  // The newest org-plane AI title this node pulled back (parity phase 3):
  // the third title source after title and cloud_title. omitempty, and
  // withheld while the organization hides the `intel` Settings section.
  org_title?: string;
  // Capture surface (node migration 107): `surface` is the closed kind
  // vocabulary (cli / ide / desktop / sdk / web), `surface_host` the
  // free-form host token ("vscode", "claude-desktop", "jetbrains-idea").
  // Both omitempty — ABSENT MEANS UNSTAMPED, never "cli". Render through
  // SurfaceBadge, which draws nothing for an absent pair; never default.
  surface?: string;
  surface_host?: string;
  // Captured tool/CLI version (node migration 125): free-form semver an
  // adapter read from disk. omitempty — ABSENT MEANS UNSTAMPED, never
  // fabricated.
  tool_version?: string;
  // Where the session's agent ran (node migration 240, cloud-agents arc):
  // local | vendor_cloud | customer_worker | hosted_sandbox. omitempty: ABSENT MEANS UNKNOWN,
  // never "local". Render through ExecutionLocationBadge.
  execution_location?: string;
  // The vendor's second native session id (cse_..., a run id), used to join
  // capture rails. An opaque id, shown only in the badge tooltip.
  vendor_session_ref?: string;
};

export type SessionsResponse = {
  rows: SessionRow[];
  page: number;
  limit: number;
  total: number;
  scored_count: number;
  days: number;
  // Server-side sort echo + page footer totals (server sorts the full
  // filtered set, so the page footer reconciles with the visible rows even
  // when a global cost/token sort surfaced a different slice).
  sort_by?: string;
  sort_dir?: string;
  page_cost_usd?: number;
  page_ai_cost_usd?: number;
  page_tool_cost_usd?: number;
};

// ---------- /api/live ----------

export type LiveAction = {
  id: number;
  timestamp: string;
  action_type: string;
  target?: string;
  success: boolean;
};

export type LiveSession = {
  session_id: string;
  tool: string;
  project_root?: string;
  started_at: string;
  last_activity: string;
  actions_total: number;
  turns: number;
  models?: string[];
  tokens: {
    input: number;
    output: number;
    cache_read: number;
    cache_write: number;
  };
  cost_usd: number;
  recent_actions: LiveAction[];
};

export type LiveResponse = {
  generated_at: string;
  window_minutes: number;
  active: LiveSession[];
};

// ---------- /api/report/monthly ----------

export type MonthlyReportRow = {
  key: string;
  cost_usd: number;
  turns: number;
  sessions?: number;
};

export type MonthlyReport = {
  month: string;
  project?: string;
  generated_at: string;
  totals?: {
    cost_usd: number;
    sessions: number;
    turns: number;
    tokens?: { input: number; output: number; cache_read: number; cache_write: number };
  };
  by_model?: MonthlyReportRow[];
  by_tool?: MonthlyReportRow[];
  by_project?: MonthlyReportRow[];
  savings?: {
    compression_bytes: number;
    compression_tokens: number;
    /** Bytes removed by lossy eviction (drops). Already excluded from
     * compression_bytes; recoverable via search_past_outputs markers. */
    compression_evicted_bytes?: number;
    cache_read_tokens: number;
  };
  top_sessions?: {
    id: string;
    tool: string;
    project?: string;
    started_at: string;
    cost_usd: number;
    turns: number;
  }[];
};

// ---------- /api/experiments ----------

export type ExperimentDef = {
  name: string;
  class: string;
  control: string;
  candidate: string;
  started_at: string;
  stopped_at?: string;
  note?: string;
};

export type ExperimentArmReport = {
  arm: string;
  profile: string;
  sessions: number;
  total_cost_usd: number;
  mean_cost_usd: number;
  sd_cost_usd: number;
  cv_pct: number;
  turns: number;
  mean_turns: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  compression_saved_bytes: number;
  /** Bytes removed by lossy eviction (drops). Already excluded from
   * compression_saved_bytes; recoverable via search_past_outputs markers. */
  compression_evicted_bytes?: number;
  cache_events_by_cause: Record<string, number>;
};

export type ExperimentReportResponse = {
  experiment: ExperimentDef;
  running: boolean;
  window_from: string;
  window_to: string;
  control: ExperimentArmReport;
  candidate: ExperimentArmReport;
  delta_cost_pct: number;
  delta_turns_pct: number;
};

// ---------- /api/budget ----------

export type BudgetScope = {
  root?: string;
  budget_usd: number;
  mtd_usd: number;
  pct: number;
  forecast_usd: number;
  threshold?: "warn80" | "over100" | "";
};

export type BudgetResponse = {
  configured: boolean;
  month: string;
  days_elapsed: number;
  days_in_month: number;
  global?: BudgetScope;
  projects?: BudgetScope[];
};

// ---------- /api/search ----------

export type SearchHit = {
  action_id: number;
  session_id?: string;
  timestamp?: string;
  tool?: string;
  action_type?: string;
  tool_name?: string;
  target?: string;
  snippet?: string;
  error_message?: string;
  rank: number;
};

export type SearchResponse = {
  query: string;
  count: number;
  hits: SearchHit[];
};

// ---------- /api/sessions/calendar ----------

export type SessionsCalendarCell = {
  day: string; // YYYY-MM-DD
  session_count: number;
  cost_usd: number;
};

export type SessionsCalendarResponse = {
  days: number;
  cells: SessionsCalendarCell[];
};

// ---------- /api/actions/day-counts ----------

export type ActionsDayCell = {
  day: string; // YYYY-MM-DD
  count: number;
};

export type ActionsDayCountsResponse = {
  days: number;
  cells: ActionsDayCell[];
};

// ---------- /api/timeseries/tokens-by-model ----------

export type TokensByModelPoint = {
  bucket: string;
  t: number;
  model: string;
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  total_tokens: number;
  cost_usd: number;
  turn_count: number;
};

export type TokensByModelTimeseries = BucketMeta & {
  metric: "tokens_by_model";
  days: number;
  series: TokensByModelPoint[];
  grid: GridPoint[];
};

// ---------- /api/cowork/reconcile ----------

export type CoworkReconcileRow = {
  session_id: string;
  title?: string;
  process_name?: string;
  cowork_cost_usd: number;
  derived_cost_usd: number;
  drift_usd: number;
  drift_percent: number;
  over_threshold: boolean;
  unknown_model?: boolean;
  unknown_model_key?: string;
};

export type CoworkReconcileResult = {
  rows: CoworkReconcileRow[];
  sessions_total: number;
  sessions_over_threshold: number;
  cowork_total_usd: number;
  derived_total_usd: number;
  overall_drift_usd: number;
  overall_drift_percent: number;
  drift_threshold_percent: number;
};

// ---------- /api/analysis/headline ----------

export type AnalysisHeadline = {
  days: number;
  period: {
    cost_usd: number;
    prior_cost_usd: number;
    prior_is_zero: boolean;
    delta_pct: number;
    recorded_cost_share_pct: number;
    period_start: string;
    prior_start: string;
  };
  month: {
    to_date_usd: number;
    projection_usd: number;
    prior_month_same_day_usd: number;
    prior_month_is_zero: boolean;
    vs_prior_month_pct: number;
    budget_usd: number;
    budget_pct: number;
    days_elapsed: number;
    days_in_month: number;
  };
  output_rate: {
    output_tokens: number;
    rate_per_million: number;
  };
  cache_savings: {
    usd: number;
    cache_read_tokens: number;
    source_note: string;
  };
  cache: {
    read_tokens: number;
    write_tokens: number;
    efficacy: number;
  };
  high_context: {
    turns_over_100k: number;
    turns_over_200k: number;
    cost_over_100k_usd: number;
    cost_over_200k_usd: number;
    lc_eligible_turns: number;
    lc_surcharge_usd: number;
  };
  per_turn: {
    count: number;
    mean_usd: number;
    p95_usd: number;
  };
  burn_rate: {
    active_hours: number;
    cost_per_hour_usd: number;
    method_note: string;
  };
  top_model: {
    key: string;
    cost_usd: number;
    concentration_pct: number;
  };
  waste: {
    usd: number;
    tokens: number;
    blended_rate_per_million: number;
    source_note: string;
  };
};

// ---------- /api/analysis/trend ----------

export type AnalysisDim = "model" | "project" | "tool";

export type AnalysisTrendPoint = {
  bucket: string;
  t: number;
  key: string;
  total_tokens: number;
  cost_usd: number;
  turn_count: number;
};

export type AnalysisTrend = BucketMeta & {
  metric: "trend";
  dim: AnalysisDim;
  days: number;
  series: AnalysisTrendPoint[];
  grid: GridPoint[];
};

// ---------- /api/analysis/movers ----------

export type Mover = {
  key: string;
  prior_usd: number;
  current_usd: number;
  delta_usd: number;
  delta_pct: number;
};

export type Entrant = {
  key: string;
  current_usd: number;
};

// NOTE: increases / decreases / new_entrants come back as JSON `null`
// (not `[]`) when empty, because the Go handler builds them from nil
// slices. Treat as arrays at the read site (default to []).
export type AnalysisMovers = {
  dim: AnalysisDim;
  days: number;
  period_start: string;
  prior_start: string;
  increases: Mover[] | null;
  decreases: Mover[] | null;
  new_entrants: Entrant[] | null;
};

// ---------- /api/analysis/top-sessions ----------

export type TopSession = {
  id: string;
  tool: string;
  started_at: string;
  ended_at?: string;
  models: string[];
  turns: number;
  max_prompt_tokens: number;
  lc_turn_count: number;
  cost_usd: number;
  badges: string[];
};

export type AnalysisTopSessions = {
  days: number;
  limit: number;
  sessions: TopSession[];
};

// ---------- /api/analysis/routing-suggestions ----------

export type RoutingSuggestion = {
  session_id: string;
  current_model: string;
  suggested_model: string;
  current_cost_usd: number;
  suggested_cost_usd: number;
  savings_usd: number;
  reasons: string[];
};

export type AnalysisRoutingSuggestions = {
  days: number;
  suggestions: RoutingSuggestion[];
  total_savings_usd: number;
  sibling_map: Record<string, string>;
  thresholds: {
    max_trivial_prompt_tokens: number;
    max_trivial_output_tokens: number;
    min_savings_usd: number;
  };
  framing_note: string;
};

// ---------- /api/analysis/cost-by-hour ----------

export type { AnalysisCostByHour, HourBucket } from "@shared/lib/types";

// ---------- /api/analysis/cost-by-dow-hour ----------

export type { AnalysisCostByDowHour, DowHourCell } from "@shared/lib/types";

// ---------- /api/analysis/cache-savings-trend ----------

export type CacheSavingsPoint = {
  // The bucket key (historical name): a day key at 1d, RFC3339 sub-day.
  day: string;
  t: number;
  savings_usd: number;
  cache_read_tokens: number;
};

export type AnalysisCacheSavingsTrend = BucketMeta & {
  days: number;
  points: CacheSavingsPoint[];
};

// ---------- /api/session/<id> ----------

export type SessionModelBucket = {
  model: string;
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  reasoning?: number;
  web_search_requests?: number;
  turn_count: number;
  cost_usd: number;
  ai_cost_usd: number;
  tool_cost_usd: number;
  // Per-bucket AICost components (v1.6.13). Sum equals ai_cost_usd.
  // Feeds the session-detail Models Used panel's $-mode stacked bar.
  // Zero when the row's cost came from a recorded estimated_cost_usd
  // (OpenCode/Pi) instead of cost-engine pricing — the bar still
  // renders but as a single undifferentiated AI block.
  input_cost_usd: number;
  output_cost_usd: number;
  cache_read_cost_usd: number;
  cache_creation_cost_usd: number;
};

export type ActionBucket = {
  action_type: string;
  count: number;
  failures: number;
};

export type SessionDetail = {
  id: string;
  tool: string;
  project: string;
  model?: string;
  started_at: string;
  ended_at?: string;
  /** COALESCE(ended_at, MAX(actions.timestamp)) — real end of activity for
   *  open/never-closed sessions; drives Elapsed so it isn't start→now. */
  last_activity_at?: string;
  /** Carried context budget (estimated) shown for a session with no billed
   *  tokens — e.g. a cancelled, non-proxied cursor turn. Not a bill. */
  context_budget_tokens?: number;
  /** The daemon's context-window gauge (internal/sessiongauge, the same
   *  derivation the org drawer reads). Absent on older daemons: the UI then
   *  falls back to predict's prefix over context_budget_tokens. A null
   *  ratio (no ceiling, or over_window) means unknown, never 0%. */
  context_gauge?: ContextGaugeWire;
  /** Human note explaining why billed tokens are empty (set only then). */
  tokens_note?: string;
  /** Presence of captured usage rows, independent of their numeric total. */
  token_usage_available?: boolean;
  /** Usage rows behind `tokens` after the proxy/transcript twin fold, and
   *  their proxy-observed subset (internal/sessionmsg.SumContributions) -
   *  the org drawer reports the same pair from the same rule. */
  turn_count?: number;
  proxy_turn_count?: number;
  total_actions: number;
  success_actions: number;
  failure_actions: number;
  /** Inline sub-agent activity volume (claude-code same-session sidechain
   *  model): actions flagged is_sidechain on this session. Drives the
   *  LineageBanner sidechain note; per-sub-agent breakdown lives in the
   *  System tab's Sub-agents section (/api/session/<id>/subagents). */
  sidechain_action_count: number;
  quality_score?: number;
  error_rate?: number;
  redundancy_ratio?: number;
  tokens: {
    input: number;
    output: number;
    cache_read: number;
    cache_creation: number;
    // 1h-ephemeral-tier subset of cache_creation; the rest is 5m
    // tier. Anthropic-only (0 elsewhere).
    cache_creation_1h: number;
    reasoning: number;
  };
  per_model: SessionModelBucket[];
  cost_usd: number;
  ai_cost_usd: number;
  tool_cost_usd: number;
  tool_breakdown: ActionBucket[];
  // C15 cache annotation — compact glance-view next to the per-model
  // cost breakdown. Nil when the session has no cache_events
  // (pre-cachetrack history / non-Anthropic provider). The full
  // Cache tab loads /api/session/<id>/cache.
  cache_summary?: SessionCacheAnnotation;
  // Codex fork/subagent lineage (migration 069). thread_source is
  // "subagent" for a spawned subagent, "user" for a normal/user-fork
  // session (absent for non-codex tools). forked_from_id non-empty =
  // forked/continued from that codex thread id; parent_in_db reports
  // whether a session row exists for it. children are the sessions
  // spawned FROM this one (always present, [] when none).
  forked_from_id?: string;
  parent_thread_id?: string;
  thread_source?: string;
  parent_in_db: boolean;
  children: SessionLineageChild[];
  // Capture-surface attribution (migration 107): the normalized kind
  // (cli | ide | desktop | sdk | web) and the concrete host token
  // ("vscode", "cursor", "jetbrains-idea", "claude-desktop", ...). Both
  // are OMITTED when no adapter stamped one — absence means UNKNOWN and
  // must never be rendered as "cli" (see the shared SurfaceBadge).
  surface?: string;
  surface_host?: string;
  // Where the session's agent ran and the vendor's second session id
  // (migration 240). OMITTED when unstamped: absence means UNKNOWN.
  execution_location?: string;
  vendor_session_ref?: string;
  // Captured tool/CLI version (migration 125): the version-shaped token an
  // adapter read from disk (or the proxy read off a session-bound request's
  // User-Agent). Ships to the org as session metadata since server
  // migration 161. OMITTED when unstamped: absence means UNKNOWN, never a
  // fabricated version.
  tool_version?: string;
  // The latest build seen in the session (migration 162). Differs from
  // tool_version when the session was upgraded mid-session; an older daemon
  // omits it (read it as equal to tool_version, shared/lib/toolVersion.ts).
  tool_version_last?: string;
  // Resume-capability block (session-attach design Phase 3): how a CLOSED
  // session on this tool can be reopened, derived server-side by capability
  // shape. Always present.
  resume: SessionResumeInfo;
  // Session classification (see SessionRow above). Optional for the same
  // reason: a daemon that predates the feature omits them entirely.
  tags?: string[];
  favorite?: boolean;
  note?: string;
  rating?: number;
  /** The session's counted proxy turns by client-declared request class
   *  (internal/requestclass.Split). Absent on an older daemon or a session
   *  with no counted proxy turn. */
  request_class_split?: RequestClassSplitWire;
};

// ---------- session classification: tags / favorites / notes ----------
// docs/plans/session-classification-tags-plan-2026-07-31.md §4.

// TagRollup is one row of GET /api/sessions/tags: the vocabulary entry
// plus its per-tag rollup (session count, cost, tokens).
export type TagRollup = {
  tag: string;
  sessions: number;
  cost_usd: number;
  tokens: number;
};

export type TagRollupResponse = {
  tags: TagRollup[];
};

// SessionTagsRequest is the POST /api/session/<id>/tags body. `add`/`remove`
// are always sent (possibly empty); `favorite`/`note`/`rating`/`title` are
// null when the mutation does not touch them — null means "leave as is", not
// "clear". A rating of 0 clears it (unrated); 1-10 is a score. A title of ""
// clears it (falls back to the AI title, if any); `title` is optional so
// existing callers built before it existed keep compiling unchanged.
export type SessionTagsRequest = {
  add: string[];
  remove: string[];
  favorite: boolean | null;
  note: string | null;
  rating: number | null;
  title?: string | null;
};

// SessionTagsResponse is the current state of one session's classification —
// returned by both POST (post-mutation truth) and GET (read-only snapshot,
// same shape, no write) on /api/session/<id>/tags. `rating` is 0 when the
// session is unrated; `title` is "" when no developer title is set.
export type SessionTagsResponse = {
  tags: string[];
  favorite: boolean;
  note: string;
  rating: number;
  title?: string;
};

// TagManageRequest is the POST /api/sessions/tags/manage body: rename XOR
// delete, never both.
export type TagManageRequest =
  | { rename: { from: string; to: string } }
  | { delete: string };

export type TagManageResponse = {
  affected: number;
};

// SessionResumeInfo tells the Resume affordance which mechanism to offer,
// dispatched on `kind` (never a tool-name branch):
//   - "native":  a grounded native-resume contract — the Resume button POSTs
//                /resume then docks a terminal running the tool's own resume
//                (the real transcript). `subcommand` names the launcher verb.
//   - "handoff": no native resume, but the tool is launchable — point the
//                operator at the existing Continue-in… (fork) card instead of
//                duplicating it.
//   - "none":    neither — an honest-disabled affordance naming the gap.
export type SessionResumeInfo = {
  kind: "native" | "handoff" | "none";
  subcommand: string;
};

// SessionResumeResponse is the reply from POST /api/session/<id>/resume: the
// opaque terminal handle (`token`, identical to the launch wire shape so the
// dock path is the same) plus the durable run id.
export type SessionResumeResponse = SessionLaunchResponse & {
  run_id: string;
};

// One spawned (forked/subagent) session in a parent's lineage list.
// The rollup fields (omitempty server-side) surface what each sub-agent
// session cost without navigating into it — opencode sub-agents are
// separate sessions, unlike claude-code's same-session sidechains.
export type SessionLineageChild = {
  id: string;
  thread_source?: string;
  started_at: string;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  action_count?: number;
};

// ---------- /api/session/<id>/cache (C13) ----------

export type SessionCacheAnnotation = {
  tier: "proxy" | "transcript" | "mixed" | "none";
  event_count: number;
  hit_count: number;
  write_count: number;
  rewrite_count: number;
  reanchor_count: number;
  mispredict_count: number;
  // zero_usage_count are turns whose tokens_read=0 AND
  // tokens_written=0 — observationally vacant; excluded from the
  // §10 mispredict rate per docs/cache-tracking.md.
  zero_usage_count: number;
  tokens_read: number;
  tokens_written: number;
  ratio: number;
  // has_flagged_rewrites means a tools_changed (or other neutral-
  // pill cause) was among the rewrites. UI renders neutrally, not
  // alarm-red.
  has_flagged_rewrites: boolean;
};

export type SessionCacheEntry = {
  prefix_hash: string;
  model: string;
  token_count: number;
  ttl_tier: string;
  tier: string;
  state: string;
  created_at: string;
  last_refresh_at: string;
  expires_at: string;
};

export type SessionCacheEvent = {
  timestamp: string;
  tier: string;
  model: string;
  kind: string;
  cause: string;
  predicted_kind?: string;
  tokens_read: number;
  tokens_written: number;
  message_id?: string;
  zero_usage?: boolean;
  // cost_delta_usd is the write paid minus the hypothetical read price;
  // omitted (undefined) when the reconciliation engine did not compute one,
  // 0 when the delta is genuinely zero. Feeds Efficiency.avoidable_usd.
  cost_delta_usd?: number;
};

export type SessionCacheTimelineItem = {
  kind: "baseline" | "anomaly";
  // baseline-only
  count?: number;
  baseline_read_sum?: number;
  baseline_write_sum?: number;
  first_at?: string;
  last_at?: string;
  // anomaly-only
  event?: SessionCacheEvent;
  flagged?: boolean;
};

export type SessionCacheResponse = {
  tier: "proxy" | "transcript" | "mixed" | "none";
  entries: SessionCacheEntry[];
  events: SessionCacheEvent[];
  efficiency: {
    read_tokens: number;
    written_tokens: number;
    ratio: number;
    avoidable_usd: number;
  };
  timeline: SessionCacheTimelineItem[];
};

// ---------- /api/session/<id>/cache/forecast (P2 / §14.2) ----------

export type CacheForecastWarning =
  | "cache_wont_engage"
  | "fast_mode_active"
  | "try_1h_tier"
  | "switch_never_pays_off"
  | "empty_prefix";

export type CacheForecastResponse = {
  session_id: string;
  current_model: string;
  candidate_model: string;

  current_prefix_tokens: number;
  avg_suffix_tokens: number;
  avg_output_tokens: number;
  estimated_remaining_turns: number;
  observed_turns: number;
  current_fast?: boolean;
  has_gaps_over_5_min?: boolean;
  candidate_min_cacheable?: number;

  switch_cost_usd: number;
  per_turn_before_usd: number;
  per_turn_after_usd: number;
  savings_per_turn_usd: number;
  break_even_turns: number;
  estimated_net_savings_usd: number;

  warnings?: CacheForecastWarning[];
};

// ---------- /api/session/<id>/predict (Next-Message Cost & Limit Predictor) ----------

export type PredictWarning =
  | "no_session_history"
  | "turns_inferred_prior"
  | "turns_inferred_default"
  | "empty_prefix"
  | "fast_mode_active"
  // The model has no pricing entry, so the dollar columns are absent while
  // the token facts (prefix, per-turn quantiles, fan-out) are real. Distinct
  // from no_session_history, which means no observed substrate at all.
  | "no_pricing";

export type PredictTurnsTier = "observed" | "prior" | "default";

export type PredictBand = {
  turns: number;
  fresh_input: number;
  output: number;
  per_turn_usd: number;
  message_usd: number;
};

export type PredictEstimate = {
  model: string;
  prefix_tokens: number;
  // has_estimate gates the DOLLAR half (bands' *_usd): it needs both an
  // observed shape and a pricing entry. has_shape gates the FACT half
  // (prefix_tokens, band token dimensions, turns_tier, sample counts),
  // which is present for any session with an observed turn regardless of
  // pricing. has_shape=true with has_estimate=false is "observed turns,
  // unpriced model".
  has_estimate: boolean;
  has_shape: boolean;
  turns_tier: PredictTurnsTier | "";
  low: PredictBand;
  mid: PredictBand;
  high: PredictBand;
  sample_turns: number;
  sample_messages: number;
  warnings?: PredictWarning[];
};

export type PredictLimitGauge = {
  available: boolean;
  needs_proxy: boolean;
  no_window?: boolean;
  // no_source: an AUDITED registry finding (internal/integration
  // Capability.Limit) that no local signal can ever exist for this tool
  // (e.g. cursor, grokbot) — mutually exclusive with needs_proxy/no_window;
  // source_note is always non-empty when this is true. Distinct from
  // needs_proxy (a real remedy exists) and no_window (proxied, but this
  // provider's headers never carry a window): here nothing the operator
  // does — including routing through the proxy — would ever unlock it.
  no_source?: boolean;
  source_note?: string;
  // "proxy" (Anthropic response headers) or "transcript" (the tool's own
  // session log, e.g. codex token_count rate_limits). Empty when unavailable.
  source?: string;
  observed_age?: string;
  window_5h_util?: number;
  window_5h_reset?: number;
  window_7d_util?: number;
  window_7d_reset?: number;
  observed_at_unix?: number;
};

export type PredictResponse = {
  session_id: string;
  model: string;
  tool: string;
  estimate: PredictEstimate;
  reason?: string;
  limit: PredictLimitGauge;
  // Run-out projection of the limit windows and of any budget in force
  // (Go: dashboard.PredictProjection over predict.Projection). Optional:
  // an older daemon does not send it.
  projection?: PredictProjection;
};

// ---------- /api/session/<id>/predict projection ----------
// Field names mirror internal/predict/projection.go's JSON tags.

export type ProjectionState =
  | "live"
  | "reset_inferred"
  | "reset"
  | "no_reset_time"
  | "rolling"
  | "session";

export type ProjectionNote =
  | "not_enough_data"
  | "capacity_too_small"
  | "carried_forward"
  | "local_only"
  | "reading_stale"
  | "window_reset"
  | "window_inferred"
  | "unpriced_usage"
  | "timezone_assumed_utc"
  | "other_machines"
  | "exhausted"
  | "no_message_estimate";

export type ProjectionUsage = {
  tokens: number;
  input: number;
  cache_read: number;
  cache_write: number;
  output: number;
  reasoning: number;
  cost_usd: number;
  turns: number;
  sessions: number;
  unpriced?: boolean;
};

export type ProjectionContributor = { name: string; tokens: number; usd: number; share: number };

export type Projection = {
  kind: "limit" | "budget";
  key: string;
  state: ProjectionState;
  unit: "fraction" | "usd" | "tokens";
  token_def: "all" | "input_output";
  source?: string;
  origin?: "node" | "org";
  scope?: string;
  enforcement?: string;
  subject?: string;
  observed_at_unix?: number;
  reading_age_sec?: number;
  window_start_unix?: number;
  resets_at_unix?: number;
  window_inferred?: boolean;
  length_sec?: number;
  elapsed_frac?: number;
  seconds_to_reset?: number;
  used_frac?: number;
  used_frac_est?: number;
  used_frac_is_estimate?: boolean;
  left_frac?: number;
  cap?: number;
  spent?: number;
  used: ProjectionUsage;
  capacity_tokens_est?: number;
  capacity_usd_est?: number;
  left_tokens?: number;
  left_usd?: number;
  left_tokens_is_estimate?: boolean;
  left_usd_is_estimate?: boolean;
  burn?: {
    frac_per_hour: number;
    frac_per_day: number;
    tokens_per_hour: number;
    tokens_per_day: number;
    usd_per_hour: number;
    usd_per_day: number;
    basis_hours: number;
  };
  pace?: { elapsed_frac: number; used_frac: number; delta: number; verdict: "ahead" | "on_pace" | "behind" };
  run_out?: {
    exhausted?: boolean;
    runs_out_at_unix?: number;
    lasts_until_reset?: boolean;
    projected_left_at_reset_frac?: number;
    safe_per_hour_frac?: number;
    safe_per_day_frac?: number;
    safe_per_hour_tokens?: number;
    safe_per_day_tokens?: number;
    safe_per_hour_usd?: number;
    safe_per_day_usd?: number;
  };
  sessions?: {
    count: number;
    this_tokens: number;
    this_usd: number;
    this_share?: number;
    avg_tokens: number;
    avg_usd: number;
  };
  more_sessions_est?: number;
  more_prompts?: { low: number; mid: number; high: number; basis: "usd" | "tokens" };
  trend?: {
    prev_start_unix: number;
    prev_end_unix: number;
    prev_tokens: number;
    prev_usd: number;
    prev_sessions: number;
    rate_change?: number;
  };
  mix?: { input: number; cache_read: number; cache_write: number; output: number; reasoning: number };
  top_models?: ProjectionContributor[];
  top_projects?: ProjectionContributor[];
  five_hour_windows_left?: number;
  confidence?: "" | "low" | "medium" | "high";
  notes?: ProjectionNote[];
};

export type PredictProjection = {
  limits: Projection[];
  budgets: Projection[];
  counted_tools?: string[];
};

// ---------- /api/session/<id>/tasks + /api/tasks (task tracking) ----------
// docs/task-tracking.md — session-level todo/plan checklist decode. Field
// names mirror internal/taskreport/report.go's JSON tags exactly (this
// codebase does not transform keys between Go and TS).

export type TaskTokenTotals = {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
};

// TaskCostBucket bundles a bucket's tokens/actions with its priced cost and
// the "don't lie about precision" fields: unpriced_turns is the EXACT count
// of rows in this bucket that had neither a recorded provider cost nor a
// pricing-table entry for its model — cost_usd is then a known UNDER-count
// by at least that many turns' worth of tokens. unpriced is kept for
// back-compat and is simply unpriced_turns > 0; render "unpriced" (ideally
// with the count) rather than implying $0.00 is the true cost.
export type TaskCostBucket = {
  tokens: TaskTokenTotals;
  actions_count: number;
  cost_usd: number;
  unpriced_turns: number;
  unpriced: boolean;
};

// TaskReportItem is one task's full lifecycle + cost row (Go: ReportItem).
export type TaskReportItem = {
  key: string;
  key_kind: "native_id" | "content_hash";
  content: string;
  active_form?: string;
  owner?: string;
  status: string;
  raw_status?: string;
  order: number;
  unmatched: boolean;
  // never_activated / still_open / elapsed_seconds / terminal_status /
  // first_in_progress_unix / terminal_at_unix mirror taskflow.TaskSummary
  // (docs/task-tracking.md "Honesty caveats"): a task can close without
  // ever passing through in_progress (never_activated), or still be open
  // at measurement time (still_open, elapsed so far — never a fabricated
  // completion).
  never_activated: boolean;
  still_open: boolean;
  elapsed_seconds: number;
  terminal_status?: string;
  first_in_progress_unix?: number;
  terminal_at_unix?: number;
} & TaskCostBucket;

// SessionTaskReport is GET /api/session/<id>/tasks's payload.
export type SessionTaskReport = {
  session_id: string;
  /** Usage captured in the main attribution scope; sidechain is separate. */
  token_usage_available?: boolean;
  // has_tasks gates the calm empty state — most sessions (measured ~80%)
  // never used a task tool at all. This is the majority case, not a
  // degraded state.
  has_tasks: boolean;
  items?: TaskReportItem[];
  // between_tasks / shared are the two non-per-task buckets a surface must
  // render as first-class rows, never a rounding residual — only ~52% of a
  // session's tokens are attributable to one specific task on average.
  between_tasks: TaskCostBucket;
  shared: TaskCostBucket;
  // sidechain is present only when a sub-agent contributed usage AND
  // include_sidechains is false (the default) — reported as its own
  // separate total, never folded into whichever task happened to be open.
  sidechain?: TaskCostBucket | null;
  // unmatched_count is the "N items could not be matched" substrate.
  // all_keys_native tells a surface whether to suppress that caveat
  // entirely — a genuinely keyed tool never loses an item to a wording
  // change.
  unmatched_count: number;
  all_keys_native: boolean;
  // match_mode / concurrent_attribution / include_sidechains echo the
  // [tasks] config this report was computed under.
  match_mode: string;
  concurrent_attribution: string;
  include_sidechains: boolean;
  // cost_note is the fixed "list pricing, never a billed amount"
  // disclaimer, populated whenever this report carries any cost figure —
  // render it verbatim.
  cost_note?: string;
};

// ToolTaskRollup is one tool's slice of a TaskRollup.
export type ToolTaskRollup = {
  tool: string;
  sessions: number;
  tasks: number;
  cost_usd: number;
  // unpriced_turns mirrors TaskCostBucket.unpriced_turns at tool
  // granularity: the exact count of rows folded into this tool's
  // cost_usd that had neither a recorded provider cost nor a
  // pricing-table entry for its model — cost_usd is a known
  // under-count by at least that many turns. unpriced (kept for
  // back-compat) is simply unpriced_turns > 0.
  unpriced_turns: number;
  unpriced: boolean;
};

export type TaskLifecycleCounts = {
  created: number;
  completed: number;
  cancelled: number;
  never_activated: number;
  still_open: number;
  unmatched: number;
  all_sessions_keys_native: boolean;
};

// TaskRollup is GET /api/tasks's payload — a project/tool/window aggregate.
export type TaskRollup = {
  since_unix?: number;
  until_unix?: number;
  project_id?: number;
  // project_root / tool echo the string-keyed filters (project root
  // path / session tool) a caller passed to GET /api/tasks — the
  // dashboard's global project filter never resolves to a numeric id.
  project_root?: string;
  tool?: string;
  sessions_with_tasks: number;
  attributed_single: TaskCostBucket;
  between_tasks: TaskCostBucket;
  shared: TaskCostBucket;
  counts: TaskLifecycleCounts;
  by_tool: ToolTaskRollup[];
  cost_note?: string;
};

// Output Composition (Verbosity) — GET /api/session/<id>/verbosity.
export type VerbosityLangBytes = {
  language: string;
  bytes: number;
  category: string;
};

export type VerbosityResponse = {
  session_id: string;
  total_bytes: number;
  code_bytes: number;
  explain_bytes: number;
  code_pct: number;
  explain_pct: number;
  code_explain_ratio?: number;
  by_category: Record<string, number>;
  channels: {
    narrative_bytes: number;
    artifact_bytes: number;
    artifact_untagged_bytes: number;
    written_bytes: number;
    command_bytes: number;
  };
  code_by_language: VerbosityLangBytes[];
  unknown_ext?: VerbosityLangBytes[];
  authored_captured: boolean;
  authored_measured_actions: number;
  authored_total_actions: number;
  backfill_recommended: boolean;
  backfill_settings_url: string;
  // Estimated token/$ attribution (plan §7) — labelled "est." on the card.
  // cost_estimated is false (and the $ figures absent) when there is no
  // priced model or no token rows for the session.
  cost_estimated: boolean;
  model?: string;
  est_output_tokens?: number;
  est_reasoning_tokens?: number;
  est_code_tokens?: number;
  est_explain_tokens?: number;
  est_code_usd?: number;
  est_explain_usd?: number;
  est_total_usd?: number;
};

// Output Composition cross-session rollup — GET /api/verbosity/aggregate.
export type VerbosityAggregateGroup = {
  key: string;
  code_bytes: number;
  explain_bytes: number;
  total_bytes: number;
  code_pct: number;
  explain_pct: number;
  code_explain_ratio?: number;
  top_languages: VerbosityLangBytes[];
  est_total_usd?: number;
  cost_estimated: boolean;
};

export type VerbosityAggregateResponse = {
  by: string;
  since_days: number;
  groups: VerbosityAggregateGroup[];
};

// ---------- /api/cache/overview (C14) ----------

export type CacheOverviewGlobal = {
  efficiency: {
    read_tokens: number;
    written_tokens: number;
    ratio: number;
    avoidable_usd: number;
  };
  event_count: number;
  session_count: number;
};

export type CacheOverviewModelRollup = {
  model: string;
  efficiency: {
    read_tokens: number;
    written_tokens: number;
    ratio: number;
    avoidable_usd: number;
  };
  event_count: number;
};

export type CacheOverviewProjectRollup = {
  project_id: number;
  project_root: string;
  efficiency: {
    read_tokens: number;
    written_tokens: number;
    ratio: number;
    avoidable_usd: number;
  };
  event_count: number;
};

export type CacheOverviewCauseRow = {
  cause: string;
  count: number;
  flagged?: boolean;
};

export type CacheOverviewSessionRow = {
  session_id: string;
  model: string;
  // Capture-path label rolled across this session's rewrite events:
  // "proxy" (Tier-1 live), "transcript" (Tier-2 backfill), or
  // "mixed" when both contributed. Omitted on rows with no tier
  // attribution (legacy events on pre-cachetrack corpora).
  tier?: string;
  rewrite_count: number;
  tokens_read: number;
  tokens_written: number;
  top_cause?: string;
};

export type CacheOverviewResponse = {
  global: CacheOverviewGlobal;
  per_model: CacheOverviewModelRollup[];
  per_project: CacheOverviewProjectRollup[];
  top_causes: CacheOverviewCauseRow[];
  worst_sessions: CacheOverviewSessionRow[];
};

// ---------- /api/cache/timeseries ----------

export type CacheTimeseriesPoint = {
  bucket: string;
  t: number;
  read_tokens: number;
  written_tokens: number;
  event_count: number;
  rewrite_count: number;
};

export type CacheTimeseriesResponse = BucketMeta & {
  metric: "cache";
  days: number;
  series: CacheTimeseriesPoint[];
};

// ---------- /api/cache/health ----------

export type CacheHealthDominantCause = {
  cause: string;
  count: number;
  share: number;
};

export type CacheHealthSummary = {
  graded_events: number;
  mispredicts: number;
  mispredict_rate: number;
  min_events_threshold: number;
  max_rate_threshold: number;
  gate_passed: boolean;
  bucket_mispredicts: number;
  /** Denominator for bucket_mispredicts (events carrying a prediction). */
  predicted_events?: number;
  inconsistent_rewrite_count: number;
  /** Denominator for inconsistent_rewrite_count (rewrite events). */
  rewrite_events?: number;
  dominant_cause?: CacheHealthDominantCause;
  // Count of non-Anthropic api_turns rows over the last 7 days —
  // the proxy captured them (cost / tokens / model attribution all
  // work) but cachetrack didn't observe them because the engine's
  // attribution rules are Anthropic-shaped. Drives the info banner
  // on the Cache page that explicitly acknowledges "we saw N
  // codex sessions, just couldn't grade them" so the operator
  // doesn't read the empty Cache page as a bug.
  untracked_provider_turns?: number;
  untracked_provider_sessions?: number;
  untracked_provider_top_tool?: string;
  // §15.3 implicit-cache surfaces. Counts events whose kind is in
  // the implicit-cache closed set (implicit_hit / implicit_miss /
  // implicit_write). These events are EXCLUDED from
  // mispredict_rate / graded_events / mispredicts above (the
  // Anthropic gate) by design — the dashboard surfaces them
  // separately so operators can grade implicit-cache quality
  // without contaminating the soak-validated Anthropic signal.
  implicit_cache_events?: number;
  implicit_cache_hits?: number;
  implicit_cache_misses?: number;
  implicit_cache_writes?: number;
  // Consistency = (predicted == observed) / graded; the implicit-
  // cache analog of mispredict_rate. Bootstrap implicit_write
  // turns are excluded from the denominator.
  implicit_cache_consistency_rate?: number;
  implicit_cache_consistency_denom?: number;
  // hits / (hits + misses) — the prefix-survival rate.
  implicit_cache_prefix_churn_rate?: number;
};

// ---------- /api/cache/status ----------

export type CacheWindow = {
  model: string;
  scope: string;
  session_id: string;
  prefix_tokens: number;
  ttl_tier: string;
  expires_at: string;
  last_refresh: string;
  expiry_authoritative: boolean;
  refreshable_by_patch: boolean;
  supports_1h_tier: boolean;
  value_at_risk_usd: number;
};

export type CacheKeepWarmRecommendation = {
  action: "none" | "use_1h_tier" | "patch_ttl" | "replay_ping";
  pays_off: boolean;
  projected_savings_usd: number;
  resume_confidence: number;
  rationale: string;
};

export type CacheWindowStatus = {
  window: CacheWindow;
  severity: "ok" | "soon" | "critical" | "cold";
  seconds_to_expiry: number;
  value_at_risk_usd: number;
  estimated: boolean;
  recommendation: CacheKeepWarmRecommendation;
};

export type CacheStatusResponse = {
  enabled: boolean;
  keepwarm_mode: "off" | "advise" | "enforce";
  windows: CacheWindowStatus[] | null;
};

// ---------- /api/cloud/status + /api/cloud/session/<id> ----------
//
// Cloud Intelligence (Signed-in Free spine). Node-local state ONLY — nothing
// here reflects hosted-service state. sign_in is the LOCAL credential presence
// (a keychain read the daemon does through an injected seam, never a network
// call); it is absent when the dashboard runs without that seam. See plan §6
// CI-P5 and internal/intelligence/dashboard/cloud_account.go.

// CloudSignInView is the `sign_in` block on /api/cloud/status.
export type CloudSignInView = {
  // known=false ⇒ the probe is unwired or failed (error set); presence
  // fields are then meaningless.
  known: boolean;
  error?: string;
  // Derived headline: a usable sign-in is stored locally (an expired one
  // that cannot renew is not; see expired). RELAY-LT-1.
  signed_in: boolean;
  // The derived sign-in (internal/cloudsignin): its kind ("workos",
  // "browser_connect", "dev_token"; absent when unknown), whether it renews
  // itself ("yes" / "no" / "unknown"), and the recorded token expiry.
  sign_in_kind?: string;
  renews?: string;
  expires_at?: string;
  // A credential is stored but it expired and cannot renew: show "Sign-in
  // expired. Sign in again." with the reason and the recovery.
  expired?: boolean;
  expired_reason?: string;
  expired_text?: string;
  recovery?: string;
  api_token_present: boolean;
  workos_sign_in_present: boolean;
  credential_backend?: string;
  // A WorkOS client id resolves (WORKOS_CLIENT_ID env, else
  // [cloud].workos_client_id). Without one Sign in cannot start.
  client_id_configured: boolean;
  login_running: boolean;
  // The Sign in / Sign out routes are wired (a subprocess runner exists).
  actions_available: boolean;
};

// CloudLoginState is GET /api/cloud/login/state (and the POST /api/cloud/login
// response): the one-at-a-time `observer cloud login` subprocess.
export type CloudLoginState = {
  running: boolean;
  // The AuthKit authorize URL captured from the child's output, once printed —
  // the manual fallback when the automatic browser open does not reach you.
  auth_url?: string;
  finished: boolean;
  ok: boolean;
  message?: string;
  started_at?: string;
  finished_at?: string;
};

export type CloudLogoutResponse = {
  ok: boolean;
  message?: string;
};

// CloudSyncState is GET /api/cloud/sync/state (and the POST /api/cloud/sync
// response): the one-at-a-time `observer cloud sync` subprocess — the
// dashboard equivalent of the CLI verb.
export type CloudSyncState = {
  session_id?: string;
  running: boolean;
  started_at?: string;
  finished_at?: string;
  // Absent/null until the run finishes (never run yet, or still running).
  ok?: boolean | null;
  exit_error?: string;
  // Last ~2KB of the child's combined stdout+stderr.
  tail?: string;
  // Store-derived — the newest synced enrichment result's received_at, the
  // same fact CloudStatusResponse.last_result_at reports.
  last_result_at?: string;
};

// CloudConfigView mirrors the editable [cloud] keys as GET /api/config
// reports them (Go field names) and PUT /api/config/section/cloud accepts.
export type CloudConfigView = {
  BaseURL: string;
  LoginPort: number;
  AutoSync: boolean;
  AutoSyncIntervalMinutes: number;
  AutoEnrich: boolean;
  WorkOSClientID: string;
};

export type CloudStatusResponse = {
  // active is store-derived (any receipt / outbox item / result / cursor), NOT
  // a sign-in state. false drives the honest optional-feature empty copy.
  active: boolean;
  receipts_total: number;
  receipts_live: number;
  // Every outbox state → count, incl. reconfirmation_required and terminals.
  outbox_by_state: Record<string, number>;
  outbox_total: number;
  // pending + failed_retryable subset (the manual drain set).
  sendable_count: number;
  results_total: number;
  last_result_at?: string;
  has_synced: boolean;
  // Always false this arc — allowance is server-reported at sync, never stored
  // node-side, so the UI shows an honest placeholder.
  allowance_known: boolean;
  descriptor: string;
  // Local sign-in presence; absent when the account seam is not wired.
  sign_in?: CloudSignInView | null;
};

export type CloudOutboxView = {
  id: string;
  state: string;
  retry_count: number;
  last_error?: string;
  receipt_id: string;
  created_at?: string;
  updated_at?: string;
};

export type CloudReceiptView = {
  id: string;
  purpose?: string;
  invalidated: boolean;
  created_at?: string;
};

export type CloudOverrideView = {
  user_value: string;
  updated_at?: string;
};

export type CloudResultView = {
  schema_version?: string;
  received_at?: string;
  model_route?: string;
  // The AI-suggested session_enrichment payload (title, taxonomy_tags,
  // suggested_tags, description, …), passed through as raw JSON.
  result: {
    title?: string;
    taxonomy_tags?: string[];
    suggested_tags?: string[];
    description?: string;
    confidence?: string;
    // limitations enumerates what the enrichment did NOT observe; evidence_refs
    // are identifiers into the evidence envelope the result cites. Both are
    // ordinary string lists per internal/cloudcontract/result.go, but rendered
    // defensively (never raw JSON) in case an older/foreign payload nests an
    // object per entry instead.
    limitations?: string[];
    evidence_refs?: unknown[];
    // The five NARRATIVE lists (internal/cloudcontract/result.go): what the
    // session did, whether the stated plans landed, what is broken, what
    // failed or is unresolved, and what to do next. All optional - a result
    // stored before these fields existed simply has none of them.
    work_done?: string[];
    plans_implemented?: string[];
    issues_found?: string[];
    failures?: string[];
    next_steps?: string[];
    [k: string]: unknown;
  };
  // field → user edit; the user value always wins visually.
  overrides?: Record<string, CloudOverrideView>;
};

export type CloudSessionResponse = {
  progress?: CloudEnrichmentProgress;
  session_id: string;
  // The pseudonym (e.g. "cs_...") this device already minted for the session
  // in the node-local cloud_session_map, if any — the ONLY identifier the
  // cloud service itself ever sees for this session. Absent when the session
  // has never been enrolled for cloud enrichment; a GET never mints one.
  cloud_session_id?: string;
  authority: string;
  authority_version?: number;
  eligible: boolean;
  excluded: boolean;
  excluded_reason?: string;
  receipts: CloudReceiptView[];
  outbox: CloudOutboxView[];
  result?: CloudResultView | null;
};

export type CloudEnrichmentProgress = {
  state: string;
  last_error?: string;
  updated_at?: string;
};

// ---------- Cloud actions: preview / consent / grants / delete-account ----------
//
// The session-card and Settings controls behind every remaining
// `observer cloud` CLI verb (operator directive: every verb needs a
// dashboard equivalent). Every one of these runs the identical consent-gated
// CLI as a bounded subprocess through CloudCommandRunner — see
// internal/intelligence/dashboard/cloud_account.go's header comment for the
// zero-egress invariant these routes preserve.

// CloudPurpose is the closed two-value consent-purpose vocabulary a preview
// or consent call names. "Title only" in the UI == structural_activity_insights
// alone; "Title, tags and description" == bounded_context_enrichment (which
// always implies and includes the structural purpose too).
export type CloudPurpose =
  | "structural_activity_insights"
  | "bounded_context_enrichment";

// CloudPreviewResponse is POST /api/cloud/preview: `cloud preview --session
// <id> --purpose <p>` run synchronously (bounded 90s, local-only — no
// network, so this never refuses on sign-in state). output is the child's
// combined stdout+stderr, capped at 256 KiB keeping the HEAD; truncated says
// whether the cap was hit.
export type CloudPreviewResponse = {
  upload_digest?: string;
  ok: boolean;
  output: string;
  exit_error?: string;
  truncated: boolean;
};

// CloudActionResponse is the shape shared by the simple one-shot action
// verbs (consent grant, consent revoke, delete-account): `cloud <verb> …`
// run synchronously.
export type CloudActionResponse = {
  ok: boolean;
  output: string;
  exit_error?: string;
};

// CloudConsentResponse is POST /api/cloud/consent: computes the purpose SET
// for the chosen purpose (structural → itself alone; bounded → itself plus
// structural), grants any missing standing receipt in that set when
// grant_standing is true, then records the session-scoped consent. granted
// lists only the purposes that newly received a standing grant during this
// call (already-live ones are not repeated here).
export type CloudConsentResponse = {
  ok: boolean;
  output: string;
  exit_error?: string;
};

// CloudConsentMissingError is the 409 JSON body when consent was posted with
// grant_standing:false but at least one purpose in the set has no live
// standing receipt yet.
export type CloudConsentMissingError = {
  error: "standing_grant_missing";
  missing: string[];
};

// CloudGrantMode mirrors store.CloudGrantMode's two values the way
// `observer cloud consent list` prints them; an empty/unset mode reads as
// per_upload.
export type CloudGrantMode = "standing" | "per_upload";

// CloudConsentGrantRow is one consent RECEIPT already on this device
// (GET /api/cloud/consent/grants "receipts", from store.ListCloudConsentReceipts).
export type CloudConsentGrantRow = {
  id: string;
  purpose: string;
  mode: CloudGrantMode;
  created_at: string;
  review_at?: string;
  invalidated_at?: string | null;
  live: boolean;
};

// CloudGrantable is one purpose this device COULD grant standing consent
// for (cloudgateway.StandingGrantable), with an honest reason when it
// cannot — never fabricated, shown as locked with `reason` in the UI.
export type CloudGrantable = {
  purpose: string;
  ok: boolean;
  reason?: string;
};

// CloudGrantsResponse is GET /api/cloud/consent/grants.
export type CloudGrantsResponse = {
  receipts: CloudConsentGrantRow[];
  grantable: CloudGrantable[];
};

// ---------- /api/cache/events ----------

export type CacheEventRow = {
  id: number;
  timestamp: string;
  session_id: string;
  model: string;
  tier: string;
  kind: string;
  cause?: string;
  predicted_kind?: string;
  tokens_read: number;
  tokens_written: number;
};

export type CacheEventsResponse = {
  rows: CacheEventRow[];
  total: number;
  limit: number;
  offset: number;
};

// ---------- /api/cache/entry-states ----------

export type CacheEntryStateRow = {
  state: string;
  count: number;
};

export type CacheEntryStatesResponse = {
  rows: CacheEntryStateRow[];
  total: number;
};

// ---------- /api/session/<id>/messages ----------

export type ToolCallRow = {
  // action_id is the actions.id primary key, used by the on-demand
  // /api/action/<id>/full_text endpoint when the copy / view-full-text
  // buttons need the untruncated body. Zero only on synthesized rows
  // (orphan-token stubs); skip the fetch for those.
  action_id: number;
  action_type: string;
  raw_tool_name: string;
  target: string;
  full_text?: string;
  // full_text_elided is true when raw_tool_input exceeded the per-row
  // inline cap (4 KiB) and was truncated for the /messages payload.
  // The UI must fetch /api/action/<id>/full_text for the untruncated
  // body before showing or copying.
  full_text_elided?: boolean;
  // has_full_output is true when actions.raw_tool_output is non-empty
  // for this row — i.e. the adapter captured a tool_result body that's
  // available via /api/action/<id>/full_text. The inline `excerpt`
  // stays 2 KiB (FTS5 cap); this flag tells the UI there's a fuller
  // version to offer behind the view-full-text affordance.
  has_full_output?: boolean;
  excerpt?: string;
  success: boolean;
  error_message?: string;
  timestamp: string;
  duration_ms?: number;
  permission_mode?: string;
  effort_level?: string;
  is_interrupt?: boolean;
  stop_reason?: string;
  service_tier?: string;
  // Browser-capture API-call details, populated only on browserchat
  // (chatgpt-web / claude-web / perplexity-web / gemini-web /
  // copilot-web) assistant_message rows — the upstream request path,
  // the extension's per-turn id provenance, the effective capture
  // granularity, and the estimated prompt/response token counts.
  // Absent for every coding-agent adapter.
  request_url?: string;
  id_source?: string;
  granularity?: string;
  prompt_tokens_est?: number;
  response_tokens_est?: number;
};

// ---------- /api/action/<id>/full_text ----------
// Returned by the on-demand fetch when the operator clicks a copy /
// view-full-text button. Both raw_tool_input + raw_tool_output are
// adapter-capped at 1 MiB; rows that overflowed adapter capture carry
// the trailing "…(content truncated at N bytes)…" marker so the UI
// can surface the truncation honestly.
export type ActionFullText = {
  action_id: number;
  action_type: string;
  target?: string;
  raw_tool_input?: string;
  raw_tool_output?: string;
};

export type ToolAccountEvidence = {
  key: string; email?: string; name?: string; account_id?: string;
  source: string; scope: string; stage: string; observed_at: string;
};
export type MessageAccount = {
  status: "observed" | "unknown" | "conflict";
  label: string;
  // Account-level (device / org) label, separate from the person `label`.
  account_label?: string;
  evidence: ToolAccountEvidence[];
};
export type MessageRow = {
  account?: MessageAccount;
  // seq is the row's 1..N ordinal in CHRONOLOGICAL order, assigned
  // server-side over the whole timeline. Stable across pagination and
  // across any sort_by reordering — the "#" column renders it (a
  // page-relative index would renumber under a non-default sort).
  // Non-optional on purpose: the handler assigns it unconditionally, and a
  // `?? i + 1` style fallback in a renderer would silently reinstate exactly
  // the page-relative numbering this field exists to replace. It also doubles
  // as the row-identity fallback for React keys when message_id is empty.
  seq: number;
  message_id: string;
  timestamp: string;
  role: string;
  model?: string;
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  cache_creation_1h: number;
  reasoning?: number;
  web_search_requests?: number;
  cost_usd: number;
  ai_cost_usd: number;
  tool_cost_usd: number;
  // Timing figures, all sessionmsg.TimingWire (the SAME projection the org
  // drawer serves). elapsed_ms is the gap to the NEXT row - a timeline
  // figure, never a Tok/s denominator; response_ms the capture-recorded
  // request duration; tps_* render ONLY through @shared/lib/speed.
  elapsed_ms?: number;
  response_ms?: number;
  tps_tokens?: number;
  tps_ms?: number;
  tps_basis?: import("@shared/lib/speed").TpsBasis;
  tps_timed_calls?: number;
  tps_calls?: number;
  tps_suppressed?: import("@shared/lib/speed").TpsSuppressed;
  tool_duration_ms?: number;
  tool_call_count: number;
  // Per-turn reasoning effort — codex collaboration_mode.settings
  // .reasoning_effort, antigravity SKU-encoded (low/medium/high), or
  // any other adapter that captures a reasoning-effort knob. Empty
  // when the adapter doesn't expose one (Anthropic models, etc.).
  effort_level?: string;
  // Per-turn terminal reason (end_turn / max_tokens / tool_use /
  // stop_sequence / refusal) + served capacity tier (standard /
  // priority / batch), from the transcript. Empty when not captured.
  stop_reason?: string;
  service_tier?: string;
  // Fast indicates this turn was served in the provider's low-latency
  // "fast" tier (Anthropic Opus 4.8 speed:"fast"). cost_usd already
  // carries the 2x FastMultiplier premium. Renders a FAST badge.
  fast?: boolean;
  tool_calls: ToolCallRow[];
  // attachments records the files/images/audio the USER attached to this
  // prompt turn (Issue 1, migration 126). PRESENCE + KIND (+ optional
  // media_type) only — never a filename or bytes. Absent/empty on non-user
  // turns and on adapters that don't capture attachments; the Att column
  // renders "-" in that case.
  attachments?: MessageAttachment[];
  // Status readings (a rate_limit snapshot) folded onto this message instead
  // of rendering as rows of their own: sessionmsg.StatusWire (the SAME
  // projection the org drawer serves). Only changed readings travel.
  status_events?: import("@shared/lib/statusEvents").StatusEventLike[];
  status_event_count?: number;
};

// MessageAttachment is one user-attachment's metadata: a coarse kind
// (image | file | audio) and an optional IANA media_type. No filename and
// no bytes, by construction (Issue 1 privacy rule).
export type MessageAttachment = {
  kind: string;
  media_type?: string;
};

// NOTE: envelope key is `messages` (not `rows`) — different from
// /api/sessions and /api/actions. Confirmed in handleSessionMessages
// (internal/intelligence/dashboard/session_messages.go).
export type SessionMessages = {
  account_summary?: { accounts: ToolAccountEvidence[]; observed: number; unknown: number; conflicts: number };
  session_id: string;
  messages: MessageRow[];
  total: number;
  limit: number;
  offset?: number;
};

// ---------- /api/session/<id>/guard ----------
// One row per hook policy verdict recorded for this session
// (store.LoadGuardEventsForSessionWithMessageAnchor — unbounded time
// window; guard verdicts are low-volume by design, allow verdicts never
// persist). Mirrors the dashboard's guardEventJSON
// (internal/intelligence/dashboard/guard.go). DEFAULT-FILTERED server-side
// to BLOCKS — enforced OR decision deny/ask — TOOL-CALL AND PROMPT-GUARD
// VERDICTS ALIKE (operator decision 2026-09-21, superseding the prior
// design which excluded prompt-guard rows entirely). The Messages tab's
// GuardVerdictsStrip (MessagesTab.tsx) renders a distinct "prompt guard"
// label for rows where event_kind=="user_prompt" or rule_id is R-172
// (secrets) / R-190 (PII); everything else renders as a tool-call verdict.
// Informational flag/unenforced rows stay dropped by default. Pass
// ?include_flags=1 for the full unfiltered history. Feeds the Messages
// tab's inline guard interleave via @shared/lib/guardMessages: message_id
// is resolved SERVER-SIDE from action_id via a LEFT JOIN onto actions
// (~99% of tool-call rows resolve one; prompt-guard rows have no action_id
// and fall back to nearest-timestamp placement) and is the exact anchor
// that function matches against a rendered MessageRow's own message_id.
// `ts` is full RFC3339Nano precision, load-bearing for that same-second
// fallback order.
export type SessionGuardEvent = {
  id: number;
  ts: string;
  action_id?: number;
  api_turn_id?: number;
  message_id?: string;
  turn_index?: number;
  tool?: string;
  event_kind?: string;
  rule_id: string;
  category?: string;
  severity?: string;
  decision?: string;
  degraded_from?: string;
  enforced: boolean;
  source?: string;
  reason?: string;
  target_excerpt?: string;
  taint_origin?: string;
  /** The session the row is stored under (the root for a sub-agent's hook verdict). */
  session_id?: string;
  /** The `<root>:agent:<agent>` session whose call a root-stored hook verdict judged. */
  subagent_session_id?: string;
  /** Policy layer that produced the verdict (org | local | project | pack | builtin | judge | other). */
  layer?: string;
  layer_label?: string;
  overridable?: boolean;
  org_locked?: boolean;
};

export type SessionGuardEventsResponse = {
  events: SessionGuardEvent[] | null;
  count: number;
};

// ---------- /api/session/<id>/raw-events ----------

export type RawEventSource = {
  path: string;
  rows: number;
  error?: string;
};

export type RawEventRow = {
  source_file: string;
  source_index: number;
  line: number;
  byte_offset: number;
  bytes: number;
  timestamp?: string;
  type?: string;
  payload_type?: string;
  role?: string;
  event_id?: string;
  valid_json: boolean;
  excerpt: string;
  excerpt_truncated?: boolean;
};

export type SessionRawEvents = {
  session_id: string;
  tool?: string;
  sources: RawEventSource[];
  rows: RawEventRow[];
  total: number;
  limit: number;
  offset: number;
  truncated?: boolean;
};

// ---------- /api/actions (Phase 4 extended) ----------

export type ActionListRow = {
  id: number;
  timestamp: string;
  tool: string;
  session_id: string;
  project: string;
  action_type: string;
  raw_tool_name: string;
  target: string;
  success: boolean;
  error_message?: string;
  message_id: string;
  permission_mode?: string;
  effort_level?: string;
  is_interrupt?: boolean;
  stop_reason?: string;
  service_tier?: string;
  // Source provenance — which JSONL / proxy capture produced this
  // row. May be empty for synthesized rows where the adapter doesn't
  // track an origin file.
  source_file?: string;
  source_event_id?: string;
  // First 280 chars of the action's indexed body (FTS5 excerpt).
  // Surfaces "what did the tool actually do" inline.
  excerpt?: string;
};

export type ActionsResponse = {
  rows: ActionListRow[];
  page: number;
  limit: number;
  total: number;
};

// ---------- /api/discover ----------

export type StaleReadFile = {
  file_path: string;
  project: string;
  stale_count: number;
  cross_thread_stale_count: number;
  total_reads: number;
  est_wasted_tokens: number;
  file_size_bytes: number;
};

export type RepeatedCommand = {
  command: string;
  command_hash: string;
  project: string;
  total_runs: number;
  no_change_reruns: number;
  successful_runs: number;
  failed_runs: number;
};

export type CrossToolFile = {
  file_path: string;
  project: string;
  tools: string[];
  accesses: number;
};

export type DiscoverSummary = {
  total_actions: number;
  stale_read_count: number;
  cross_thread_stale_count: number;
  est_wasted_tokens: number;
  repeated_command_groups: number;
  cross_tool_file_count: number;
  native_action_count: number;
  bash_action_count: number;
};

export type DiscoverResponse = {
  stale_reads: StaleReadFile[] | null;
  stale_total: number;
  stale_page: number;
  stale_limit: number;
  repeated_commands: RepeatedCommand[] | null;
  repeated_total: number;
  repeated_page: number;
  repeated_limit: number;
  cross_tool_files: CrossToolFile[] | null;
  native_vs_bash: unknown;
  summary: DiscoverSummary;
  blended_input_rate_per_million: number;
};

// ---------- /api/patterns ----------

// PatternType - project_patterns.pattern_type, the closed set in
// internal/intelligence/patterns/patterns.go (TypeHotFile ...
// TypeKnowledgeSnippet). Was "cs_change" / "command" until 2026-09-28,
// which never matched what the API sends.
export type PatternType =
  | "hot_file"
  | "co_change"
  | "common_command"
  | "edit_test_pair"
  | "onboarding_sequence"
  | "cross_tool_file"
  | "knowledge_snippet";

export type PatternRow = {
  project: string;
  pattern_type: string;
  data: string;
  confidence: number;
  observation_count: number;
};

export type PatternsResponse = {
  rows: PatternRow[];
  page: number;
  limit: number;
  total: number;
};

// ---------- /api/patterns/timeseries ----------

export type PatternsTimeseriesPoint = {
  // The bucket key (historical name): a day key at 1d, RFC3339 sub-day.
  day: string;
  t: number;
  total: number;
  by_type: Record<string, number>;
};

export type PatternsTimeseries = BucketMeta & {
  days: number;
  points: PatternsTimeseriesPoint[];
};

// ---------- /api/compression/by-model ----------

export type CompressionByModelRow = {
  model: string;
  mechanism: string;
  events: number;
  original_bytes: number;
  compressed_bytes: number;
  saved_bytes: number;
  saved_tokens_est: number;
  saved_usd_est: number;
  // lossy marks an eviction mechanism (e.g. `drop`): original_bytes was
  // removed, not compressed. saved_* are 0; the bytes surface as
  // evicted_bytes and must render as "evicted", never as savings.
  lossy: boolean;
  evicted_bytes: number;
};

export type CompressionByModelResponse = {
  days: number;
  rows: CompressionByModelRow[];
};

// ---------- /api/compression/events ----------

export type CompressionEvent = {
  id: number;
  api_turn_id: number;
  timestamp: string;
  mechanism: string;
  original_bytes: number;
  compressed_bytes: number;
  saved_bytes: number;
  original_tokens_est: number;
  compressed_tokens_est: number;
  saved_tokens_est: number;
  saved_usd_est: number;
  msg_index: number;
  importance_score: number;
  model: string;
  session_id: string;
  message_id: string;
  is_subagent_runtime: boolean;
  // lossy marks an eviction mechanism (e.g. `drop`): original_bytes was
  // removed, not compressed. saved_* are 0; evicted_bytes carries the
  // removed volume and must render as "evicted", never as savings.
  lossy: boolean;
  evicted_bytes: number;
};

export type CompressionEventsResponse = {
  rows: CompressionEvent[];
  page: number;
  limit: number;
  total: number;
};

// ---------- /api/compression/timeseries ----------

export type { CompressionMechStats };

export type CompressionTimeseriesPoint = {
  bucket: string;
  t: number;
  by_mechanism: Record<string, CompressionMechStats>;
  total_saved_bytes: number;
  total_saved_usd_est: number;
  total_count: number;
  // total_evicted_bytes is the byte volume removed by lossy-eviction
  // mechanisms in this bucket — excluded from total_saved_bytes.
  total_evicted_bytes: number;
};

export type CompressionTimeseries = BucketMeta & {
  metric: "compression_events";
  days: number;
  series: CompressionTimeseriesPoint[];
};

// ---------- /api/compression/retrieval ----------

export type ShaCount = { sha: string; count: number };
export type ActionIdCount = { action_id: number; count: number };

export type StashedSample = {
  sha: string;
  snippet: string;
  bytes: number;
  count: number;
  retrieved_count: number;
};

export type CompressionRetrieval = {
  days: number;
  stash_retrievals: number;
  search_hits: number;
  total_stashes: number;
  retrieve_rate: number;
  top_retrieved_shas: ShaCount[];
  top_searched_actions: ActionIdCount[];
  stashed_samples: StashedSample[];
  hints: unknown[];
};

// ---------- /api/compaction/events ----------

export type CompactionEvent = {
  id: number;
  session_id: string;
  timestamp: string;
  tool: string;
  pre_action_count: number;
  injected_at?: string;
  ghost_files_after_count: number;
  file_snapshot_count: number;
};

export type CompactionEventsResponse = {
  days: number;
  count: number;
  sessions_affected: number;
  injections_fired: number;
  events: CompactionEvent[];
};

// ---------- /api/compression/rolling-cost ----------

export type CompressionRollingCost = {
  days: number;
  summary_calls: number;
  summary_input_tokens: number;
  summary_output_tokens: number;
  summary_cost_usd: number;
  rolling_savings_bytes: number;
  rolling_savings_tokens_est: number;
  rolling_savings_cost_usd_est: number;
  net_delta_usd: number;
};

// ---------- /api/setup/claude + /api/setup/codex ----------

export type SetupClaude = {
  tool: "claude";
  proxy_port: number;
  proxy_url: string;
  credentials_path: string;
  has_oauth_credentials: boolean;
  claude_binary_found: boolean;
  claude_binary_path?: string;
  launcher_command: string;
  status: "oauth_ready" | "api_key_ready" | "extension_ready" | "claude_not_installed" | string;
  /** The Claude Code VS Code extension is installed (WINNODE2 16b). */
  editor_extension_installed?: boolean;
  // Durable routing state — the env.ANTHROPIC_BASE_URL block in
  // ~/.claude/settings.json (managed by POST /api/setup/claude).
  settings_path?: string;
  routed_base_url?: string;
  routed_to_observer: boolean;
  would_register: boolean;
  would_register_error?: string;
  // What the node saw reach the proxy, per capture surface (OBS-1), as
  // opposed to routed_to_observer, which only reads the settings file.
  // Absent when the daemon could not read its database.
  observed_route?: ObservedRoute;
};

// ObservedRoute is the observed_route block of GET /api/setup/claude
// (internal/intelligence/dashboard/observedroute.go): sessions per capture
// surface over the last window_days, and how many reached the proxy.
export type ObservedRoute = {
  window_days: number;
  surfaces: ObservedSurface[];
};

export type ObservedSurface = {
  kind: string;
  host?: string;
  // routeattest.SurfaceState: invalid_input, unknown_surface, exempt,
  // unobserved, unknown_measurability, not_measurable, bypass_suspect,
  // partial, attested.
  state: string;
  sessions: number;
  proxied_sessions: number;
  routable: boolean;
  // A routable surface ran sessions that never reached the proxy.
  bypass: boolean;
  reason: string;
};

// SetupRoutePostResponse is the shared POST /api/setup/{claude,codex}
// response shape (claudeSetupPostResponse / codexSetupPostResponse
// server-side). Snapshot is the tool's fresh GET snapshot.
export type SetupRoutePostResponse = {
  tool: string;
  config_path: string;
  base_url: string;
  added: boolean;
  already_set: boolean;
  dry_run: boolean;
  error?: string;
};

export type SetupCodex = {
  tool: "codex";
  config_path: string;
  config_exists: boolean;
  proxy_port: number;
  desired_base_url: string;
  desired_model_provider: string;
  current_base_url?: string;
  current_model_provider?: string;
  has_reserved_openai_block: boolean;
  auth_mode?: string;
  status: string;
  would_register: boolean;
  would_register_error?: string;
};

// ---------- /api/tools/breakdown ----------

// Capture-depth honesty block (taxonomy plan §4). expressible_categories
// is 0 AND vocabulary_declared false when tooltax has no rows for the
// tool — an honest "not mapped", not "expresses nothing".
export type ToolBreakdownCoverage = {
  observed_categories: number;
  expressible_categories: number;
  // How many observed categories fall OUTSIDE the declared vocabulary.
  // observed_categories can exceed expressible_categories (the shared
  // mcp__ rule and harness failure/meta events belong to no adapter's
  // declared vocabulary), so the two are never a ratio — this key is
  // what explains the excess. See lib/actions.ts::coverageCaption.
  observed_beyond_declared: number;
  canonical_categories: number;
  vocabulary_declared: boolean;
};

export type ToolBreakdown = {
  tool: string;
  total: number;
  by_type: Record<string, number>;
  // Canonical taxonomy dimensions, computed server-side through
  // internal/tooltax at query time (never stored). by_surface is keyed on
  // the canonical surfaces plus "unresolved" for rows whose native tool
  // name did not resolve.
  by_category: Record<string, number>;
  by_surface: Record<string, number>;
  coverage: ToolBreakdownCoverage;
};

export type ToolsBreakdownResponse = {
  days: number;
  // The canonical key spaces, in tooltax display order.
  categories: string[];
  surfaces: string[];
  tools: ToolBreakdown[];
};

// ---------- /api/config ----------

// ModelPricing matches config.ModelPricing 1:1 — the keys come from
// the Go field names (no JSON tag → PascalCase in JSON), so the TS
// shape mirrors that.
export type ModelPricing = {
  Input: number;
  Output: number;
  CacheRead: number;
  CacheCreation: number;
  CacheCreation1h: number;
  LongContextThreshold: number;
  LongContextInput: number;
  LongContextOutput: number;
  LongContextCacheRead: number;
  LongContextCacheCreation: number;
  LongContextCacheCreation1h: number;
};

export type IntelligenceConfig = {
  Pricing: { Models: Record<string, ModelPricing> };
  APIKeyEnv: string;
  SummaryModel: string;
  MonthlyBudgetUSD: number;
};

// The full Config object — most sections are opaque to the dashboard
// (we render them as read-only JSON). Intelligence + a few others
// are typed enough to drive forms.
export type ConfigShape = {
  Observer: Record<string, unknown>;
  Intelligence: IntelligenceConfig;
  Proxy: Record<string, unknown>;
  Compression: Record<string, unknown>;
  [key: string]: unknown;
};

export type ConfigResponse = {
  config_path: string;
  config: ConfigShape;
  editable_sections: string[];
  // Every resolvable compression profile — built-ins + user profiles
  // (P3.4). Dynamic option source for the Settings Profiles selects.
  profile_names?: string[];
  // T2 credential redaction (config plan §4.3 / P0-1). The daemon never
  // sends credential VALUES: [selfobs].secret, [selfobs].token,
  // [observer.process.etw].token and [routing].key_pool come back as
  // redacted_sentinel instead. This map is dotted config path → whether a
  // value is configured there, so a surface that wants to mention a
  // credential renders a read-only "credential configured" state from the
  // boolean and never an editable control. Writing a credential is refused
  // with 403; sending the sentinel back preserves what is on disk.
  redacted_secrets?: Record<string, boolean>;
  // The exact placeholder substituted above, so nothing has to hardcode it.
  redacted_sentinel?: string;
  // Optimistic-concurrency base for PUT /api/config/keys: sha256 of the
  // file bytes as served. A stale value gets a 409 naming the diverged keys
  // (dashboard-config-management plan §2.4).
  config_etag?: string;
  // Double-submit confirm token the sensitive-tier (T1) keys must echo in
  // X-Observer-Confirm on PUT /api/config/keys.
  confirm_token?: string;
  // Wire-shape version of GET /api/config/schema this daemon serves.
  schema_version?: number;
};

// GET /api/tools/status — the Connected-tools matrix (P4.1). One row
// per supported tool; nil probes mean the integration doesn't exist
// for that tool (n/a, not false).
export type ToolProbe = {
  registered: boolean;
  partial?: boolean;
  /** Hooks only (T-400): no hook surface Observer registers; detail says why. */
  no_hooks?: boolean;
  /** Hooks only (T-400): a hook surface this panel does not dry-run; detail says why. */
  unprobed?: boolean;
  detail?: string;
};

export type ToolStatusRow = {
  tool: string;
  detected: boolean;
  detected_path?: string;
  enabled: boolean;
  action_count: number;
  last_seen_at?: string;
  hooks?: ToolProbe;
  mcp?: ToolProbe;
  proxy?: ToolProbe;
  /** The setup / removal actions the dashboard offers (absent: none). */
  wiring?: ToolWiring;
};

/** One integration's actions for a tool (GET /api/tools/status wiring). */
export type ToolWiringPart = {
  register: boolean;
  remove: boolean;
  note?: string;
  /** FU-24: what the tool switches off while the route is in force (integration.RouteTradeoff). */
  tradeoff?: string;
};

/** T-421: which wizard steps a tool has, from the same predicates the CLI uses. */
export type ToolWiring = {
  hooks: ToolWiringPart;
  mcp: ToolWiringPart;
  route: ToolWiringPart;
  route_endpoint?: string;
  /** T-537: point the tool's own OTLP exporter at this node (opt-in). */
  telemetry?: ToolWiringPart;
};

export type ToolsStatusResponse = {
  tools: ToolStatusRow[];
  generated_at: string;
  // Invariant #51 diagnostic: compiled-in default adapters absent from
  // this operator's EXPLICIT [observer.watch] enabled_adapters array in
  // config.toml (distinct from a non-default tool, or a default the
  // operator deliberately disabled — those show up per-row via
  // ToolStatusRow.enabled === false but never land here). Computed by
  // the same pure diff the `observer config adopt-defaults` CLI and the
  // daemon's own startup WARN already use, so this can never disagree
  // with them. Empty/absent means nothing is missing.
  missing_default_adapters?: string[];
  // The exact one-line fix, present only when missing_default_adapters
  // is non-empty: `observer config adopt-defaults --write`.
  missing_default_remediation?: string;
  // Set only when config.toml's enabled_adapters array exists but could
  // not be safely diffed (a hand-authored shape the adopt-defaults
  // editor refuses to touch) — missing_default_adapters is empty in
  // that case too, and this note is what distinguishes "confirmed
  // nothing missing" from "couldn't tell."
  missing_default_note?: string;
};

// GET /api/mcp/value — the MCP value meter (P4.10). Mirrors the
// advisor's mcp_overhead math (~1,900 schema tokens/turn; 3 calls per
// 100 turns = worth-it line). verdict no_data covers BOTH "no turns"
// and "audit disabled" — silence with audit off means invisibility,
// not absence.
export type MCPValueResponse = {
  window_days: number;
  audit_enabled: boolean;
  calls: number;
  ok_calls: number;
  denied_calls: number;
  bytes_returned: number;
  by_tool: { tool: string; calls: number; bytes: number }[];
  turns_estimate: number;
  calls_per_100_turns: number;
  overhead_tokens_estimate: number;
  schema_tokens_per_turn: number;
  threshold_calls_per_100: number;
  verdict: "active" | "low_use" | "unused" | "no_data";
};

// POST /api/tools/launch — best-effort terminal launch (P4.6).
// command is ALWAYS set (the copy-paste fallback); spawned=false with
// detail is the honest no-spawn outcome, never an error state.
export type ToolLaunchResponse = {
  tool: string;
  routed: boolean;
  command: string;
  method: string;
  spawned: boolean;
  detail?: string;
};

// Command wrapping (backlog item 7): GET /api/shell-wrap/status, POST
// /api/shell-wrap/apply and /api/shell-wrap/disable. Mirrors
// internal/shellwrap.Status and internal/shellwrapsvc.Outcome (Go embeds the
// candidate / on-disk fields, so they arrive flattened). Go nil slices
// arrive as null - read every array with `?? []`.
export type ShellWrapHonesty = "routed" | "proof_owed" | "launch_only" | "conditional";
export type ShellWrapShell = "bash" | "zsh" | "fish" | "powershell";
export type ShellWrapTool = {
  id: string;
  label: string;
  kind: "terminal" | "gui";
  wrapped: string;
  commands: string[] | null;
  routes: boolean;
  traffic_proven: boolean;
  // The opt-in launcher argument (e.g. "--proxy") that would route this
  // wrapped verb when its bare form does not; absent otherwise.
  route_flag?: string;
  honesty: ShellWrapHonesty;
  honesty_text: string;
  // Where the real program runs: the target OS ("host") or, on the Windows
  // target of a WSL daemon, inside the distro ("wsl"). `where` explains a
  // bridge row; absent on a native target.
  side?: "host" | "wsl";
  where?: string;
  bridge_env?: string[] | null;
  selected: boolean;
  installed?: boolean;
  active: string[] | null;
  stale?: string[] | null;
};
// A target the card can manage: the daemon's own shells, or (inside WSL) the
// Windows shells of the same machine (T-419). Mirrors shellwrapsvc.TargetInfo.
export type ShellWrapTargetId = "" | "windows";
export type ShellWrapTarget = {
  id: ShellWrapTargetId;
  label: string;
  goos: string;
  available: boolean;
  reason?: string;
  home?: string;
  distro?: string;
  enabled: boolean;
};
export type ShellWrapRCFile = {
  path: string;
  shell: ShellWrapShell | "";
  exists: boolean;
  has_block: boolean;
  error?: string;
  wanted: boolean;
  current: boolean;
};
export type ShellWrapStatus = {
  goos: string;
  bridge?: { distro: string } | null;
  enabled: boolean;
  shim_dir: string;
  observer_path: string;
  shells: ShellWrapShell[] | null;
  detected_shells: ShellWrapShell[] | null;
  planned_shells: ShellWrapShell[] | null;
  active: boolean;
  in_sync: boolean;
  tools: ShellWrapTool[] | null;
  rc: ShellWrapRCFile[] | null;
  orphans: { file_name: string; path: string; tool_id: string; command: string }[] | null;
  warnings: string[] | null;
  // unavailable lists the advertised rows with no command to wrap on this
  // target, each with its reason (shellwrap.Unavailable, T-492).
  unavailable?: ShellWrapUnavailable[] | null;
};
export type ShellWrapUnavailable = {
  id: string;
  label: string;
  kind: "terminal" | "gui";
  reason: string;
  hint?: string;
};
export type ShellWrapStatusResponse = {
  confirm_token: string;
  status: ShellWrapStatus;
  target?: ShellWrapTargetId;
  targets?: ShellWrapTarget[] | null;
};
export type ShellWrapChange = {
  path: string;
  target?: string;
  kind: "shim" | "rc" | "dir";
  action: "create" | "update" | "delete" | "unchanged";
  shell?: string;
  detail?: string;
};
export type ShellWrapOutcome = {
  dry_run: boolean;
  plan: {
    shim_dir: string;
    tools: (ShellWrapTool & { shimmed: string[] | null; conflicts?: string[] | null })[] | null;
    shells: ShellWrapShell[] | null;
    warnings: string[] | null;
  };
  changes: ShellWrapChange[] | null;
  config_path: string;
  notes: string[] | null;
  status: ShellWrapStatus;
};

// GET /api/health/doctor — the `observer doctor` checks (P4.8).
export type DoctorReport = {
  checks: {
    name: string;
    status: "ok" | "warn" | "fail";
    message: string;
    details?: string[];
    // T-421: the check's structured fixes, each with the command the CLI
    // text quotes and the in-app control the Health page links to.
    remediations?: DoctorRemediation[];
  }[];
  ok: number;
  warn: number;
  fail: number;
  all_ok: boolean;
  generated_at: string;
  // local_detail_withheld marks this response as the remote-facing
  // projection: the caller reached the route over a remotely-exposed
  // listener, so every filesystem root the daemon could identify has
  // been rewritten to a placeholder ("~", "<config>", "<db>", "<exe>",
  // "<tmp>", "<token-file>", "<other-home>"/"<other-home-N>") in each
  // check's message and details. Checks, statuses and counts are
  // unchanged. It is NOT a claim of complete redaction — paths under no
  // known root, OS-convention paths like /etc/codex/*.toml, and the org
  // enrolment check's user email all survive it.
  //
  // OPTIONAL ON THE WIRE, two ways: the Go field carries `omitempty`, so
  // even a current daemon omits it on the local projection, and a daemon
  // older than this feature never sends it at all. `undefined` therefore
  // means "not withheld" and must render exactly like `false` — never as
  // a banner.
  local_detail_withheld?: boolean;
};

// GET /api/health/failures — recent failures grouped by command
// (P4.11). recovered = at least one attempt in the group eventually
// succeeded; the error/session/project fields come from the group's
// most recent failure.
export type HealthFailuresResponse = {
  window_days: number;
  total: number;
  failures: {
    command: string;
    fails: number;
    retries: number;
    recovered: boolean;
    last_at: string;
    error_category?: string;
    error_message?: string;
    session_id: string;
    project?: string;
  }[];
};

// GET /api/setup/codex-hooks — codex per-hook trust state (P4.3).
// Read-only: trust is approved inside codex itself; the instruction
// string tells the user exactly what to run there.
export type CodexHookTrust = {
  status:
    | "no_codex"
    | "no_hooks"
    | "config_missing"
    | "needs_trust"
    | "needs_register"
    | "all_trusted"
    | "feature_disabled";
  hooks_file?: string;
  config_file?: string;
  registered_events?: string[];
  trusted_events?: string[];
  // Every present entry codex will not run (untrusted, modified, disabled).
  untrusted_events?: string[];
  modified_events?: string[];
  disabled_events?: string[];
  missing_events?: string[];
  // Per-event state table (internal/codextrust): one row per event
  // Observer registers, plus any stale Observer entry.
  entries?: CodexHookTrustEntry[];
  // False when no recorded trust hash reproduces (a codex release that
  // hashes differently): a changed entry then reads as trusted.
  hash_verified: boolean;
  feature_flag_enabled: boolean;
  instruction?: string;
  // True when Observer's tool-gate event is among the ones codex will not
  // run: the Codex guard gate is off, not degraded.
  gate_off?: boolean;
  // "native", or the foreign home read (a WSL daemon's view of the
  // Windows user's ~/.codex).
  origin?: string;
  // Every other home carrying Observer codex hooks; the top level is the
  // one that needs action first.
  other_homes?: CodexHookTrust[];
};

export type CodexHookTrustEntry = {
  event: string;
  key?: string;
  state: "trusted" | "untrusted" | "modified" | "disabled" | "missing";
  expected: boolean;
};

// GET /api/config/profiles/<name> — one profile resolved against the
// master config, plus its raw TOML body for display.
export type ProfileShowResponse = {
  name: string;
  builtin: boolean;
  editable: boolean;
  raw: string;
  /** `observer profile show`'s body: TOML with the config's own key names. */
  resolved_toml?: string;
  resolved: {
    Conversation?: {
      Mode?: string;
      TargetRatio?: number;
      PreserveLastN?: number;
      CompressTypes?: string[];
      Logs?: { MaxLines?: number; Head?: number; Tail?: number };
    };
    [key: string]: unknown;
  };
};

// The built-in prices come from `cost.Pricing` (snake_case JSON
// tags), NOT `config.ModelPricing` (PascalCase). Two distinct Go
// structs, two distinct wire shapes. Convert between them at the
// override-add boundary.
export type CostPricing = {
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  cache_creation_1h: number;
  long_context_threshold?: number;
  long_context_input?: number;
  long_context_output?: number;
  long_context_cache_read?: number;
  long_context_cache_creation?: number;
  long_context_cache_creation_1h?: number;
  web_search_per_request?: number;
  // peak is the model's peak/off-peak variant (`cost.Pricing.Peak`),
  // absent for the vast majority of models. When present the base
  // rates above are the OFF-PEAK rates and `peak` carries the
  // expensive-window rate set plus the schedule that selects it. See
  // internal/intelligence/cost/peak.go.
  peak?: PeakRates;
};

// PeakWindow mirrors `cost.PeakWindow` — one recurring UTC time window.
// `days` is 0=Sun..6=Sat (Go's time.Weekday numbering); `start_utc` /
// `end_utc` are "HH:MM" 24h, half-open [start, end).
export type PeakWindow = {
  days: number[];
  start_utc: string;
  end_utc: string;
};

// PeakSchedule mirrors `cost.PeakSchedule` — an ordered set of windows.
export type PeakSchedule = {
  windows: PeakWindow[];
};

// PeakRates mirrors `cost.PeakRates` — Go embeds `RateSet` anonymously
// so its fields flatten into this object alongside `schedule`, rather
// than nesting under a `rate_set` key.
export type PeakRates = {
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  cache_creation_1h: number;
  long_context_threshold?: number;
  long_context_input?: number;
  long_context_output?: number;
  long_context_cache_read?: number;
  long_context_cache_creation?: number;
  long_context_cache_creation_1h?: number;
  schedule: PeakSchedule;
};

// DatedCostPricing is one rate period in a model's historical rate
// timeline — `cost.DatedPricing` on the wire: a `cost.Pricing` (see
// CostPricing above) plus the `effective_from` instant the rate took
// hold. The zero value ("0001-01-01T00:00:00Z", Go's time.Time zero)
// means "since forever" — the oldest period in a timeline.
export type DatedCostPricing = CostPricing & {
  effective_from: string;
};

export type PricingDefaultsResponse = {
  defaults: Record<string, CostPricing>;
  // The built-in HISTORICAL rate timelines, keyed like `defaults`.
  // Only present for models whose price actually changed — absent or
  // empty on a stock build with no dated entries. See
  // internal/intelligence/cost/dated.go.
  dated_defaults?: Record<string, DatedCostPricing[]>;
};

export function costPricingToConfig(p: CostPricing): ModelPricing {
  return {
    Input: p.input ?? 0,
    Output: p.output ?? 0,
    CacheRead: p.cache_read ?? 0,
    CacheCreation: p.cache_creation ?? 0,
    CacheCreation1h: p.cache_creation_1h ?? 0,
    LongContextThreshold: p.long_context_threshold ?? 0,
    LongContextInput: p.long_context_input ?? 0,
    LongContextOutput: p.long_context_output ?? 0,
    LongContextCacheRead: p.long_context_cache_read ?? 0,
    LongContextCacheCreation: p.long_context_cache_creation ?? 0,
    LongContextCacheCreation1h: p.long_context_cache_creation_1h ?? 0,
  };
}

// ---------- /api/backfill/status + /api/backfill/run + jobs ----------

export type BackfillMode = {
  mode: string;
  flag: string;
  description: string;
  candidates: number; // -1 = file scan needed
  candidates_note?: string;
};

export type BackfillStatusResponse = {
  modes: BackfillMode[];
};

export type BackfillJobStatus = "running" | "done" | "failed" | string;

export type BackfillJob = {
  id: string;
  mode: string;
  status: BackfillJobStatus;
  started_at: string;
  ended_at?: string;
  exit_code?: number;
  output: string;
  error?: string;
};

export type BackfillRunResponse = {
  job_id: string;
  mode: string;
  status: BackfillJobStatus;
  started_at: string;
};

export type BackfillJobsListResponse = {
  jobs: BackfillJob[];
};

// ---- Teams / Org enrolment -------------------------------------------------

export type EnrolmentLastPush = {
  pushed_at: string;
  status: string;
  row_count: number;
  bytes: number;
  error?: string;
};

// EnrolmentStatus is GET /api/enrolment/status. `enrolled` is always present;
// the rest are populated only when enrolled. On a solo-local install (org mode
// off) the server returns { enrolled: false }.
export type EnrolmentStatus = {
  enrolled: boolean;
  org_id?: string;
  org_name?: string;
  /** Display name (never an id); see orgDisplayLabel in lib/orgName.ts. */
  org_display?: string;
  /** "managed" | "individual": the connection kind (lib/getStarted.ts reads "managed"). Absent from an older daemon. */
  tenancy?: string;
  org_server_url?: string;
  user_email?: string;
  enrolled_at?: string;
  credential_store?: string;
  last_push?: EnrolmentLastPush | null;
  // push_paused is present ONLY while the oversized-batch circuit is open: the
  // composed rollup exceeded the accepted push limit, so the push loop is
  // parked and nothing is reaching the org server. Absent is the normal case.
  push_paused?: EnrolmentPushPaused | null;
  // retention_held is present ONLY when node retention is keeping rows past
  // [observer.retention].max_age_days because the org push has not accepted
  // them yet (T-830): a stuck or slow push. Absent is the normal case.
  retention_held?: EnrolmentRetentionHeld | null;
};

// EnrolmentRetentionHeld is the "retention held N rows awaiting push" count.
export type EnrolmentRetentionHeld = {
  rows: number;
  actions: number;
  sessions: number;
  max_age_days: number;
};

// EnrolmentPushPaused is the open oversized-batch circuit. `reason` is the
// underlying serialized-bytes-vs-limit diagnostic; `until` is when the push
// loop retries (RFC3339).
export type EnrolmentPushPaused = {
  reason?: string;
  until: string;
};

// EnrolmentInvite is POST /api/enrolment/invite. The org server mints a
// one-time enrolment token for a teammate who is ALREADY a member of the org;
// `command` is the paste-ready enroll line. The token is shown once and is
// never stored node-side — the org server holds only its argon2id hash.
// minted_this_month / monthly_cap report the caller's per-member allowance.
export type EnrolmentInvite = {
  token: string;
  token_id: string;
  user_email: string;
  expires_at: string;
  org_url: string;
  minted_this_month: number;
  monthly_cap: number;
  command: string;
};

// --- Advisor (suggestions engine, spec §15.7) ---

// AdvisorSuggestion is one row of GET /api/suggestions.
export type AdvisorSuggestion = {
  dedup_key: string;
  detector: string;
  category: "cost" | "latency" | "quality" | "hygiene";
  scope: "session" | "project" | "global";
  scope_id?: string;
  severity: "info" | "advice" | "warning";
  title: string;
  nudge: string;
  savings_usd?: number;
  savings_min?: number;
  confidence: number;
  evidence: {
    numbers?: Record<string, number>;
    items?: { label: string; value: number; unit?: string }[];
    math?: string;
  };
  computed_at: string;
  window_days: number;
  // C3 (P4.4): machine-actionable remediation. kind drives the one
  // renderer in Suggestions.tsx; unknown kinds render nothing.
  action?: { kind: string; target: string; label: string };
};

// AdvisorReport is GET /api/suggestions.
export type AdvisorReport = {
  suggestions: AdvisorSuggestion[] | null;
  total_savings_usd: number;
  total_savings_min: number;
  window_days: number;
  generated_at: string;
  sessions_scanned: number;
};

// AdvisorListResponse is the paginated/filtered GET /api/suggestions shape
// (filters + pagination are handler-side; totals reflect the filtered set
// pre-pagination).
export type AdvisorListResponse = {
  suggestions: AdvisorSuggestion[] | null;
  total_count: number;
  page: number;
  limit: number;
  total_savings_usd: number;
  total_savings_min: number;
  by_category: Record<string, number>;
  by_detector: Record<string, number>;
  window_days: number;
  generated_at: string;
  sessions_scanned: number;
};

// ---------- Process Observability (docs/process-observability.md §13) ----------
// /api/session/<id>/processes (SessionProcessResponse) +
// /api/process/findings (ProcessFindingsResponse). Node-local OS-level
// process capture: the per-session tree + observe-only findings.

// ProcessFinding mirrors store.ProcessFindingRow — an observe-only §14 signal
// derived from the captured envelope (never blocks).
export type ProcessFinding = {
  rule_id: string;
  severity: string; // "info" | "warn" | "high"
  process_key: string;
  session_id: string;
  tool?: string;
  exe_basename?: string;
  target_kind?: string;
  target?: string;
  detail?: string;
  timestamp: string;
  action_id?: number;
  turn_index?: number;
};

// MetricSample is one sparkline point (mirrors processobs.MetricSample): a
// timestamped resource reading. cpu_ms cumulative; ws = working set bytes;
// rb/wb = cumulative disk read/write bytes.
export type MetricSample = {
  t: string;
  cpu_ms: number;
  ws: number;
  rb: number;
  wb: number;
};

// ProcessNode mirrors dashboard.ProcessNode — one process in the tree, with
// children nested. action_id/command carry the §9.2.4 message/action link;
// the metric fields + metric_samples carry the §dashboard-enhancements
// resource snapshot (Windows poll capturer; network absent — needs ETW).
export type ProcessNode = {
  process_key: string;
  pid: number;
  ppid: number;
  exe: string;
  argv_preview?: string;
  cwd?: string;
  attribution_source: string;
  attribution_confidence: string;
  exited: boolean;
  exit_code: number;
  exit_signal?: number;
  duration_ms: number;
  // started_at is the wall-clock instant the process was first observed
  // (RFC3339 UTC); the drawer shows the actual capture time. Empty when
  // unknown.
  started_at?: string;
  // last_seen_at is the last time the capture saw the process alive; a
  // still-"running" process unseen for a while had its exit missed.
  last_seen_at?: string;
  is_boundary?: boolean;
  action_id?: number;
  turn_index?: number;
  command?: string;
  // message_id is the assistant message that issued the spawning command
  // (§9.2.4) — present only on action-correlated processes.
  message_id?: string;
  seccomp_mode?: string;
  capabilities_eff?: string;
  apparmor_label?: string;
  selinux_label?: string;
  container_id?: string;
  // Resource metrics (present only when captured; network absent — needs ETW).
  cpu_ms?: number;
  working_set_bytes?: number;
  peak_rss_bytes?: number;
  read_bytes?: number;
  write_bytes?: number;
  thread_count?: number;
  handle_count?: number;
  metric_samples?: MetricSample[];
  network_count?: number;
  children: ProcessNode[];
};

export type SessionProcessResponse = {
  session_id: string;
  total: number;
  network_total?: number;
  roots: ProcessNode[];
  findings: ProcessFinding[];
  diagnostics: ProcessDiagnostics;
  // Present on a daemon with the process capture budget (plan 9.3): the tree
  // is the most recent window, capped by `limit`. An older daemon returns the
  // whole tree and neither field.
  truncated?: boolean;
  window?: { from?: string; to?: string; limit?: number; returned?: number };
};

// ProcessSummaryService / ProcessSummaryRollup / ProcessSummaryResponse are
// GET /api/session/<id>/processes/summary (process capture budget plan 9.3).
// They live in shared/lib/processCaptureSummary.ts, the model the node System
// tab and the org drawer's System panel share; re-exported here.
export type {
  ProcessSummaryResponse,
  ProcessSummaryRollup,
  ProcessSummaryService,
} from "@shared/lib/processCaptureSummary";

// GET /api/process/capture/estimate (plan 9.3): the data volume the capture
// limits being edited would produce, from replaying recent stored runs.
export type ProcessCaptureEstimate = {
  basis: { days: number; sessions: number; observed_rows: number };
  current: { rows_per_day: number; bytes_per_day: number };
  projected: {
    rows_per_day: number;
    bytes_per_day: number;
    rollup_rows_per_day: number;
    org_rows_per_day: number;
  };
  by_setting: { key: string; rows_per_day: number }[];
};

export type ProcessDiagnostics = {
  process_enabled: boolean;
  process_backend?: string;
  process_network_enabled: boolean;
  process_network_capture_bodies?: string;
  process_network_body_capture: boolean;
  config_writable: boolean;
  restart_required: boolean;
  process_rows: number;
  network_events: number;
  proxy_only_network_events: number;
  reason_codes: string[];
  process_settings_url: string;
  proxy_settings_url: string;
  backfill_settings_url: string;
  restart_settings_url: string;
};

// /api/process/findings — recent cross-session rollup.
export type ProcessFindingsResponse = {
  window_hours: number;
  total: number;
  by_rule: Record<string, number>;
  by_severity: Record<string, number>;
  findings: ProcessFinding[];
};

export type ProcessNetworkBody = {
  id: number;
  process_event_id: number;
  capture_source: string;
  api_turn_id?: number;
  request_id?: string;
  method?: string;
  url?: string;
  host?: string;
  status_code?: number;
  duration_ms?: number;
  request_headers_json?: string;
  response_headers_json?: string;
  request_body?: string;
  request_body_sha256?: string;
  request_body_bytes?: number;
  request_body_truncated?: boolean;
  response_body?: string;
  response_body_sha256?: string;
  response_body_bytes?: number;
  response_body_truncated?: boolean;
  response_content_type?: string;
  body_unavailable_reason?: string;
  created_at: string;
};

export type ProcessNetworkEvent = {
  id: number;
  process_run_id?: number;
  process_key: string;
  timestamp: string;
  session_id?: string;
  project_id?: number;
  tool?: string;
  action_id?: number;
  turn_index?: number;
  target_kind?: string;
  target?: string;
  target_hash?: string;
  severity?: string;
  finding_rule_id?: string;
  details_json?: string;
  has_body: boolean;
  body?: ProcessNetworkBody;
  exe_basename?: string;
  pid?: number;
};

export type SessionNetworkResponse = {
  session_id: string;
  total: number;
  events: ProcessNetworkEvent[];
};

// Session handoff / continue-anywhere (docs/session-handoff.md).
// GET /api/session/<id>/handoff/estimate + POST /api/session/<id>/handoff.
export type HandoffBoundary = {
  index: number;
  role: "user" | "assistant";
  time?: string;
  stable: boolean;
  reason?: string;
  cumulative_share: number;
  preview: string;
  tool_call_count?: number;
};

export type HandoffTarget = {
  tool: string;
  transcript_tier: string;
  inject_lanes: string[];
  // launchable is true when this target can be started in the dashboard's
  // embedded web terminal (a grounded launcher AND the feature enabled on
  // this dashboard process). Drives the "Launch <tool> here" action.
  launchable?: boolean;
  note?: string;
};

// SessionLaunchResponse is the reply from POST /api/session/<id>/launch: the
// opaque session handle the client opens a /ws/launch/<token> websocket with.
export type SessionLaunchResponse = {
  token: string;
  subcommand: string;
  session_id: string;
  // Additive/optional (review finding 8): whether the launched terminal has a
  // browsable directory on this machine, so the dock can enable Files/Git
  // immediately without waiting for a /api/launch/sessions rehydrate. Since the
  // 2026-08-28 ruling this is true for a default-cwd launch too (the panel then
  // serves the terminal's working directory and labels it as such); it is false
  // only when there is nothing local to browse, e.g. an SSH terminal.
  // Absence ≡ false.
  has_project_root?: boolean;
};

// ToolPreflight is the reply from GET /api/terminal/launch/preflight?tool=<name>
// — the pre-launch binary-resolution verdict (tool-binary-resolution arc). It
// tells the New-Terminal dialog, before a launch, whether the daemon can resolve
// the tool's binary and — when it cannot — the grounded install command to fix
// it. `install_command` is the human display string only (the argv never crosses
// the wire; the server owns it at the install endpoint). Verdict is a closed
// vocabulary: "ok" | "ok_off_path" | "shadowed" | "foreign_only" | "not_found".
export type ToolPreflight = {
  tool: string;
  verdict: string;
  bin?: string;
  notes?: string[];
  install_command?: string;
  can_install: boolean;
  /**
   * The honest-zero companion to `install_command` (audit DI-03): the grounded
   * REASON there is no guided install for this tool on this OS. The server
   * fills it ONLY when no install plan exists — never alongside a usable
   * `install_command` — and omits it when empty, so an older daemon simply
   * doesn't send the key. See installGuidanceFor in lib/toolInstall.ts.
   */
  install_note?: string;
  /**
   * Present ("gui") only when the preflight was resolved for a GUI launchable
   * (T2.3, ide-desktop-launch-plan-2026-09-03.md §2). Absent for every
   * terminal-tool preflight, including on an older daemon — the verdict
   * vocabulary and every other field are unchanged either way.
   */
  kind?: "gui";
  // --- Structured facts behind `notes` (all optional; an older daemon omits
  // them). The dialog phrases its own copy from these and does not render
  // `notes`, which stay on the wire for observer adapters / doctor. ---
  /**
   * GUI rows only: whether a launch would deliver the superbased proxy route
   * to the app — the launcher's own wrap verdict, dry-run. Absent = unknown.
   */
  routing_reaches_app?: boolean;
  /** The closed reason when routing_reaches_app is false (guilaunch.WrapReason). */
  routing_reason?: string;
  /** "used" / "missing" when [launch.tools.<tool>].path is set. */
  config_override?: "used" | "missing" | string;
  /** The `#!/usr/bin/env` interpreter the binary needs and nothing provides. */
  missing_interpreter?: string;
  /** The program the install command runs, when it is not installed. */
  install_needs_program?: string;
  /** Host programs the vendor installer needs that are missing ("a|b" = either). Forces can_install false. */
  install_missing_prereqs?: string[];
  /** Plain-language fix for install_missing_prereqs, with this host's package-manager command. */
  install_prereq_remedy?: string;
  /** The launch target (a Windows packaged app) was not probed. */
  install_unverified?: boolean;
  /** Plain-language install-gap sentence from the registry, when no guided install exists. */
  user_install_hint?: string;
  /**
   * The tool's latest guided install from THIS dashboard (node-local
   * tool_installs). Absent when the dashboard never installed it — which is
   * exactly when no Uninstall may be offered.
   */
  dashboard_install?: ToolInstallRecord;
  /**
   * The tool's grounded minimum host runtime checked against the interpreter
   * the installed shim would run on. status "too_old" means the launch would
   * crash at startup; the launcher refuses it with `remedy`. Absent when
   * nothing applies (or on an older daemon).
   */
  launch_runtime?: PreflightRuntime;
  /**
   * The same requirement checked for the guided install, when its channel
   * runs the tool on the host runtime (npm). "too_old" forces can_install
   * false; the install route refuses with `remedy` before installing.
   */
  install_runtime?: PreflightRuntime;
  /**
   * T-685: set when the org's managed hard budget will refuse this launch on
   * a cause that does not depend on the launch's route (Guard not enforcing,
   * no Observer proxy route, or a route that can never be proven). Reason and
   * remedy are server sentences; the launcher still decides.
   */
  budget_launch?: PreflightBudgetLaunch;
  /**
   * T-685: the next step when the tool's proxy route lives in its own config
   * file and that file is not on this machine yet (the launch starts
   * unproxied). A server sentence.
   */
  route_setup?: string;
};

// PreflightBudgetLaunch mirrors dashboard.PreflightBudgetLaunch.
export type PreflightBudgetLaunch = {
  reason: string;
  remedy: string;
};

// PreflightRuntime mirrors dashboard.PreflightRuntime (one minimum-runtime
// check). Only status "too_old" blocks.
export type PreflightRuntime = {
  runtime: string;
  display: string;
  product?: string;
  min: string;
  have?: string;
  path?: string;
  /** "outside_range" is advisory only: above the floor, outside the declared range (never blocks). */
  status: "ok" | "too_old" | "outside_range" | "unknown" | "missing" | string;
  /** The whole fix as plain text, one part per line (CLI / doctor form). */
  remedy?: string;
  /** Short too_old sentence: what the tool needs, what this machine has. */
  summary?: string;
  /** The grounded command that installs a newer runtime on this host. */
  fix_command?: string;
  /** One-line context for fix_command, or the whole advice without one. */
  fix_note?: string;
  /** Where `min` came from: "installed" (the package's own engines) or "registry". */
  floor_from?: "installed" | "registry" | string;
  /** The vendor's whole declared range, for an outside_range status. */
  range?: string;
};

// ToolInstallRecord mirrors dashboard.ToolInstallRecord: one guided install
// the local dashboard ran, and whether/how it can be uninstalled from here.
export type ToolInstallRecord = {
  id: number;
  tool: string;
  /** The registry's closed install-channel vocabulary (npm, brew, script, ...). */
  channel: string;
  /** Package identity the channel installed; absent for a vendor script. */
  package?: string;
  /** The install command as it was shown and run. */
  command: string;
  /** internal/toolinstall lifecycle status. */
  status: string;
  exit_code?: number;
  installed_at: string;
  finished_at?: string;
  resolved_bin?: string;
  can_uninstall: boolean;
  /** Exact uninstall command (display form) when the channel has one. */
  uninstall_command?: string;
  /** Honest copy when the channel has no defined uninstall. */
  uninstall_guidance?: string;
  can_forget: boolean;
  uninstall_started_at?: string;
  uninstalled_at?: string;
  uninstall_exit_code?: number;
  /** Live PTY an in-flight install / uninstall runs in (T-034j). */
  terminal_handle?: string;
  /** Still in flight after the server's wait threshold: the installer may be
   *  sitting at a prompt in its terminal (T-034j). */
  maybe_waiting_for_input?: boolean;
};

// ToolInstallsResponse is GET /api/terminal/installs.
export type ToolInstallsResponse = {
  available: boolean;
  allow_install?: boolean;
  installs: ToolInstallRecord[];
};

// ToolUninstallStarted is POST /api/terminal/uninstall's reply.
export type ToolUninstallStarted = {
  record_id: number;
  handle: string;
  tool: string;
  command: string;
  package?: string;
};

// GUILaunchable mirrors ONE element of GET /api/terminal/sessions'
// `gui_launchables` (ide-desktop-launch-plan-2026-09-03.md §2.4) — an IDE or
// desktop-app row the New-Terminal dialog can install/launch. Only ADVERTISED
// rows are ever sent (Lifecycle.Advertised() && Spec.Launchable()); an older
// daemon omits the key entirely, which the dialog reads as "no GUI apps",
// never as an error.
//
// `adapter` is "" for a HOST row (an editor like vscode/jetbrains-idea that
// has no adapter of its own) — `hosts` then lists the adapters that launch
// AI-tool sessions inside it, and the picker shows that instead of a watched
// pill (a host has no capture of its own to be watched).
export type GUILaunchable = {
  id: string;
  label: string;
  adapter: string;
  surface: "ide" | "desktop";
  allowed: boolean;
  watched: boolean;
  wrap_kind: "none" | "child_env" | "config_write";
  wrap_reason: string;
  project_dir_argv: boolean;
  grounded: boolean;
  note: string;
  hosts: string[];
};

// GUIRun mirrors ONE element of GET /api/terminal/sessions' `gui_runs` — a
// live (or recently-exited) GUI launch this daemon spawned. Read-only
// telemetry; there is no PTY behind it, so it never docks a terminal tab.
export type GUIRun = {
  run_id: string;
  id: string;
  label: string;
  pid: number;
  launched_at: string;
  wrap_applied: boolean;
  wrap_note: string;
  /** Launch-composition advisories (launcher-stub pid caveat, ignored project dir). Absent on an older daemon. */
  notes?: string[];
  exited: boolean;
  exit_code: number;
};

// GUILaunchResponse is the 200 reply from POST /api/terminal/launch when the
// request body carries `kind: "gui"`. Distinct from FreshLaunchResponse
// (NewTerminalDialog.tsx): there is no `token` / no websocket — the dialog
// reports success (pid + wrap outcome) and closes without docking anything.
export type GUILaunchResponse = {
  kind: "gui";
  run_id: string;
  pid: number;
  tool: string;
  label: string;
  wrap_applied: boolean;
  wrap_note: string;
  /** Same verdict as wrap_applied, preflight vocabulary. Absent on an older daemon. */
  routing_reaches_app?: boolean;
  /** Structured cause when routing_reaches_app is false. */
  routing_reason?: string;
  notes?: string[];
};

// LaunchableTool mirrors ONE element of GET /api/terminal/sessions'
// `launchable_tool_info` (Go: internal/intelligence/dashboard.LaunchableTool) —
// a SIBLING of the plain `launchable_tools` string list, never a replacement.
// It annotates a picker entry with the TWO INDEPENDENT allow-lists that decide
// what happens after Start (audit DI-06 / DI-07):
//   allowed — [terminal.launch].allowed_tools, the LAUNCH gate (default empty
//             = deny-all), enforced server-side at spawn time;
//   watched — [observer.watch].enabled_adapters, the CAPTURE gate. A tool can
//             be allowed yet unwatched (it launches and records nothing) or
//             watched yet refused at launch — hence two flags, not one.
// "installed" is deliberately absent: answering it would run the binary
// resolver once per launchable tool on every poll of this VIEW route; the
// per-tool /api/terminal/launch/preflight answers it on demand.
export type LaunchableTool = {
  tool: string;
  allowed: boolean;
  watched: boolean;
};

// TerminalSessionsMeta is the annotation half of GET /api/terminal/sessions the
// New-Terminal dialog reads (the `sessions` array itself is consumed
// elsewhere). `launchable_tool_info` is same-length/same-order as
// `launchable_tools`; an older daemon omits it, which means UNKNOWN — never
// "not allowed".
export type TerminalSessionsMeta = {
  launchable_tools?: string[];
  launchable_tool_info?: LaunchableTool[];
  allowed_project_roots?: string[];
  shell_enabled?: boolean;
  /** [terminal].enabled and [terminal.launch].allow_fresh_agent both on.
   *  Absent (an older daemon): unknown, never read as off. */
  fresh_enabled?: boolean;
  /** True only when the daemon runs inside WSL and so translates a Windows
   *  custom root (C:\...) to its /mnt/c form. Absent (an older daemon) or
   *  false: the dialog does not promise the translation. */
  windows_paths_to_wsl?: boolean;
  /** IDE / desktop-app rows (T2.3). Absent ⇒ no GUI section, never an error. */
  gui_launchables?: GUILaunchable[];
  /** Advertised products the picker cannot start, with the reason (T-494).
   *  Absent on an older daemon (then simply not listed). */
  unlaunchable_tools?: UnlaunchableTool[];
  /** Live/recent GUI runs this daemon spawned. Absent ⇒ nothing to list. */
  gui_runs?: GUIRun[];
};

// ModelSuggestion is one entry in ToolModels.models — either a model the tool
// has actually been launched with before ("history", carrying the observed
// count + last-used timestamp) or a model superbased knows the tool supports
// but has no local usage for ("known"). `count`/`last_used` are present only
// for source "history".
export type ModelSuggestion = {
  model: string;
  count?: number;
  last_used?: string;
  source: "history" | "known" | "free";
};

// ToolModels is the reply from GET /api/terminal/launch/models?tool=<name> —
// the model-picker suggestion list for the New-Terminal dialog (B5). When
// `supported` is false the tool has no concept of a selectable model and
// `models` is empty; the dialog renders no picker in that case. Server order
// is preserved verbatim (history entries first, then known entries).
export type ToolModels = {
  tool: string;
  supported: boolean;
  models: ModelSuggestion[];
  // How Observer carries the tool's models (e.g. OpenCode Zen's free models
  // are passed through unopened), shown under the picker.
  notes?: string[];
};

// SandboxSourceAvail is one entry of SandboxAvailability.sources — whether a
// given workspace source ("live" | "clone-local" | "clone-remote" |
// "worktree") is currently usable for a sandboxed launch, and why not when it
// isn't (e.g. clone-remote reporting available:false because
// allow_remote_clone is unset).
export type SandboxSourceAvail = {
  id: string;
  available: boolean;
  reason?: string;
};

// SandboxToolAvail is one entry of SandboxAvailability.tools, keyed by tool
// name — whether that tool has a grounded SandboxSpec registry row it can be
// launched under a sandbox with (v1 grounds only claude-code; every other
// launchable tool carries an honest reason instead).
export type SandboxToolAvail = {
  available: boolean;
  reason?: string;
  /**
   * Set when a hosted sandbox launch of this tool meets something on its
   * model key under the chosen key custody (the launch's own rule, said
   * before Start): a refusal (severity blocking or absent) or a line that
   * does not block (severity advisory). Absent when there is nothing to
   * say, when no hosted row is listed, or from a daemon that predates it.
   */
  hosted_key?: SandboxKeyNotice;
};

/**
 * SandboxHookNotice is one tool's hook line on a hosted row
 * (dashapi.SandboxHookNotice): gated says guard checks the agent's
 * commands in the box; code is the closed reason, technical the internal
 * detail for "Technical details".
 */
export type SandboxHookNotice = {
  gated: boolean;
  code: string;
  message: string;
  technical?: string;
};

/**
 * SandboxKeyNotice is a refusal a person reads before Start: the closed
 * code, the plain sentence, and the technical detail (config keys and
 * commands, shown only under "Technical details").
 */
export type SandboxKeyNotice = {
  code: string;
  message: string;
  technical?: string;
  /**
   * "blocking" (a refusal the launch would meet) or "advisory" (said before
   * Start, does not block it). Absent from a daemon that predates it, which
   * sent only refusals: absent reads as blocking.
   */
  severity?: "blocking" | "advisory";
  /**
   * The settings place (lib/settingsPlaces PLACES id) where the fix is
   * made; absent from a daemon that predates it, when the dialog links to
   * its own default for the notice.
   */
  place?: string;
  /**
   * The key custody this launch resolved to ("home_relay" or
   * "in_box_api_key"; decision SBXD-1), for "Technical details" and the
   * line's controls. Absent from a daemon before it.
   */
  custody?: string;
  /**
   * Providers whose key, once stored on this machine, keeps the key here:
   * the line's paste field. Set only while credential injection is on.
   */
  keep_home?: { id: string; label: string }[];
  /**
   * The tool's opt-in in-box key sources (decision SBXD-4), present when
   * its registry row grounds one and the key goes in the box.
   */
  tool_keys?: { on: boolean };
  login_seed?: { on: boolean };
};

// SandboxAvailability is the reply from GET /api/terminal/sandbox (B9) — the
// New-Terminal dialog's sandbox probe, mirroring the B5 ToolModels fail-soft
// pattern (always 200, even when the feature is fully off). `verdict` is a
// closed vocabulary: "available" | "unsupported_platform" | "backend_missing"
// | "backend_too_old" | "userns_denied" | "netns_denied" | "tool_unmapped" |
// "disabled_by_config" | "runtime_init_failed" | "workspace_prep_failed" |
// "not_in_build" (a build without terminals.sandbox, D-514) | "probe_timed_out" |
// "probe_failed" (the read route's own answers when the probe does not answer
// in time or stops with an internal error; never a launch verdict). `reason` names the exact
// gap in human terms (which sysctl is denied, which bwrap version was found,
// …) so the dialog's disabled copy can quote it verbatim rather than being
// generic.
export type SandboxAvailability = {
  available: boolean;
  verdict?: string;
  reason?: string;
  backend?: string;
  backend_version?: string;
  home_mode?: string;
  // Live [terminal.sandbox].egress network tier (SR27-SBX-1).
  egress?: string;
  default_on: boolean;
  sources?: SandboxSourceAvail[];
  tools?: Record<string, SandboxToolAvail>;
  // Additive per-backend list (sandbox plan v2 section 9): every registry
  // row with its availability on this host, the selection rule that dropped
  // it, whether it is beta and the computed capture per network tier. An
  // older daemon omits it.
  backends?: SandboxBackendAvail[];
  // What the organization sets for this node's sandbox (lane SBX-P1B): the
  // terminals.isolation floors in force and the applied [terminal.sandbox]
  // pins. Absent when the organization sets nothing, and on an older daemon.
  org?: SandboxOrgSettings;
};

// SandboxOrgSettings is SandboxAvailability.org (dashapi.SandboxOrgSettings).
export type SandboxOrgSettings = {
  floors?: SandboxOrgValue[];
  pins?: SandboxOrgValue[];
  // managed: the keys the organization's managed sandbox policy sets here,
  // with the effective value; managed_refused: the keys it set that this
  // machine did not apply, value = the reason (lane SBX-P2E).
  managed?: SandboxOrgValue[];
  managed_refused?: SandboxOrgValue[];
};

// SandboxOrgValue is one organization-set value, ready to display. A pin's
// key is the [terminal.sandbox] key without its prefix; a floor's key is the
// terminals.isolation wire key.
export type SandboxOrgValue = {
  key: string;
  label: string;
  value: string;
};

// SandboxCloneWhere is a hosted row's clone location facts
// (dashapi.SandboxCloneWhere, decision SBXD-5). Values: auto, box, home.
export type SandboxCloneWhere = {
  /** setting is [terminal.sandbox.hosted].clone_where in force. */
  setting: string;
  /** fixed: the setting is box or home, so a launch cannot choose. */
  fixed: boolean;
  /** choices are the values a launch on this row can take now. */
  choices: string[];
  /** notes say, per value not in choices, why (plain words). */
  notes?: Record<string, string>;
  /** rule is the setting's rule in plain words. */
  rule: string;
};

// SandboxBackendAvail is one row of SandboxAvailability.backends
// (dashapi.SandboxBackendAvail).
export type SandboxBackendAvail = {
  id: string;
  label: string;
  class: string;
  location: string;
  maturity: string;
  phase?: string;
  available: boolean;
  verdict?: string;
  rule?: string;
  reason?: string;
  // enabled: the row is in the enabled backends list ([terminal.sandbox]
  // .backends, after any organization pin; the master switch aside).
  // Optional because an older daemon does not send it.
  enabled?: boolean;
  // first: the row heads the enabled backends list (the person's first
  // choice; Use SandHold puts sandhold there). Absent otherwise.
  first?: boolean;
  // For a row dropped only because it is not enabled (verdict
  // disabled_by_config): whether it would run here once enabled, else the
  // next rule's drop. Empty for every other row.
  when_enabled_available?: boolean;
  when_enabled_verdict?: string;
  when_enabled_reason?: string;
  verification?: string;
  beta: boolean;
  register_ref?: string;
  version?: string;
  egress?: string[];
  capture_by_tier?: Record<string, string>;
  component: string;
  /**
   * The workspace sources this row takes (a hosted row: the live tree
   * uploaded, or the vendor's own deliveries). Absent means every source
   * the machine offers; a launch on the row with another source is refused.
   */
  workspace_sources?: string[];
  /**
   * How each source in workspace_sources reaches the box (a hosted row):
   * "sync" (or a vendor row's "upload_snapshot") uploads a copy of a git repository's files, whose changes come
   * back as a diff; "remote_clone" is a clone made in the box. The dialog
   * labels and checks a source by it, never by the row id.
   */
  source_deliveries?: Record<string, string>;
  /**
   * Why, in plain words and keyed by source, a source the row delivers is
   * not in workspace_sources now (a hosted box-side clone with the
   * remote-clone switch off, on a tier with no route to the git host, or
   * with no git hosts listed).
   */
  workspace_source_notes?: Record<string, string>;
  /**
   * Where the row's "Clone a remote URL" source may clone (decision SBXD-5):
   * a hosted row that can clone in its box or on this machine. Absent on
   * every other row and from a daemon that predates it.
   */
  clone_where?: SandboxCloneWhere;
  /**
   * Per tool name, the refusal a launch of that tool on this row meets
   * before any box is made because the tool cannot reach the box (no
   * template and no install way that can work there). Only refused tools.
   */
  tool_notices?: Record<string, SandboxKeyNotice>;
  /**
   * Per sandbox-launchable tool, whether this machine's guard checks the
   * agent's commands in this row's box on a launch now, with the sentence
   * shown before Start (lane HOOKS, SBXD-6). Where gating does not apply
   * the sentence is the no_hook_gating disclosure's, said here per tool
   * instead of in `disclosures`. A hosted row only; absent from an older
   * daemon.
   */
  hook_notices?: Record<string, SandboxHookNotice>;
  /**
   * What the person is told before Start about the box's own network at
   * the configured tier (a hosted row), the same sentences the consent
   * screen shows. Shown as served.
   */
  network_notes?: string[];
  // hint is the driver's note about a known issue on this host that does
  // not make the row unavailable (sandboxoci's runtime hint table; empty
  // today).
  hint?: string;
  // gateway_mode is the gateway that runs the row's boxes, for a row that
  // has one ("managed_local" or "external"; OpenShell lane O4); absent for
  // every other row and from an older daemon.
  gateway_mode?: string;
  // prerequisite is the driver's plain sentence of what the row needs on
  // this host (the openshell row: the docker group, root-equivalent, or
  // rootless Podman 5, which the probe still refuses). Shown as served.
  prerequisite?: string;
  // version_pins are the version pin values the row's driver serves for
  // the Settings card's pin picker (the openshell row: its tested
  // versions); absent when the row has no pin and from an older daemon.
  version_pins?: string[];
  // disclosures are what the user is told before first use, each with the
  // daemon's own sentence for the row's gateway mode. Shown as served.
  disclosures?: { id: string; text: string }[];
  // tiers are the isolations the row's node offers this machine, weakest
  // first, for a remote node that offers several (SandHold): the New
  // Terminal dialog lets a launch ask for one by its class. Absent for
  // every other row and for a node this machine is not connected to.
  tiers?: SandboxBackendTier[];
};

/** SandboxBackendTier is one isolation a row's node offers (SandboxBackendAvail.tiers). */
export type SandboxBackendTier = {
  tier: string;
  title: string;
  /** Observer's isolation class for the tier; absent when the node's words name no known one. */
  class?: string;
  networks?: string[];
  targets?: string[];
  default?: boolean;
};

// LaunchIsolation is a sandboxed run's isolation evidence on a live
// terminal row (dashapi.LaunchIsolation), the source of the run pill.
export type LaunchIsolation = {
  class: string;
  backend?: string;
  egress_tier?: string;
  capture_level?: string;
  capture_rule?: string;
  verification?: string;
  // The run's capture was lowered after launch (the capture relay saw a
  // refused, rate-limited, dropped or replayed event, missed heartbeats, or
  // hook drift); capture_causes says why, in the closed vocabulary of
  // internal/sandboxrelayd (refused, rate_limited, dropped, replayed,
  // hooks_drifted, heartbeat_missed).
  capture_degraded?: boolean;
  capture_causes?: string[];
  // seccomp is what the syscall filter gave the run (the closed
  // sandboxvocab.SeccompRun vocabulary: observer_default, the strace
  // switch's observer_seize_pidns and observer_seize_yama, engine_default,
  // off, not_applicable, none); absent from an older daemon or a run that
  // recorded none.
  seccomp?: string;
  // node is what the node that ran the box said it made, in its own words
  // (dashapi.BoxWords: a SandHold node's isolation shared, shielded, sealed
  // or vault; network none, limited or open; the target it runs on), or
  // pending while it has not said. Absent for a backend that reports none;
  // class and egress_tier of such a run are the row's floor and the
  // launch's tier, not what the box got.
  node?: { isolation?: string; network?: string; runs_on?: string; pending?: boolean };
  // returns_run is the sandbox run's own id when the run's changes come back
  // only at its end, as a saved diff (a run in a remote box): the terminal's
  // strip says so, offers to finish the run, then shows that diff
  // (components/SandboxRunReturn.tsx).
  returns_run?: string;
};

// SSHProfileInfo is one row of GET /api/terminal/ssh — an operator-authored
// remote system from [[terminal.ssh.profiles]] in the daemon's own config
// (docs/plans/ssh-remote-profiles-plan-2026-08-27.md).
//
// This is an OUTBOUND concept: Observer spawns an `ssh` client to reach the
// machine. It is unrelated to the [remote]/Tailscale feature (and to
// lib/remoteTerminal.ts), which is INBOUND — exposing THIS dashboard to a
// paired device.
//
// Note what is NOT here: no key material and no key PATH. `key_hint` is the
// key file's basename only, so the dashboard never discloses the operator's
// filesystem layout. The client sends `name` back on launch and nothing else;
// every connection parameter is resolved server-side.
export type SSHProfileInfo = {
  name: string;
  label: string;
  target: string;
  jump?: string;
  has_key: boolean;
  key_hint?: string;
};

// SSHProfilesResponse is the reply from GET /api/terminal/ssh. Fail-soft like
// SandboxAvailability: always 200, with enabled:false when the feature is off
// or absent, so the dialog can simply omit the system selector.
export type SSHProfilesResponse = {
  enabled: boolean;
  profiles: SSHProfileInfo[];
};

// InstanceState is the honest lifecycle of one remote instance's port forward.
// "connecting" is visible while a connect is in flight (including from another
// tab); "error" always comes with a reason.
export type InstanceState = "disconnected" | "connecting" | "connected" | "error";

// InstanceInfo is one row of GET /api/instances — a remote developer machine
// running its OWN Observer install, reached by an `ssh -N -L` local port
// forward to that machine's dashboard port.
//
// It is the SAME operator-authored [[terminal.ssh.profiles]] list the SSH
// terminal picker reads (one allow-list, two surfaces), extended with the live
// forward state. `url` is a LOOPBACK address and is present only while the
// forward actually answers, so the UI never links to a dead port.
//
// Note what is NOT here, exactly as with SSHProfileInfo: no key material and no
// key PATH. The client sends a profile NAME in the path and an empty body;
// every connection parameter, including the remote dashboard port, is resolved
// server-side from the daemon's own config.
export type InstanceInfo = {
  name: string;
  label: string;
  target: string;
  dashboard_port: number;
  has_key: boolean;
  key_hint?: string;
  jump?: string;
  state: InstanceState;
  local_port?: number;
  url?: string;
  error?: string;
  // T-425: what the REMOTE daemon reports about itself through a live
  // forward (its own /api/status). Present only while connected and only
  // when the remote answered; an older remote omits remote_host_name.
  remote_version?: string;
  remote_schema_version?: number;
  remote_host_name?: string;
  // remote_probe_error says why the remote build could not be read, naming
  // the machine. Never blocks opening the dashboard.
  remote_probe_error?: string;
};

// InstancesResponse is the reply from GET /api/instances. Fail-soft like
// SSHProfilesResponse: always 200, with enabled:false when the feature is off
// or absent, so the header simply omits the switcher.
export type InstancesResponse = {
  enabled: boolean;
  instances: InstanceInfo[];
};

// InstanceTestResult is the payload of POST /api/instances/{name}/test — the
// bounded, non-interactive connectivity probe (known_hosts + auth) run
// without opening a forward. Mirrors the Go dashboard.InstanceTestResult
// wire shape field-for-field.
export type InstanceTestResult = {
  known_hosts_checked: boolean;
  known_hosts_ok: boolean;
  auth_ok: boolean;
  latency_ms: number;
  stderr?: string;
};

// AttachInfo is one row of GET /api/attach/sessions — a LIVE, non-setup
// daemon-owned terminal run the dashboard can join as a second seat over the
// existing /ws/launch/<token> bridge (docs/plans/session-attach-design-2026-07-19.md
// §4). The list now covers every live daemon-owned run — kind fresh, handoff,
// attach, and resume — not attach-only; non-exited rows; session_id is "" until
// the row correlates to an observer session (a dashboard-launched terminal
// typically takes ~10-30s for the correlation sweep to fill this in). A given
// session_id can now have more than one live row; callers that need a single
// row pick the newest by created_at. Jump-in is offered ONLY for these rows
// (exact liveness — daemon-owned PTY), never inferred from recency.
export type AttachInfo = {
  token: string;
  subcommand: string;
  kind: string;
  tool: string;
  session_id: string;
  run_id: string;
  created_at: string;
  attached: boolean;
  viewers: number;
  writer_holder: string;
  exited: boolean;
  exit_code: number;
  // Additive/optional (review finding 8): whether the attach session has a
  // browsable directory on this machine (an allow-listed project root, else the
  // run's own working directory), so a jumped-in seat enables Files/Git
  // immediately. Absence ≡ false.
  has_project_root?: boolean;
};

export type AttachSessionsResponse = { sessions: AttachInfo[] };

export type HandoffEstimateRow = {
  mode: string;
  tokens: number;
  cost_usd: number;
  note: string;
};

export type HandoffResponse = {
  session_id: string;
  target_tool?: string;
  target_model: string;
  carry_used: string;
  degrade_reason?: string;
  context_warning?: string;
  /** Whether the source adapter implements the un-excerpted (full-body) read
   * the "Full + cache" carry needs — mirrors
   * handoff.EstimateResult.SourceHasFullReader. false for every source
   * except claudecode/codex/kimicode/grok; the modal greys out that option
   * when this is false instead of silently offering an identical-to-full
   * choice. */
  full_cache_available: boolean;
  fork: {
    requested_index?: number;
    resolved_index: number;
    snapped?: boolean;
    reason?: string;
    fork_time?: string;
  };
  estimate: {
    target_model: string;
    fork_share: number;
    rows: HandoffEstimateRow[];
    stay?: {
      next_message_low_usd: number;
      next_message_mid_usd: number;
      next_message_high_usd: number;
      has_band: boolean;
      cache_value_at_risk_usd: number;
      has_cache_value: boolean;
    };
  };
  boundaries?: HandoffBoundary[];
  targets?: HandoffTarget[];
  doc?: string;
  doc_path?: string;
  short_id?: string;
  handoff_id?: number;
  gitignore_hint?: boolean;
  dry_run?: boolean;
};

// ---------- /api/session/<id>/loc + /api/loc/summary ----------
//
// Lines-of-code authorship
// (docs/plans/lines-of-code-tracking-plan-2026-09-07.md §3.2/§3.5). Wire
// shapes mirror internal/intelligence/dashboard/loc.go field for field.
//
// The honesty rules live in the PAYLOAD, not in the UI's head:
//   - `human_capture` is "none" until an editor reports saves. While it is
//     "none" there is NO `ai_share` on the summary payload, and no surface
//     may synthesise one - with nothing measuring the developer's own
//     typing the share is 100% by construction, which is a claim about the
//     developer, not a fact about the agent.
//   - `capture_note` is the server-owned sentence for that state. Render it
//     verbatim; do not re-word it per surface.
//   - `low_confidence_files` / `overwrite_files` travel WITH each bucket so a
//     caveat can sit next to the number instead of in a footnote.

export type LOCStats = {
  added_code: number;
  modified_code: number;
  deleted_code: number;
  added_comment: number;
  deleted_comment: number;
  whitespace: number;
  blank: number;
  unknown: number;
  // code_touched = added_code + modified_code. The headline "lines of code
  // written". Deleted lines are deliberately NOT in it.
  code_touched: number;
  total: number;
};

// LOCAuthoredSplit is the code-vs-comment split of AI-authored lines,
// computed server-side by internal/loc.SplitAuthored (the one derivation:
// code = added + modified code lines, comment = added comment lines, share =
// comment / (code + comment), absent when both are zero). Render it only
// through the shared CodeCommentSplit primitive; never compute a share here.
// It is NOT an AI-vs-human share, so it is honest while human_capture is
// "none".
export type LOCAuthoredSplit =
  import("@shared/primitives/CodeCommentSplit").AuthoredSplit;

export type LOCActor = "ai" | "human" | "system" | "unknown";

export type LOCCategory =
  | "code"
  | "docs"
  | "config"
  | "generated"
  | "vendored"
  | "unknown";

// LOCBucket is one (actor, sidechain, category) cell.
export type LOCBucket = {
  actor: LOCActor | string;
  sidechain: boolean;
  category: LOCCategory | string;
  files: number;
  low_confidence_files: number;
  overwrite_files: number;
  deleted_files: number;
  stats: LOCStats;
};

export type LOCLanguage = {
  language: string;
  category: LOCCategory | string;
  files: number;
  stats: LOCStats;
};

export type LOCHumanCapture = "none" | "vscode";

export type SessionLOCResponse = {
  session_id: string;
  buckets: LOCBucket[];
  languages: LOCLanguage[];
  files: number;
  human_capture: LOCHumanCapture | string;
  capture_note: string;
  classifier_version: number;
  // Pre-summed CODE-only roll-ups; the card never has to know the bucket
  // algebra to render its headline figures.
  ai_main: LOCStats;
  ai_sidechain: LOCStats;
  human: LOCStats;
  system: LOCStats;
  // Non-code buckets, kept separate so a documentation-heavy session reads
  // as documentation-heavy instead of inflating the code number.
  docs: LOCStats;
  config: LOCStats;
  // Code-vs-comment splits of ai_main / ai_sidechain (code files only).
  // ai_split.code_lines === ai_main.code_touched by construction. Optional
  // so a daemon predating the split still type-checks as "no split".
  ai_split?: LOCAuthoredSplit;
  ai_sidechain_split?: LOCAuthoredSplit;
};

// Org-served Cloud Intelligence result cached on this node (GET
// /api/session/<id>/org-intel). The node cache carries only the content the
// org derived — no provider / model / tokens / cost. `enriched` is the
// discriminator: false with a `reason` is the honest empty state.
export type OrgIntelResultRow = {
  session_id: string;
  job_id: string;
  title: string;
  description: string;
  taxonomy_tags: string[];
  suggested_tags: string[];
  limitations: string[];
  // The five narrative lists: what was done, whether the stated plans landed,
  // what issues were found, what failed, what to do next. Optional because
  // they are `omitempty` on the wire - a row the node cached before agent
  // migration 124, or one pulled from a server predating server migration 156,
  // carries none of them and must render as ABSENCE, never as five empty
  // headings. evidence_refs stay off this row on purpose: they are the
  // server's own grounding tokens, not something to show a developer.
  work_done?: string[];
  plans_implemented?: string[];
  issues_found?: string[];
  failures?: string[];
  next_steps?: string[];
  confidence: string;
  schema_version: string;
  fetched_at: string;
};

export type OrgIntelResponse = {
  enriched: boolean;
  reason?: string;
  result?: OrgIntelResultRow;
};

// GET/POST /api/session/<id>/quality — the persisted spec §15.2 session
// quality score (internal/intelligence/dashboard/sessionquality.go). The
// shape is owned by the shared QualityPanel; `scored: false` means never
// scored (render the empty state, never a zero).
export type { SessionQualityLike as SessionQualityResponse } from "@shared/lib/sessionQuality";

export type LOCDay = {
  day: string;
  project_id: number;
  actor: LOCActor | string;
  files: number;
  stats: LOCStats;
};

export type LOCSummaryResponse = {
  days: number;
  buckets: LOCBucket[];
  by_day: LOCDay[];
  human_capture: LOCHumanCapture | string;
  capture_note: string;
  ai_code_touched: number;
  human_code_touched: number;
  // PRESENT ONLY when human_capture !== "none". Absent is not zero - it
  // means "no denominator exists", and no surface may fill it in.
  ai_share?: number;
  classifier_version: number;
  // Code-vs-comment split of every AI code line in the window (main and
  // sidechain). ai_split.code_lines === ai_code_touched by construction.
  ai_split?: LOCAuthoredSplit;
};

// UpdateOrgRefusal names a push the org server most recently REFUSED because
// this node runs below its configured minimum agent version (enterprise update
// management W5). It is the one condition where the node is neither idle nor
// updating and still needs the operator's attention right now: nothing is
// reaching the org at all.
export type UpdateOrgRefusal = {
  message: string;
  min_version?: string;
  your_version?: string;
  at?: string;
};

// UpdateStatusResponse is GET /api/update/status - the ORG-SERVED answer to
// "does this node have an update", as opposed to the click-gated npm probe in
// lib/version.ts which asks the public registry.
//
// `enabled: false` means [update].enabled is off on this node. Every other
// field is then empty, and the surface must say the feature is OFF rather than
// implying the node is up to date.
// ---------- /api/guard/rules + /api/guard/policy (+ /policy/project) ----------
// Guard rule management from the UI
// (docs/plans/guard-rule-management-ui-plan-2026-09-21.md §5/§6 Track B).
// Canonical wire shapes for the Security page's structured rule manager
// (RuleManager.tsx) AND the pre-existing raw-TOML PolicyLayersCard, which
// both read the same two endpoints — defined once here rather than forked
// per component.

// GuardRule is one /api/guard/rules row — the rule's definition (doc) and
// remediation hint (advice). Multi-row IDs (e.g. R-152's write + read rows)
// arrive once per row, and a project-scoped org rule once per project.
// `source`/`enforced`/`project`/`overridable`/`org_locked` are effective-view
// fields (the default; ?catalog=1 is the built-in table): which policy layer
// defined the rule (builtin | user | project | trusted_project | org), whether
// it's per-rule enforced even in observe mode, the org project a
// project-scoped org rule applies to, whether the org marked it overridable,
// and whether the organization locks it on this node (no local disable or
// override, pages/security/orgLock.ts). `org_named` says the organization's
// bundle sets the rule itself; a rule locked but not named runs at its own
// decision (every rule on a managed node is locked).
export type GuardRule = {
  id: string;
  category?: string;
  severity?: string;
  observe?: string;
  enforce?: string;
  doc: string;
  advice?: string;
  source?: string;
  enforced?: boolean;
  project?: string;
  overridable?: boolean;
  org_locked?: boolean;
  org_named?: boolean;
};

export type GuardRulesResponse = { rules: GuardRule[] | null };

// GuardPolicyLayerKind names every row `layer` can carry in
// GuardPolicyView.layers. "trusted_project" (§3) is the NEW daemon-local
// per-project layer the dashboard writes directly — editable like "user",
// unlike the read-only in-repo "project" layer.
export type GuardPolicyLayerKind = "builtin" | "user" | "project" | "trusted_project" | "org" | string;

// GuardPolicyLayer is one /api/guard/policy layers row. `counts_known` is
// false for the org bundle — a signed JSON envelope we don't structurally
// count rather than showing a misleading zero. `content` is present ONLY
// for a row the UI can write back (the trusted_project row carries its
// current file text so the editor can open it without a second round trip;
// the user row's content instead lives in `GuardPolicyView.user.content` for
// historical reasons — both are editable, this is the newer row's shape).
export type GuardPolicyLayer = {
  layer: GuardPolicyLayerKind;
  path: string;
  exists: boolean;
  editable: boolean;
  version?: string;
  content_hash?: string;
  counts_known: boolean;
  rules: number;
  overrides: number;
  // Top-level `disable = [...]` count — only ever non-zero on a
  // trusted_project row (disable is a load-time error on every other
  // layer's file grammar).
  disabled?: number;
  problems?: string[] | null;
  project_root?: string;
  content?: string;
};

export type GuardPolicyUserLayer = {
  path: string;
  exists: boolean;
  content: string;
  writable: boolean;
  backup_exists: boolean;
  backup_path: string;
};

export type GuardPolicyView = {
  layers: GuardPolicyLayer[] | null;
  load_issues: string[] | null;
  user: GuardPolicyUserLayer;
  project_policy_relpath: string;
};

export type GuardPolicyLint = {
  ok: boolean;
  problems: string[] | null;
  rules: number;
  overrides: number;
  disabled?: number;
};

// GuardPolicyLintRequest is POST /api/guard/policy/lint's body. `layer` is
// "user" for the global layer (existing) or "trusted_project" for the new
// per-project layer (§4) — the trusted-project lint mode allows the
// `disable` key and weakening overrides, still checked against the org
// floor.
export type GuardPolicyLintRequest = { content: string; layer: "user" | "trusted_project" };

// GuardPolicyProjectSaveRequest/Response are PUT /api/guard/policy/project
// (§5, NEW) — writes the trusted daemon-local per-project layer. 422 on lint
// problems leaves the file untouched.
export type GuardPolicyProjectSaveRequest = { project_root: string; content: string };

export type GuardPolicyProjectSaveResponse = {
  saved: boolean;
  path?: string;
  backup_path?: string;
  rules?: number;
  overrides?: number;
  disabled?: number;
  restart_required: boolean;
  project_root: string;
};

// GuardPolicyBackupParams is POST /api/guard/policy/backup's QUERY STRING
// (not a JSON body — internal/intelligence/dashboard/guardpolicy.go reads
// r.URL.Query()). Omit both to swap-undo the user layer (existing
// behaviour, unchanged); pass both to swap-undo a trusted-project layer's
// file. Shaped for fetchJSON's `params` argument.
export type GuardPolicyBackupParams = { layer?: "trusted_project"; project_root?: string };

export type UpdateStatusResponse = {
  enabled: boolean;
  version?: string;
  channel?: string;
  state: string;
  reason?: string;
  error_class?: string;
  target_version?: string;
  manifest_version?: number;
  last_manifest_seen_at?: string;
  install_method?: string;
  self_apply: boolean;
  // advice is what to run INSTEAD when this node cannot replace its own
  // binary (an npm/brew/apt-owned install). Never a silent "up to date".
  advice?: string;
  auto_apply: boolean;
  auto_apply_reason?: string;
  window?: string;
  org_refusal?: UpdateOrgRefusal;
};

// UnlaunchableTool mirrors Go dashboard.UnlaunchableTool (T-494): an
// advertised product the New Terminal picker lists as not launchable here.
export type UnlaunchableTool = {
  tool: string;
  kind: "browser" | "hosted" | "desktop" | "cli_no_launcher" | "no_cli";
  host?: string;
  note: string;
};

// ---------------------------------------------------------------------------
// Delivery: commit to PR to merge (D-689). Mirrors internal/dashapi/delivery.go;
// docs/projects-page.md "Delivery". Every rate is `known: false` with an
// `unknown_reason` when there is nothing to divide by or no code host is
// connected: never render its `value` then.

export type DeliveryFacets = {
  checks?: string;
  review?: string;
  conflicts?: string;
  behind?: boolean;
};

export type DeliveryPromptRef = { action_id: number; session_id: string; preview: string };

export type DeliveryLanding = {
  commit_id: number;
  sha: string;
  subject: string;
  committed_at: string;
  reachable: boolean;
  status: string;
  kind?: string;
  confidence?: string;
  rule_id?: string;
  landing_sha?: string;
  pr_id?: number;
  pr_number?: number;
  abandon_reason?: string;
  source?: string;
  landed_at?: string;
  landed_at_source?: string;
  first_pushed_at?: string;
  evaluated_at?: string;
  session_ids: string[];
  owner_session_id?: string;
  prompt?: DeliveryPromptRef;
};

export type DeliveryPR = {
  id: number;
  link_id: number;
  provider: string;
  host: string;
  repo_slug: string;
  number: number;
  title: string;
  url: string;
  state: string;
  readiness?: string;
  bucket: string;
  facets: DeliveryFacets;
  raw_state?: string;
  merge_method?: string;
  created_at?: string;
  merged_at?: string;
  closed_at?: string;
  updated_at?: string;
  fetched_at?: string;
  merge_seconds?: number;
  stale: boolean;
  ai_commits: DeliveryLanding[];
  sessions: string[];
};

export type DeliveryRate = {
  known: boolean;
  value: number;
  num: number;
  den: number;
  caveat?: string;
  unknown_reason?: string;
};

export type DeliveryCount = { known: boolean; value: number; unknown_reason?: string };

export type DeliveryMergeTime = {
  known: boolean;
  p50_seconds: number;
  p75_seconds: number;
  samples: number;
  source?: string;
  caveat?: string;
  unknown_reason?: string;
};

export type DeliveryFunnel = {
  known: boolean;
  edited_prompts: number;
  committed: number;
  pushed: number;
  in_pr: number;
  landed: number;
  caveat?: string;
};

export type DeliverySummary = {
  ai_commits: number;
  by_status: Record<string, number>;
  landed_exact: number;
  landed_patch: number;
  landed_squash: number;
  accepted_work_rate: DeliveryRate;
  landed_share: DeliveryRate;
  pr_merge_rate: DeliveryRate;
  open_mergeable: DeliveryCount;
  blocked_backlog: Record<string, number>;
  blocked_known: boolean;
  time_to_merge: DeliveryMergeTime;
  funnel: DeliveryFunnel;
  fetch_age: string;
  stale_caveat?: string;
};

export type DeliveryMirror = {
  id: number;
  url: string;
  path: string;
  default_branch?: string;
  size_bytes: number;
  status: string;
  last_error?: string;
  last_refresh_at?: string;
  last_check_at?: string;
  created_at?: string;
};

export type DeliveryRemote = {
  name: string;
  url?: string;
  host?: string;
  provider: string;
  repo_slug?: string;
  default_branch?: string;
  fetch_head_at?: string;
  source: string;
  link_id?: number;
  link_status?: string;
  mirror?: DeliveryMirror;
};

export type DeliverySource = {
  kind: string;
  provider?: string;
  auth_mode?: string;
  account_login?: string;
  repo_slug?: string;
  synced_at?: string;
  last_fetch_at?: string;
  mirror_refresh_at?: string;
  evidence_at?: string;
  default_branch?: string;
};

export type DeliverySettings = { mirror_enabled: boolean; schedule_minutes: number; updated_at?: string };

export type ProjectDelivery = {
  project_id: number;
  local_enabled: boolean;
  count_likely: boolean;
  can_check: boolean;
  source: DeliverySource;
  remotes: DeliveryRemote[];
  provider_linked: boolean;
  link_problem?: { link_id: number; status: string; message?: string; last_ok_at?: string; next_run_at?: string };
  mirror_eligible: boolean;
  settings: DeliverySettings;
  summary: DeliverySummary;
  pull_requests: DeliveryPR[];
  not_in_pr: DeliveryLanding[];
  not_in_pr_total: number;
  pending_commits: number;
  truncated?: boolean;
  window_days: number;
};

export type SessionDeliveryRow = {
  commit_id: number;
  sha: string;
  subject: string;
  committed_at: string;
  reachable: boolean;
  owner: boolean;
  evaluated: boolean;
  landing?: DeliveryLanding;
  pr?: DeliveryPR;
};

export type SessionDelivery = {
  session_id: string;
  project_id?: number;
  local_enabled: boolean;
  provider_linked: boolean;
  default_branch?: string;
  last_fetch_at?: string;
  rows: SessionDeliveryRow[];
};

export type DeliveryLink = {
  id: number;
  provider: string;
  host: string;
  auth_mode: string;
  account_login?: string;
  scopes_seen?: string;
  status: string;
  last_ok_at?: string;
  last_error_kind?: string;
  last_error?: string;
  next_run_at?: string;
  failures: number;
  created_at?: string;
  repos: number;
};

export type DeliveryLinksResponse = { service_available: boolean; poll_minutes: number; links: DeliveryLink[] };

export type DeliveryMirrorsResponse = {
  service_available: boolean;
  used_bytes: number;
  cap_bytes: number;
  mirrors: DeliveryMirror[];
};

export type DeliveryCheckResponse = {
  done: boolean;
  error?: string;
  kind?: string;
  result?: {
    checked_at: string;
    reevaluated: boolean;
    repos: {
      remote_name: string;
      repo_slug?: string;
      source: string;
      status: string;
      detail?: string;
      commits_checked: number;
      prs_upserted: number;
    }[];
  };
};
