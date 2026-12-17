// scannerProblems is the Code security page's one rule table for scanner
// problems (redesign plan docs/plans/code-security-page-redesign-plan-
// 2026-11-06.md, sections 3.3, 3.4 and 5, "one message per fact"): which
// reasons mean a scanner is not set up (a setup notice shown ONCE, never a
// failing scan on every project), which mean it is off by choice or not
// available here, and which mean its scans are failing, with the words and
// the one next step for each.
//
// Built from two reads the page already holds: each project's newest run per
// driver (GET /api/security/status `runs`) and the scanners a manual scan
// cannot start (GET /api/security/scan `steps`, ready false). Rows group by
// (scanner, reason), so a missing tool is one row that names how many
// projects it left unchecked, not one pill per project.
//
// An install the organization blocks (code pass 2026-12-14, audit P1-2) is
// not a setup step: the person can neither install the scanner nor turn it
// off on a managed machine, so "Install it or turn it off" was a dead end.
// It reads as unavailable here ("off", no action), and every scanner the
// same block keeps out is ONE row. The block is read from data, never from
// a scanner's name: the blocked reason code a step's free text ends with
// (INSTALL_BLOCKS). A code the table marks machineWide (the organization's
// server offers no scanner mirror at all) also covers a run that only says
// not_installed (osv-scanner's runs carry the bare id), because no scanner
// engine can be installed on that machine.
//
// The reason vocabularies this reads (grounded 2026-11-06, 2026-12-14):
//   - run reasons: internal/secscan/depscan/types.go (the closed EcoResult /
//     run reasons), depscan/rules.go (no_packages, no_ecosystem_scanned,
//     partial_coverage), depdriver.failReason (budget_exceeded,
//     driver_unverified, canceled), opengrep's output_cap (a code scan
//     whose output went over the 32 MiB bound), the built-in scanner's
//     unknown outcomes (internal/secsvc/history.go history_incomplete,
//     cmd/observer/security_phasec.go workflow_unchecked and
//     dockerfile_unchecked);
//   - step reasons (free text): cmd/observer/security_scan_now_*.go
//     ("not selected (<component>)", "Opengrep is not installed",
//     "<engine> is not installed" (either may add ": <why the install is
//     blocked> (<code>)", internal/secengine/install.go and
//     cmd/observer/security_opengrep_install.go codeBlockedWords), "not in
//     this build", "no database in this process"), and the job's "not in
//     this process".
//
// Pure: no fetch, no React (scannerProblems.test.ts runs under node --test).

import { failingRuns, reasonWords, type ScanStep, type SecurityProject } from "./codeSecurity.ts";

/** How a scanner problem reads: its scans fail, it needs setting up, or it
 *  is off (by choice, or not available on this build, platform or managed
 *  machine). Setup and off are both setup facts (`setup` true); only setup
 *  and failing need the person's attention. */
export type ScannerProblemKind = "failing" | "setup" | "off";

/** The page tab a problem's next step opens. */
export type ScannerProblemTab = "scanners" | "projects" | "findings" | "coverage";

export type ScannerProblemAction = { label: string; tab: ScannerProblemTab };

export type ScannerProblem = {
  /** A run's driver id (scalibr, osv, opengrep, ...), a not-ready scan
   *  step's id (code, deps, iac.trivy, ...), or INSTALL_BLOCKED_DRIVER for
   *  the one row of several scanners an organization's block keeps out. */
  driver: string;
  reason: string;
  /** The problem in words, naming the scanner ("osv-scanner is not installed"). */
  words: string;
  /** A setup fact (not set up, or off), never a failing scan. */
  setup: boolean;
  kind: ScannerProblemKind;
  /** Root hashes of the projects it left unchecked; empty for a scanner
   *  that is off or not set up for every project alike. */
  projects: string[];
  action: ScannerProblemAction | null;
  /** The drivers and steps a grouped row stands for (an install block's
   *  row); absent on a row of one scanner. problemCounts counts each. */
  drivers?: string[];
};

// ---- install blocks (the organization keeps a scanner out) ----

/** One reason an install is blocked by the organization: the code the
 *  daemon appends to the reason, the words after "cannot be installed on
 *  this managed machine:", and whether it holds for every scanner engine on
 *  the machine (not only the one the reason names). */
export type InstallBlock = { code: string; words: string; machineWide: boolean };

/** INSTALL_BLOCKS are the organization's install blocks (secengine
 *  BlockManagedNoMirror, BlockSourceNotAllowed, and the cmd layer's
 *  mirror_fetch_failed). Only the missing mirror is machine-wide: with no
 *  scanner mirror at all, no engine can be installed. Exported for the
 *  table test (one case per row). */
export const INSTALL_BLOCKS: readonly InstallBlock[] = [
  { code: "managed_node_uses_org_mirror", words: "your organization provides no scanner mirror", machineWide: true },
  { code: "scanner_source_not_allowed", words: "your organization does not allow downloads from this source", machineWide: false },
  { code: "mirror_fetch_failed", words: "your organization's scanner mirror could not be reached", machineWide: false },
];

/** The driver of the one row several blocked scanners share. */
export const INSTALL_BLOCKED_DRIVER = "install-blocked";

const REASON_CODE = /\(([a-z0-9_]+)\)[\s.]*$/;

/** splitReasonCode separates a free-text reason from the code in brackets
 *  it ends with ("... to turn it on (managed_node_uses_org_mirror)"
 *  -> the words and "managed_node_uses_org_mirror"), so a page shows the
 *  words and keeps the code as small secondary text. A text with no code
 *  comes back whole with code "". */
export function splitReasonCode(text: string | undefined | null): { words: string; code: string } {
  const t = (text ?? "").trim();
  const m = REASON_CODE.exec(t);
  if (!m || !m[1].includes("_")) return { words: t, code: "" };
  return { words: t.slice(0, m.index).trim().replace(/[\s:;,]+$/, ""), code: m[1] };
}

/** installBlockOf is the organization's block a reason states: its code in
 *  brackets at the end, or the bare code itself; null for any other reason. */
export function installBlockOf(reason: string | undefined | null): InstallBlock | null {
  const r = (reason ?? "").trim();
  if (!r) return null;
  const code = INSTALL_BLOCKS.some((b) => b.code === r) ? r : splitReasonCode(r).code;
  return INSTALL_BLOCKS.find((b) => b.code === code) ?? null;
}

/** machineInstallBlock is the machine-wide block a not-ready scan step
 *  states, or null: on that machine no scanner engine can be installed. */
export function machineInstallBlock(steps: readonly ScanStep[]): InstallBlock | null {
  for (const s of steps) {
    if (s.ready) continue;
    const b = installBlockOf(s.reason);
    if (b?.machineWide) return b;
  }
  return null;
}

// ---- the rule table (walked top-down, first match wins) ----

type RuleKind = ScannerProblemKind | "none";

type ReasonRule = {
  /** Exact reason ids. */
  reasons: readonly string[];
  /** A free-text scan step reason the row also covers. */
  pattern?: RegExp;
  /** "none": not a scanner problem (nothing to scan, the person cancelled,
   *  or a coverage gap the Coverage tab shows). */
  kind: RuleKind;
  /** What the scanner is or did, after its name. */
  phrase: string;
  action: ScannerProblemAction | null;
  /** The subject in place of the scanner's name, for a reason only one
   *  check reports ("The commit history check"). */
  who?: string;
  /** The scanner is not installed (the row a machine-wide block turns
   *  into the install-blocked row). */
  notInstalled?: boolean;
  /** The organization blocks the install: the words add the block's own
   *  (INSTALL_BLOCKS), and every such row groups into one. */
  installBlocked?: boolean;
};

const TO_SCANNERS = (label: string): ScannerProblemAction => ({ label, tab: "scanners" });
const TO_PROJECTS: ScannerProblemAction = { label: "See the projects", tab: "projects" };
const TO_COVERAGE: ScannerProblemAction = { label: "See coverage", tab: "coverage" };

const BLOCKED_PATTERN = new RegExp(` is not installed: .*\\((${INSTALL_BLOCKS.map((b) => b.code).join("|")})\\)\\s*$`, "i");

/** INSTALL_BLOCKED_PHRASE is what a blocked scanner is, after its name. */
export const INSTALL_BLOCKED_PHRASE = "cannot be installed on this managed machine";

/** REASON_RULES maps each reason to its kind, words and next step. Exported
 *  for the table test (one case per row). */
export const REASON_RULES: readonly ReasonRule[] = [
  // Off by choice: the component is not selected.
  {
    reasons: ["not_selected", "disabled", "not_enabled"],
    pattern: /^not selected\b/i,
    kind: "off",
    phrase: "is turned off",
    action: TO_SCANNERS("Turn it on"),
  },
  // Not available here: nothing to set up.
  {
    reasons: ["not_compiled", "not_in_build", "not in this build", "not in this process"],
    kind: "off",
    phrase: "is not in this build",
    action: null,
  },
  { reasons: ["unsupported_platform"], kind: "off", phrase: "does not run on this platform", action: null },
  { reasons: ["no database in this process"], kind: "off", phrase: "cannot run from this dashboard", action: null },
  // Not available here: the organization blocks the install, so there is
  // nothing to install and no switch to turn (before not_installed, whose
  // pattern the same free text also matches).
  { reasons: [], pattern: BLOCKED_PATTERN, kind: "off", phrase: INSTALL_BLOCKED_PHRASE, action: null, installBlocked: true },
  // Needs setting up: one step the person takes once.
  {
    reasons: ["not_installed"],
    // "<engine> is not installed", or with the blocked install's reason
    // after a colon ("Opengrep is not installed: your organization ...").
    pattern: / is not installed(:|$)/i,
    kind: "setup",
    phrase: "is not installed",
    action: TO_SCANNERS("Install it or turn it off"),
    notInstalled: true,
  },
  {
    reasons: ["database_missing", "no_database"],
    kind: "setup",
    phrase: "has no vulnerability database yet",
    action: TO_SCANNERS("Get the database"),
  },
  {
    reasons: ["database_not_accepted"],
    kind: "setup",
    phrase: "is waiting for you to accept its database download",
    action: TO_SCANNERS("Review the download"),
  },
  {
    reasons: ["lookup_not_chosen"],
    kind: "setup",
    phrase: "has no package data source chosen",
    action: TO_SCANNERS("Choose a source"),
  },
  {
    reasons: ["remote_not_accepted"],
    kind: "setup",
    phrase: "is waiting for your consent to online checks",
    action: TO_SCANNERS("Review online checks"),
  },
  // Failing: the scan ran or tried to, and the projects were not checked.
  {
    reasons: ["isolation_refused"],
    kind: "failing",
    phrase: "could not start its isolated scan, so nothing was checked",
    action: TO_PROJECTS,
  },
  {
    reasons: ["driver_unverified"],
    kind: "failing",
    phrase: "could not be verified, so it did not run",
    action: TO_SCANNERS("Check the install"),
  },
  {
    reasons: ["self_test_failed", "no_self_test_for_ecosystem"],
    kind: "failing",
    phrase: "failed its self-test, so its results were not used",
    action: TO_COVERAGE,
  },
  {
    reasons: ["remote_unavailable", "remote_lookup_failed"],
    kind: "failing",
    phrase: "could not reach the online package data",
    action: TO_COVERAGE,
  },
  {
    reasons: ["no_ecosystem_scanned"],
    kind: "failing",
    phrase: "found dependency files but could not check any of them",
    action: TO_COVERAGE,
  },
  { reasons: ["budget_exceeded"], kind: "failing", phrase: "ran past its time or output limit", action: TO_PROJECTS },
  { reasons: ["output_cap"], kind: "failing", phrase: "printed more than its output limit, so none of its findings are listed", action: TO_PROJECTS },
  { reasons: ["engine_failed", "match_failed"], kind: "failing", phrase: "failed while scanning", action: TO_PROJECTS },
  // The built-in scanner checked only part of what it was asked to: what
  // was not checked, and why (audit P3-7).
  {
    reasons: ["history_incomplete"],
    who: "The secrets check of the commit history",
    kind: "failing",
    phrase: "read only part of the history in time, so some commits were not checked",
    action: TO_PROJECTS,
  },
  {
    reasons: ["workflow_unchecked"],
    who: "The built-in workflow check",
    kind: "failing",
    phrase: "could not read some changed GitHub workflows in full, so they were not checked",
    action: TO_PROJECTS,
  },
  {
    reasons: ["dockerfile_unchecked"],
    who: "The built-in Dockerfile check",
    kind: "failing",
    phrase: "could not read some changed Dockerfiles in full, so they were not checked",
    action: TO_PROJECTS,
  },
  // Not a scanner problem: nothing to scan, a cancelled run, or a partial
  // run whose gaps the Coverage tab lists file by file.
  { reasons: ["", "no_packages", "canceled", "partial_coverage"], kind: "none", phrase: "", action: null },
];

const BLOCKED_RULE = REASON_RULES.find((r) => r.installBlocked) as ReasonRule;

function ruleFor(reason: string): ReasonRule | undefined {
  const r = reason.trim();
  return REASON_RULES.find((x) => x.reasons.includes(r) || (x.pattern?.test(r) ?? false));
}

/** resolve is a reason's rule and the organization's block behind it: a
 *  reason that names a block, or a not-installed one on a machine whose
 *  block is machine-wide, reads as the install-blocked row. */
function resolve(reason: string, machine: InstallBlock | null): { rule?: ReasonRule; block: InstallBlock | null } {
  const rule = ruleFor(reason);
  if (rule?.installBlocked) return { rule, block: installBlockOf(reason) };
  if (rule?.notInstalled && machine) return { rule: BLOCKED_RULE, block: machine };
  return { rule, block: null };
}

/**
 * failingPhrase is the table's phrase for a reason whose scans fail ("printed more than its output limit, so none of its findings are
 * listed"), "" for a reason the table does not hold as failing. The Projects table's last-scan cell says a failed run in these words,
 * so one reason reads one way on the whole page and never as its id spelled out ("output cap").
 */
export function failingPhrase(reason: string | undefined): string {
  const rule = reason ? ruleFor(reason) : undefined;
  return rule && rule.kind === "failing" ? rule.phrase : "";
}

/** QUIET_WORDS are the "not a problem" reasons a project row still says,
 *  in muted words: a project with no dependency files has nothing to scan
 *  (audit P1-10), which is a fact, not a warning. */
const QUIET_WORDS: Readonly<Record<string, string>> = {
  no_packages: "no dependency files",
  partial_coverage: "some files not read (see Coverage)",
  canceled: "cancelled",
};

/** quietWords is a run reason the table holds as no problem, in the muted
 *  words a project row shows ("no dependency files"); "" for any reason
 *  that is a problem or a setup fact. */
export function quietWords(reason: string | undefined): string {
  const r = (reason ?? "").trim();
  if (!r || ruleFor(r)?.kind !== "none") return "";
  return QUIET_WORDS[r] ?? reasonWords(r);
}

function isSetupKind(k: RuleKind | undefined): k is "setup" | "off" {
  return k === "setup" || k === "off";
}

/** SETUP_REASONS are the reason ids that mean a scanner is not set up (or
 *  is off): a setup notice shown once, never a failing scan. The free-text
 *  scan step forms ("not selected (...)", "X is not installed") are matched
 *  by isSetupReason too. */
export const SETUP_REASONS: readonly string[] = REASON_RULES.filter((r) => isSetupKind(r.kind)).flatMap((r) =>
  r.reasons.filter(Boolean),
);

/** isSetupReason reports whether a run or step reason is a setup fact (the
 *  scanner is not installed, not turned on, has no database, ...), which is
 *  shown once as a notice and never counted as a failing scan. */
export function isSetupReason(reason?: string): boolean {
  if (!reason) return false;
  return isSetupKind(ruleFor(reason)?.kind);
}

// ---- names ----

/** The name a run's driver goes by in a sentence. */
const DRIVER_NAMES: Readonly<Record<string, string>> = {
  native: "The built-in scanner",
  scalibr: "SCALIBR",
  osv: "osv-scanner",
  opengrep: "Opengrep",
  gitleaks: "Gitleaks",
  trivy: "Trivy",
  "trivy-config": "Trivy",
  "trivy-image": "The Trivy image scan",
  kics: "KICS",
  actionlint: "actionlint",
  "sarif-import": "SARIF import",
  custom: "A custom scanner",
};

/** The name a scan step goes by in a sentence (the step's own label otherwise). */
const STEP_NAMES: Readonly<Record<string, string>> = {
  history: "The commit history scan",
  deps: "Dependency scanning",
  code: "Opengrep",
  actionlint: "actionlint",
  "iac.trivy": "Trivy",
  "iac.kics": "KICS",
};

/** The run drivers each scan step stands for: a not-ready step's notice
 *  absorbs those drivers' setup facts, so one fact shows once. */
const STEP_DRIVERS: Readonly<Record<string, readonly string[]>> = {
  deps: ["scalibr", "osv"],
  code: ["opengrep"],
  actionlint: ["actionlint"],
  "iac.trivy": ["trivy", "trivy-config"],
  "iac.kics": ["kics"],
};

/** The scanners another scanner covers: when the covering scan step is
 *  ready (installed and checked), it scans the same files, so the covered
 *  scanner's setup rows (its own step and its runs) are not counted as
 *  needing setup. KICS and Trivy both read infrastructure-as-code files. */
const COVERED_BY: Readonly<Record<string, string>> = {
  kics: "iac.trivy",
  "iac.kics": "iac.trivy",
};

/** The component a run driver or a single-engine scan step runs as (the
 *  catalog id the switches and the coverage families name). The deps step
 *  runs two drivers, so its own not-ready reason names no one component. */
const COMPONENT_OF: Readonly<Record<string, string>> = {
  scalibr: "security.scan.scalibr",
  osv: "security.scan.osv",
  opengrep: "security.scan.opengrep",
  code: "security.scan.opengrep",
  trivy: "security.scan.trivy",
  "trivy-config": "security.scan.trivy",
  "iac.trivy": "security.scan.trivy",
  "trivy-image": "security.scan.image.trivy",
  kics: "security.scan.kics",
  "iac.kics": "security.scan.kics",
  actionlint: "security.scan.actionlint",
};

/** scannerName is a run driver's name in a sentence. */
export function scannerName(driver: string): string {
  return DRIVER_NAMES[driver] ?? driver;
}

function stepName(s: ScanStep): string {
  return STEP_NAMES[s.id] ?? (s.label || s.id);
}

/** joinNames is "A", "A and B", "A, B and C". */
function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

function blockedWords(name: string, block: InstallBlock): string {
  return `${name} ${INSTALL_BLOCKED_PHRASE}: ${block.words}`;
}

// ---- building the rows ----

const KIND_ORDER: Readonly<Record<ScannerProblemKind, number>> = { failing: 0, setup: 1, off: 2 };

/** A row while the list is built: the scanner's name and the block behind
 *  it travel with it until the blocked rows are grouped. */
type Building = ScannerProblem & { name: string; block: InstallBlock | null };

function runProblem(driver: string, outcome: string, reason: string, machine: InstallBlock | null): Omit<Building, "projects"> | null {
  const key = reason || (outcome === "failed" ? "engine_failed" : "");
  const { rule, block } = resolve(key, machine);
  const name = scannerName(driver);
  if (rule) {
    if (rule.kind === "none") return null;
    const words = block ? blockedWords(name, block) : `${rule.who ?? name} ${rule.phrase}`;
    return { driver, reason: key, words, setup: isSetupKind(rule.kind), kind: rule.kind, action: rule.action, name, block };
  }
  // A reason no row knows: a failing scan, in the reason's own words.
  const what = outcome === "failed" ? "failed" : "did not scan";
  return { driver, reason: key, words: `${name} ${what}: ${reasonWords(key)}`, setup: false, kind: "failing", action: TO_PROJECTS, name, block: null };
}

function stepProblem(s: ScanStep, machine: InstallBlock | null): Omit<Building, "projects"> {
  const reason = (s.reason ?? "").trim();
  const { rule, block } = resolve(reason, machine);
  const name = stepName(s);
  // Every not-ready step is a setup fact: it never ran, so nothing failed.
  if (rule && isSetupKind(rule.kind)) {
    const words = block ? blockedWords(name, block) : `${rule.who ?? name} ${rule.phrase}`;
    return { driver: s.id, reason, words, setup: true, kind: rule.kind, action: rule.action, name, block };
  }
  return {
    driver: s.id,
    reason,
    words: reason ? `${name} cannot run: ${reason}` : `${name} cannot run here`,
    setup: true,
    kind: "setup",
    action: TO_SCANNERS("Open Scanners"),
    name,
    block: null,
  };
}

/** groupBlocked folds every row one install block keeps out into ONE row
 *  per block ("osv-scanner, Opengrep, Trivy and KICS cannot be installed on
 *  this managed machine: your organization provides no scanner mirror"),
 *  in the order the rows were met. */
function groupBlocked(rows: readonly Building[]): ScannerProblem[] {
  const out: ScannerProblem[] = [];
  const groups = new Map<string, { block: InstallBlock; names: string[]; drivers: string[]; projects: string[]; at: number }>();
  for (const r of rows) {
    if (!r.block) {
      out.push({ driver: r.driver, reason: r.reason, words: r.words, setup: r.setup, kind: r.kind, projects: r.projects, action: r.action });
      continue;
    }
    let g = groups.get(r.block.code);
    if (!g) {
      g = { block: r.block, names: [], drivers: [], projects: [], at: out.length };
      groups.set(r.block.code, g);
      out.push({ driver: "", reason: "", words: "", setup: true, kind: "off", projects: [], action: null });
    }
    if (!g.names.includes(r.name)) g.names.push(r.name);
    if (!g.drivers.includes(r.driver)) g.drivers.push(r.driver);
    for (const h of r.projects) if (!g.projects.includes(h)) g.projects.push(h);
  }
  for (const g of groups.values()) {
    out[g.at] = {
      driver: g.drivers.length === 1 ? g.drivers[0] : INSTALL_BLOCKED_DRIVER,
      reason: g.block.code,
      words: blockedWords(joinNames(g.names), g.block),
      setup: true,
      kind: "off",
      projects: g.projects,
      action: null,
      drivers: g.drivers,
    };
  }
  return out;
}

/**
 * scannerProblems lists every scanner problem once, grouped by (scanner,
 * reason): one row per driver and reason across the projects' newest runs,
 * plus one row per scan step that cannot start. A not-ready step's row takes
 * in its drivers' setup rows (with their projects), so "Opengrep is not
 * installed" never shows twice, and every scanner the organization's
 * install block keeps out is one quiet "off" row. Failing rows come first,
 * then setup, then off; within a kind, the most projects first.
 */
export function scannerProblems(projects: SecurityProject[], steps: ScanStep[]): ScannerProblem[] {
  const machine = machineInstallBlock(steps);
  const rows = new Map<string, Building>();
  for (const p of projects) {
    for (const r of failingRuns(p.runs ?? [])) {
      const base = runProblem(r.driver, r.outcome, r.reason ?? "", machine);
      if (!base) continue;
      const k = `run|${base.driver}|${base.reason}`;
      const row = rows.get(k) ?? { ...base, projects: [] };
      if (!row.projects.includes(p.project_root_hash)) row.projects.push(p.project_root_hash);
      rows.set(k, row);
    }
  }
  for (const s of steps) {
    if (s.ready) continue;
    const row: Building = { ...stepProblem(s, machine), projects: [] };
    const drivers = STEP_DRIVERS[s.id] ?? [];
    for (const [k, r] of rows) {
      if (!k.startsWith("run|") || !r.setup || !drivers.includes(r.driver)) continue;
      for (const h of r.projects) if (!row.projects.includes(h)) row.projects.push(h);
      rows.delete(k);
    }
    rows.set(`step|${s.id}`, row);
  }
  const ready = new Set(steps.filter((s) => s.ready).map((s) => s.id));
  for (const [k, r] of rows) {
    const cover = COVERED_BY[r.driver];
    if (r.setup && cover && ready.has(cover)) rows.delete(k);
  }
  return groupBlocked([...rows.values()]).sort(
    (a, b) =>
      KIND_ORDER[a.kind] - KIND_ORDER[b.kind] ||
      b.projects.length - a.projects.length ||
      a.words.localeCompare(b.words),
  );
}

/** problemCounts counts the distinct scanners per kind (a scanner with two
 *  failing reasons counts once, a grouped row counts each scanner in it):
 *  what the posture line and the Overview tile say. */
export function problemCounts(problems: readonly ScannerProblem[]): { failing: number; setup: number; off: number; attention: number } {
  const by: Record<ScannerProblemKind, Set<string>> = { failing: new Set(), setup: new Set(), off: new Set() };
  for (const p of problems) for (const d of p.drivers ?? [p.driver]) by[p.kind].add(d);
  const attention = new Set([...by.failing, ...by.setup]);
  return { failing: by.failing.size, setup: by.setup.size, off: by.off.size, attention: attention.size };
}

// ---- availability per component (what the switches and coverage show) ----

/** Whether a scanner can run here: not installed (the person can install
 *  it), or its install is blocked by the organization (nothing to do). */
export type AvailabilityState = "not_installed" | "install_blocked";

/** One scanner component's availability: its state, the short words a
 *  pill shows, and why in a sentence (for a title). */
export type Availability = { state: AvailabilityState; words: string; why: string };

const AVAILABILITY_WORDS: Readonly<Record<AvailabilityState, string>> = {
  not_installed: "not installed",
  install_blocked: "install blocked by your organization",
};

/**
 * componentAvailability is, per scanner component (security.scan.*), what
 * keeps it from running here, read from the same two reads as
 * scannerProblems: a not-ready step's reason for the component its engine
 * runs as, and each project's newest not_installed run. A component that
 * neither read marks is absent from the map (it may well run). Steps come
 * first: their reason states the block in words.
 */
export function componentAvailability(projects: readonly SecurityProject[], steps: readonly ScanStep[]): Map<string, Availability> {
  const machine = machineInstallBlock(steps);
  const out = new Map<string, Availability>();
  const note = (id: string, reason: string) => {
    const component = COMPONENT_OF[id];
    if (!component || out.has(component)) return;
    const { rule, block } = resolve(reason, machine);
    if (!rule || !(rule.notInstalled || rule.installBlocked)) return;
    const state: AvailabilityState = block ? "install_blocked" : "not_installed";
    const why = block ? `${INSTALL_BLOCKED_PHRASE}: ${block.words}` : "is not installed";
    out.set(component, { state, words: AVAILABILITY_WORDS[state], why });
  };
  for (const s of steps) if (!s.ready) note(s.id, (s.reason ?? "").trim());
  for (const p of projects) for (const r of failingRuns(p.runs ?? [])) note(r.driver, r.reason ?? "");
  return out;
}

/** stepUnavailable reports a not-ready scan step the person cannot set up
 *  from the dashboard: its install is blocked by the organization, or the
 *  scanner is not in this build or platform (rule kind off with no next
 *  step). The Scan dialog collapses these into one line. */
export function stepUnavailable(s: ScanStep, steps: readonly ScanStep[]): boolean {
  if (s.ready) return false;
  const { rule, block } = resolve((s.reason ?? "").trim(), machineInstallBlock(steps));
  if (block) return true;
  return rule?.kind === "off" && rule.action === null;
}

/** unavailableStepWhy is a step's reason in words for the Scan dialog's
 *  "why?": the organization's block ("Opengrep cannot be installed on this
 *  managed machine: your organization provides no scanner mirror"), else
 *  the reason with its code left out. */
export function unavailableStepWhy(s: ScanStep, steps: readonly ScanStep[]): string {
  const p = stepProblem(s, machineInstallBlock(steps));
  return p.block ? p.words : splitReasonCode(p.words).words;
}

/** unavailableStepFix is the way forward for a step the Scan dialog cannot
 *  offer: the organization's block (its place and request) or the Scanners
 *  step that sets it up; null when nothing on this machine can (not in this
 *  build, another platform). */
export function unavailableStepFix(s: ScanStep, steps: readonly ScanStep[]): { block: InstallBlock | null; action: ScannerProblemAction | null } | null {
  const p = stepProblem(s, machineInstallBlock(steps));
  if (!p.block && !p.action) return null;
  return { block: p.block ?? null, action: p.action ?? null };
}

// ---- the coverage families' state, as it runs ----

/** What a family's switch state means once each of its components' facts
 *  is known: the words after the state, the tone, and the components that
 *  cannot run (one line each). */
export type FamilyRunState = { words: string; tone: "success" | "warn" | "neutral"; detail: string[] };

type FamilyFacts = { total: number; blocked: number; missing: number; waiting: number };

/** FAMILY_RUN_RULES read an "on" family by what runs, top-down (audit P1-7:
 *  "on" means it runs). Exported for the table test (one case per row). */
export const FAMILY_RUN_RULES: readonly { id: string; when: (f: FamilyFacts) => boolean; words: string; tone: FamilyRunState["tone"] }[] = [
  { id: "all_blocked", when: (f) => f.total > 0 && f.blocked === f.total, words: "on · install blocked by your organization", tone: "neutral" },
  { id: "none_installed", when: (f) => f.total > 0 && f.blocked + f.missing === f.total, words: "on · not installed", tone: "warn" },
  { id: "waiting", when: (f) => f.waiting > 0, words: "on · waiting for your accept", tone: "warn" },
  { id: "runs", when: () => true, words: "on", tone: "success" },
];

/**
 * familyRunState is an "on" family's real state: blocked, not installed,
 * waiting for the person's accept, or running (each component that cannot
 * run is named in detail, "Dependency scan (osv-scanner): install blocked
 * by your organization"). null for a family that is not on: its switch
 * state already says what is true.
 */
export function familyRunState(
  family: { state: string; components: readonly string[] },
  availability: ReadonlyMap<string, Availability>,
  waiting: ReadonlySet<string>,
  nameOf: (component: string) => string = (c) => c,
): FamilyRunState | null {
  if (family.state !== "on") return null;
  const facts: FamilyFacts = { total: family.components.length, blocked: 0, missing: 0, waiting: 0 };
  const detail: string[] = [];
  for (const c of family.components) {
    const a = availability.get(c);
    if (a?.state === "install_blocked") facts.blocked++;
    else if (a?.state === "not_installed") facts.missing++;
    else if (waiting.has(c)) facts.waiting++;
    if (a) detail.push(`${nameOf(c)}: ${a.words}`);
    else if (waiting.has(c)) detail.push(`${nameOf(c)}: waiting for your accept`);
  }
  const rule = FAMILY_RUN_RULES.find((r) => r.when(facts)) as (typeof FAMILY_RUN_RULES)[number];
  // A family whose every component says the same needs no line per
  // component: the words already say it.
  const kinds = new Set(family.components.map((c) => availability.get(c)?.state ?? (waiting.has(c) ? "waiting" : "runs")));
  return { words: rule.words, tone: rule.tone, detail: kinds.size === 1 ? [] : detail };
}

// ---- the switch rows' state pills, in plain words (audit P2-6, P3-8) ----

/** A state pill of a switch row (lib/securityComponents RowPill's shape). */
export type SwitchPill = { text: string; tone: "success" | "neutral" | "warn" | "danger" | "accent" };

/** The pill a known availability puts first on a switch row. */
const AVAILABILITY_PILL: Readonly<Record<AvailabilityState, SwitchPill>> = {
  not_installed: { text: "Not installed", tone: "warn" },
  install_blocked: { text: "Install blocked by your organization", tone: "neutral" },
};

/** What a beta driver's platform word means on this machine. */
const BETA_PLATFORM: Readonly<Record<string, string>> = {
  untested: "Beta, not tested on this platform",
  supported: "Beta",
  unsupported: "Beta, not supported on this platform",
  // The IaC engines (Trivy, KICS) say what is still untested here.
  not_self_checked: "Beta, its self-check has not passed on this machine yet",
  untested_version: "Beta, this version has not been through Observer's test runs",
  unverified: "Beta, the program is not a release Observer verified",
};

/** The platform marks of a driver that is not beta, in words. */
const PLATFORM_WORDS: Readonly<Record<string, string>> = {
  supported: "Tested on this platform",
  self_checked: "Self-check passed on this machine",
  unsupported: "Not supported on this platform",
  untested: "Not tested on this platform",
};

/** platformMark is a driver row's platform mark in words (the scanners
 *  card's "This platform" column): what is untested for a beta driver,
 *  else what was checked. */
export function platformMark(platform: string, beta: boolean): SwitchPill {
  const p = platform.toLowerCase();
  if (beta) return { text: BETA_PLATFORM[p] ?? `Beta, ${p.replace(/_/g, " ")}`, tone: "warn" };
  if (p === "unsupported") return { text: PLATFORM_WORDS[p], tone: "neutral" };
  return { text: PLATFORM_WORDS[p] ?? p.replace(/_/g, " "), tone: "success" };
}

/** What a driver's newest run says about itself, in words. */
const RUN_LABEL: Readonly<Record<string, SwitchPill>> = {
  "isolated only": { text: "Runs only in an isolated sandbox", tone: "neutral" },
  "not isolated": { text: "Last run was not isolated", tone: "warn" },
  "untested engine version": { text: "Last run used an untested engine version", tone: "warn" },
};

/** runLabelWords is a run label ("isolated only") in words, the label
 *  itself when unknown. */
export function runLabelWords(label: string): string {
  return RUN_LABEL[label.toLowerCase()]?.text ?? label;
}

/** PILL_REWRITES turn the switch rows' pills into plain words, top-down:
 *  "In this build" says nothing a person can use (availability, when the
 *  page knows it, takes its place), "Beta on untested" and "Last run:
 *  isolated only" are read as what they mean. Any other pill stays. */
const PILL_REWRITES: readonly { match: RegExp; to: (m: RegExpExecArray, p: SwitchPill) => SwitchPill | null }[] = [
  { match: /^In this build$/i, to: () => null },
  { match: /^Beta on (.+)$/i, to: (m, p) => (BETA_PLATFORM[m[1].toLowerCase()] ? { text: BETA_PLATFORM[m[1].toLowerCase()], tone: "warn" } : p) },
  { match: /^Last run: (.+)$/i, to: (m, p) => RUN_LABEL[m[1].toLowerCase()] ?? p },
];

/** switchPills is a switch row's pills as the person reads them: the
 *  scanner's availability first when known ("Install blocked by your
 *  organization", "Not installed"), then the row's own pills rewritten by
 *  PILL_REWRITES. */
export function switchPills(pills: readonly SwitchPill[], availability?: Availability): SwitchPill[] {
  const out: SwitchPill[] = availability ? [AVAILABILITY_PILL[availability.state]] : [];
  for (const p of pills) {
    let next: SwitchPill | null = p;
    for (const r of PILL_REWRITES) {
      const m = r.match.exec(p.text);
      if (m) {
        next = r.to(m, p);
        break;
      }
    }
    const pill = next;
    if (pill && !out.some((o) => o.text === pill.text)) out.push(pill);
  }
  return out;
}

/** unavailableStepsLine is the Scan dialog's one line for the scanners that
 *  cannot run here (audit P3-10): how many, and "on this managed machine"
 *  when the organization's block is what keeps them out. */
export function unavailableStepsLine(n: number, steps: readonly ScanStep[]): string {
  const where = machineInstallBlock(steps) ? "on this managed machine" : "on this machine";
  return `${n} ${n === 1 ? "scanner is" : "scanners are"} not available ${where}`;
}

/** codeWords is a bare reason code in words, with the code kept for small
 *  secondary text: an organization block reads as the block ("your
 *  organization provides no scanner mirror"), any other code as its words. */
export function codeWords(code: string): { words: string; code: string } {
  const c = code.trim();
  return { words: installBlockOf(c)?.words ?? c.replace(/_/g, " "), code: c };
}
