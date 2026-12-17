// securityUpgrade is the finding drawer's "Try this upgrade" model (security
// gap closure plan section 3 S7, and S6 for a package pulled in by others):
// the shapes of GET /api/security/upgrade/plan, POST
// /api/security/upgrade/lookup and /api/security/upgrade/trial, the run
// body, the words of a step and the tone of a result. A trial runs the project's own install, build and test
// steps before and after the version change, in a sandbox copy of the
// committed work, with no agent; it never says "safe". Pure: no fetch, no
// React.

import type { Tone } from "../../../shared/lib/tone.ts";

export const UPGRADE_PLAN_PATH = "/api/security/upgrade/plan";
export const UPGRADE_RUN_PATH = "/api/security/upgrade/run";
export const UPGRADE_LOOKUP_PATH = "/api/security/upgrade/lookup";
export const UPGRADE_TRIAL_PATH = "/api/security/upgrade/trial";
export const UPGRADE_TRIALS_PATH = "/api/security/upgrade/trials";
export const UPGRADE_RESULT_PATH = "/api/security/upgrade/result";
export const UPGRADE_RESULT_BRANCH_PATH = "/api/security/upgrade/result/branch";
export const UPGRADE_RESULT_APPLY_PATH = "/api/security/upgrade/result/apply";
export const UPGRADE_RESULT_FORGET_PATH = "/api/security/upgrade/result/forget";
export const UPGRADE_RESULT_PR_PATH = "/api/security/upgrade/result/pull-request";

export type UpgradeFinding = {
  ecosystem: string;
  name: string;
  version: string;
  suggested: string;
  /** Why this version: which other findings of the package it clears. */
  suggested_words?: string;
  /** The smaller version that fixes this finding only, when there is one. */
  this_only?: string;
  relationship?: string;
  rel_path?: string;
};

export type UpgradeStep = { phase: string; kind: string; command: string; editable: boolean };

export type UpgradePlanBody = {
  manager: string;
  tool: string;
  subdir: string;
  hosts: string[];
  install: string;
  build: string;
  test: string;
  apply: string;
  commit_message: string;
  /** The chosen choice, for a package pulled in by others. */
  choice?: string;
};

export type UpgradePkg = { name: string; version: string };

/** One answer of a lookup: what to do about one direct package. */
export type UpgradeAnswer = {
  direct: UpgradePkg;
  kind: "upgrade" | "refresh" | "none" | "unknown" | string;
  to?: string;
  brings?: string;
  words: string;
};

export type UpgradeLookup = { answers: UpgradeAnswer[] | null; note?: string };

/** One thing a person may try for a package pulled in by others. */
export type UpgradeChoice = {
  id: string;
  kind: "direct" | "refresh" | "override" | string;
  label: string;
  note?: string;
  apply: string;
  package: string;
  from: string;
  to: string;
};

/** The plan's part for a package pulled in by others. */
export type UpgradeIndirect = {
  /** From a direct package down to the finding's package. */
  chains: UpgradePkg[][];
  capped?: boolean;
  direct: UpgradePkg[];
  needs_lookup: boolean;
  lookup?: UpgradeLookup;
  lookup_ready: boolean;
  lookup_not_ready?: string;
  /** The secupgrade.NotReady* code of lookup_not_ready (lib/codeSecurityFixes "upgrade:"). */
  lookup_not_ready_code?: string;
  choices: UpgradeChoice[];
  choice?: string;
  notice: string;
};

export type UpgradeLockCheck = { file: string; holds: boolean; known: boolean; words: string };

/** GET /api/security/upgrade/plan. */
export type UpgradeTrialPlan = {
  offered: boolean;
  /** Why it is not offered, one plain sentence. */
  reason?: string;
  plan: UpgradePlanBody;
  steps: UpgradeStep[];
  /** The registry hosts the run may reach (after the machine's list). */
  hosts: string[];
  ready: boolean;
  not_ready?: string;
  /** The secupgrade.NotReady* code of not_ready (lib/codeSecurityFixes "upgrade:"); none for a reason the dialog itself resolves. */
  not_ready_code?: string;
  head?: string;
  /** The working folder has changes that are not committed (not copied). */
  uncommitted: boolean;
  notice: string;
  confirm_token: string;
  finding_id: string;
  finding: UpgradeFinding;
  project_root: string;
  words: Record<string, string>;
  /** Set for a package pulled in by others. */
  indirect?: UpgradeIndirect;
  /** The versions to pick from; none when there is only the suggested one. */
  versions?: UpgradeVersionChoice[];
  /** The version choice this plan holds ("" or unset: the suggested one). */
  version_choice?: string;
};

/** One version to try for a package the project lists itself. */
export type UpgradeVersionChoice = { id: string; version: string; words: string };

/** The choice that plans the smaller version (secupgrade.ChoiceThisOnly). */
export const UPGRADE_CHOICE_THIS_ONLY = "this_only";

export type UpgradeTrialStep = {
  phase: string;
  kind: string;
  ran: boolean;
  exit_code: number;
  timed_out?: boolean;
  rerun?: boolean;
  rerun_passed?: boolean;
  command: string;
  seconds: number;
  output: string;
  truncated?: boolean;
};

export type UpgradeVerdict = {
  code: string;
  words: string;
  reason: string;
  rerun?: boolean;
  failed_phase?: string;
  failed_kind?: string;
};

/** What the upgrade brings in: the lock file's new package versions,
 *  checked against the local advisory database. */
export type UpgradeBringsIn = {
  file: string;
  known: boolean;
  added?: UpgradePkg[];
  changed?: UpgradePkg[];
  capped?: boolean;
  checked: boolean;
  not_checked?: string;
  vulnerable?: (UpgradePkg & { advisories: string[] })[];
  words: string;
};

/** GET /api/security/upgrade/trial and the run's answer. */
export type UpgradeTrial = {
  id: string;
  finding_id: string;
  project_root: string;
  finding: UpgradeFinding;
  hosts: string[];
  state: "running" | "done" | string;
  started_at: string;
  finished_at?: string;
  steps: UpgradeTrialStep[];
  verdict: UpgradeVerdict;
  branch?: string;
  return_note?: string;
  diff?: string;
  diff_truncated?: boolean;
  /** What was tried, for a package pulled in by others. */
  choice?: UpgradeChoice;
  /** Whether the commit that came back still holds the vulnerable version. */
  lock_check?: UpgradeLockCheck;
  /** What the upgrade brings in, from the returned lock file. */
  brings_in?: UpgradeBringsIn;
  branches_made?: string[];
  applied_at?: string;
  ref_deleted?: boolean;
};

/** GET /api/security/upgrade/result: what can be done with a finished
 *  trial, each with why not. */
export type UpgradeResultState = {
  trial_id: string;
  project_root: string;
  ref?: string;
  ref_state: "present" | "removed" | "moved" | "none" | string;
  default_branch: string;
  branches: string[];
  github_remote?: string;
  identity?: string;
  ref_words?: string;
  can_branch: boolean;
  branch_why?: string;
  branch_code?: string;
  can_apply: boolean;
  apply_why?: string;
  apply_code?: string;
  can_pull_request: boolean;
  pull_request_why?: string;
  pull_request_code?: string;
  /** The remote a branch is pushed to by hand when no GitHub remote is there. */
  push_remote?: string;
  can_forget: boolean;
  forget_why?: string;
  applied_note?: string;
  confirm_token: string;
  finding_id: string;
  project_root_hash?: string;
  finding_status?: string;
  finding_words?: string;
  package_open: number;
  package_words?: string;
  can_fix: boolean;
};

/** What one result action did. */
export type UpgradeResultDone = {
  words: string;
  branch?: string;
  commit?: string;
  applied?: boolean;
  deleted?: string[];
};

/** The pull request's terminal. */
export type UpgradeResultPR = { handle: string; label: string; words: string };

/** upgradeResultPath is a finished trial's result state URL. */
export function upgradeResultPath(id: string): string {
  return `${UPGRADE_RESULT_PATH}?id=${encodeURIComponent(id)}`;
}

/** UPGRADE_RESULT_FIX_CODES are the why-not codes whose fix is outside the
 *  dialog (secupgrade.ResultFixReasons): each has a "result:" row in the
 *  one fix table (lib/codeSecurityFixes). */
export const UPGRADE_RESULT_FIX_CODES: readonly string[] = ["no_git_identity", "folder_has_changes", "no_remote", "no_github_remote", "no_gh"];

/** upgradeResultFixes are the fix-table codes the state shows now, each once,
 *  so the dialog offers "Check again" after the person fixes one. */
export function upgradeResultFixes(st: Pick<UpgradeResultState, "branch_code" | "apply_code" | "pull_request_code">): string[] {
  const out: string[] = [];
  for (const c of [st.branch_code, st.apply_code, st.pull_request_code]) {
    if (c && UPGRADE_RESULT_FIX_CODES.includes(c) && !out.includes(c)) out.push(c);
  }
  return out;
}

/** upgradePushSubject is what the push command names, "origin upgrade/ejs-3.1.10",
 *  or "" when no branch was made yet (there is nothing to push). */
export function upgradePushSubject(st: Pick<UpgradeResultState, "push_remote">, branch: string): string {
  if (!st.push_remote || !branch) return "";
  return `${st.push_remote} ${branch}`;
}

/** upgradeFindingCleared is whether the last scan no longer finds it. */
export function upgradeFindingCleared(status: string | undefined): boolean {
  return status === "not_reproduced" || status === "fixed_verified";
}

/** upgradeRunBody is POST /api/security/upgrade/run's body. */
export function upgradeRunBody(
  findingId: string,
  cmds: { install: string; build: string; test: string },
  agree: boolean,
  choice = "",
) {
  return { finding: findingId, install: cmds.install, build: cmds.build, test: cmds.test, agree, choice };
}

/** upgradePlannedChoice is the choice a plan holds, as the run sends it. */
export function upgradePlannedChoice(p: Pick<UpgradeTrialPlan, "indirect" | "version_choice">): string {
  return (p.indirect ? p.indirect.choice : p.version_choice) ?? "";
}

/** upgradePlanSettled is whether the plan on screen is the one for what the
 *  person picked: while a new pick is being planned, Run waits. */
export function upgradePlanSettled(p: Pick<UpgradeTrialPlan, "indirect" | "version_choice">, picked: string): boolean {
  return upgradePlannedChoice(p) === picked || (picked === "" && !!p.indirect);
}

/** upgradeSmaller is the smaller version a failed trial offers instead, or "". */
export function upgradeSmaller(t: Pick<UpgradeTrial, "finding" | "choice" | "state" | "verdict">): string {
  const v = t.finding.this_only ?? "";
  return v !== "" && v !== t.finding.suggested && !t.choice && upgradeCanFix(t) ? v : "";
}

/** upgradeLookupBody is POST /api/security/upgrade/lookup's body. */
export function upgradeLookupBody(findingId: string) {
  return { finding: findingId };
}

/** upgradePlanPath is the plan read's URL, with the choice to plan. */
export function upgradePlanPath(findingId: string, choice = ""): string {
  const q = `${UPGRADE_PLAN_PATH}?finding=${encodeURIComponent(findingId)}`;
  return choice ? `${q}&choice=${encodeURIComponent(choice)}` : q;
}

/** upgradeChainText is one chain on one line: "express 4.17.1 > qs 6.7.0". */
export function upgradeChainText(chain: UpgradePkg[]): string {
  return chain.map((p) => `${p.name} ${p.version}`).join(" > ");
}

/** upgradeChangeText is what a trial changed, in a few words. */
export function upgradeChangeText(t: Pick<UpgradeTrial, "finding" | "choice">): string {
  if (t.choice) return `${t.choice.package} ${t.choice.from} to ${t.choice.to}`;
  return `${t.finding.version} to ${t.finding.suggested}`;
}

const ANSWER_TONE: Readonly<Record<string, Tone>> = {
  upgrade: "success",
  refresh: "success",
  none: "warn",
  unknown: "neutral",
};

/** upgradeAnswerTone is a lookup answer's tone. */
export function upgradeAnswerTone(kind: string): Tone {
  return ANSWER_TONE[kind] ?? "neutral";
}

/** upgradeTrialPath is one trial's URL. */
export function upgradeTrialPath(id: string): string {
  return `${UPGRADE_TRIAL_PATH}?id=${encodeURIComponent(id)}`;
}

/** upgradeTrialsPath is one finding's recent trials (newest first). */
export function upgradeTrialsPath(findingId: string): string {
  return `${UPGRADE_TRIALS_PATH}?finding=${encodeURIComponent(findingId)}`;
}

/** GET /api/security/upgrade/trials. */
export type UpgradeTrials = { trials: UpgradeTrial[] };

/** upgradeTrialRunning is whether a trial is still to be polled. */
export function upgradeTrialRunning(t: Pick<UpgradeTrial, "state"> | null | undefined): boolean {
  return t != null && t.state !== "done";
}

/** The tone of each result. "same" is a fact about the run, not a safety
 *  claim, so it reads as success only in colour; the words stay the
 *  server's. */
const VERDICT_TONE: Readonly<Record<string, Tone>> = {
  same: "success",
  already_failing: "warn",
  broke: "danger",
  no_tests: "warn",
  could_not_run: "neutral",
};

export function upgradeVerdictTone(code: string): Tone {
  return VERDICT_TONE[code] ?? "neutral";
}

/** upgradeStepPassed mirrors the server: a step passes when it exited 0
 *  without timing out, or failed once and passed when rerun. */
export function upgradeStepPassed(s: Pick<UpgradeTrialStep, "exit_code" | "timed_out" | "rerun" | "rerun_passed">): boolean {
  return (s.exit_code === 0 && !s.timed_out) || (!!s.rerun && !!s.rerun_passed);
}

const PHASE_WORDS: Readonly<Record<string, string>> = {
  before: "Before",
  apply: "Change",
  after: "After",
  commit: "Commit",
};

/** upgradeStepLabel is a step's one line: "Before: test", with the rerun
 *  and the timeout said. */
export function upgradeStepLabel(s: Pick<UpgradeTrialStep, "phase" | "kind" | "timed_out" | "rerun" | "rerun_passed">): string {
  const base = `${PHASE_WORDS[s.phase] ?? s.phase}: ${s.kind}`;
  if (s.timed_out) return `${base} (timed out)`;
  if (s.rerun) return `${base} (run a second time, ${s.rerun_passed ? "passed" : "failed again"})`;
  return base;
}

/** upgradeCanFix is whether the result offers "Fix with an agent": the
 *  upgrade broke a step, or the version change itself failed (mirrors
 *  secupgrade.FixableFailure). */
export function upgradeCanFix(t: Pick<UpgradeTrial, "state" | "verdict"> | null | undefined): boolean {
  if (t == null || t.state !== "done" || !t.verdict) return false;
  const v = t.verdict;
  return v.code === "broke" || (v.code === "could_not_run" && v.failed_phase === "apply" && v.failed_kind === "apply");
}

/** UPGRADE_HOSTS_KNOWN are the readiness codes the host list is worked out
 *  before: under any other the hosts are not known yet, so the dialog says
 *  nothing about them (the reason comes first). */
const UPGRADE_HOSTS_KNOWN = new Set(["", "no_registry_host", "tool_missing", "busy"]);

/** upgradeHostsKnown says whether the plan's host list was worked out. */
export function upgradeHostsKnown(p: Pick<UpgradeTrialPlan, "not_ready_code">): boolean {
  return UPGRADE_HOSTS_KNOWN.has(p.not_ready_code ?? "");
}
