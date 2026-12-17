// secAssessCard is the pure side of the Security assessments card's kind rows
// (docs/plans/security-assessments-module-plan-2026-11-13.md section 1): the one
// short line each kind carries under its title, what sits behind the row's
// "More", and whether Start is on offer and, when it is not, the reasons. Pure:
// no fetch, no React.
//
// Two rules the card keeps:
//   - Start is off whenever the list already says the kind cannot start or is
//     off (code security audit 2026-12-14, P1-8), with the reason said in
//     words beside the button. A reason the server states is shown as the
//     server worded it. One block is not final: the plan's own tick can lift
//     the sandbox network tier on a machine that decides for itself, so there
//     the button stays on and the row says so.
//   - Shortening is not deleting (P3-9): every statement the card used to carry
//     (what leaves the machine, what a kind measures, how it runs) is in the
//     row's "More", and the box assessment's disclosure is there in full.

import type { AssessKind } from "./secAssess.ts";
import { CODE_SECURITY_SETTINGS } from "./codeSecuritySettings.ts";
import { BOX_ENABLED_SETTING, BOX_ISOLATION_SETTING, boxFixFor } from "./secAssessBox.ts";
import { LLMRT_ENABLED_SETTING } from "./secAssessLLMRT.ts";
import { HONEST_LIMITS } from "./secAssessModel.ts";

// ---- the card's own line ----

/** The card's description: one or two sentences. What each kind is sits on its row. */
export const ASSESS_CARD_INTRO =
  "Choose an assessment of a project: an agent works in a terminal you can watch, then you read its report and import its findings. The LLM red team, the box assessment and the API access test run from Observer itself.";

// ---- the short line of a kind ----

/** The longest a kind's line under its title may be (the page subtitle's limit in docs/app-design-system.md). */
export const ASSESS_BRIEF_MAX = 110;

/**
 * ASSESS_KIND_BRIEF is one short line per kind, by its id. The server's own
 * summary is the long explanation and goes behind "More"; a kind this table does
 * not hold (a newer daemon) shows the first sentence of its summary instead.
 * Nothing here says a kind finds nothing, passed or is clean.
 */
export const ASSESS_KIND_BRIEF: Readonly<Record<string, string>> = {
  threat_model: "An agent writes a read-only threat model of this project in a terminal you can watch.",
  pentest_local: "An agent tests your own app in a sandbox, reaching it only on this machine's loopback address.",
  red_team_local: "An agent works towards an objective against your own app, in a sandbox, on loopback only.",
  cspm_readonly: "An agent reviews your cloud setup with read-only commands, through your own signed-in cloud CLI.",
  iast_instrumented_tests: "An agent adds security checks to a scratch copy of your tests and runs them (not full IAST).",
  llm_red_team: "Sends attacks to one of your own AI apps, from this machine or through an agent you choose.",
  box_assessment: "Sends a copy of your project to a remote sandbox you choose, after you confirm the plan, and scans it there.",
  api_access_test: "Reads one OpenAPI file and checks your own API, running on this machine, for broken access control.",
};

/** assessFirstSentence is the first sentence of a text, cut at a word and ended with an ellipsis when it is longer than `max`. */
export function assessFirstSentence(text: string, max: number = ASSESS_BRIEF_MAX): string {
  const t = text.trim();
  const end = t.search(/[.!?](\s|$)/);
  const first = end >= 0 ? t.slice(0, end + 1) : t;
  if (first.length <= max) return first;
  const cut = first.slice(0, max - 1);
  const space = cut.lastIndexOf(" ");
  return `${(space > max / 2 ? cut.slice(0, space) : cut).replace(/[\s,;:.]+$/, "")}…`;
}

/** assessKindBrief is the one short line under a kind's title. */
export function assessKindBrief(k: Pick<AssessKind, "id" | "summary">): string {
  return ASSESS_KIND_BRIEF[k.id] ?? assessFirstSentence(k.summary);
}

// ---- what sits behind "More" ----

/** What the LLM red team measures and what it does not, said on its row before anything is started (the kind's first honest limit). */
export const LLMRT_BOUNDARY: string = HONEST_LIMITS.find((l) => l.id === "l21")?.text ?? "";

/** How the LLM red team runs, said on its row: the fixed set has no agent and nothing to import; the plan also offers an agent-driven mode. */
export const LLMRT_HOW =
  "The fixed attack set has no agent: it sends a fixed set of attacks from this machine to one of your own AI apps and has nothing to import. The plan also offers a mode where an agent you choose writes the attacks, in a sandbox.";

/** What the box assessment sends and what it does not, said on its row before anything is started. */
export const BOX_BOUNDARY =
  "A copy of your project goes to the sandbox provider you choose, and only after you read the plan and confirm it. The scan box has no network and never runs the code. The tests and the app scan run the project's own code in a separate run box, and a model review sends files to the model provider you pick. A scan that reports nothing does not show there is nothing.";

/** How the box assessment runs, said on its row: no agent, after the confirmation, findings can be imported. */
export const BOX_HOW =
  "The box assessment has no agent: after you confirm, it scans a copy of your project in a box on a remote sandbox you chose, and the findings can be imported.";

/** What the API access test sends and what it does not, said on its row before anything is started. */
export const API_BOUNDARY =
  "Observer sends plain requests from this machine to your API at a loopback address, with the test accounts you add. Only calls that read are sent unless you tick the box for calls that change data. A check that finds nothing says the recorded answers held no mistake; it does not say the API has none. This version takes tokens and keys only: login forms and GraphQL come next.";

/** How the API access test runs, said on its row: no agent, three checks. */
export const API_HOW =
  "The API access test has no agent: Observer reads the one OpenAPI file you pick and runs three checks, a call that needs no login although the file says it does, one account reading another account's record, and an ordinary account calling an admin operation.";

/** One paragraph behind a row's "More": its test id says which statement it is. */
export type AssessMoreLine = { id: "summary" | "how" | "boundary"; text: string };

/**
 * assessKindMore is every paragraph the row keeps behind "More", in reading
 * order: the server's full description (only when the short line is not the
 * same words), how the kind runs, and what it measures or sends. A kind with
 * nothing to add returns an empty list and its row shows no "More".
 */
export function assessKindMore(k: Pick<AssessKind, "id" | "summary" | "runner" | "box" | "apitest">): AssessMoreLine[] {
  const out: AssessMoreLine[] = [];
  const summary = k.summary.trim();
  if (summary !== "" && summary !== assessKindBrief(k)) out.push({ id: "summary", text: summary });
  if (k.runner) out.push({ id: "how", text: LLMRT_HOW }, { id: "boundary", text: LLMRT_BOUNDARY });
  if (k.box) out.push({ id: "how", text: BOX_HOW }, { id: "boundary", text: BOX_BOUNDARY });
  if (k.apitest) out.push({ id: "how", text: API_HOW }, { id: "boundary", text: API_BOUNDARY });
  return out.filter((l) => l.text !== "");
}

// ---- where a reason is fixed ----

/** Where a reason on a row is fixed: a switch in Settings, or the hosted sandboxes in Terminals. */
export type AssessDisabledFix = { kind: "setting"; key: string } | { kind: "sandboxes" } | null;

/** settingLabelOf is the label the Settings row of a Code security key shows, or "" for a key the table does not hold. */
function settingLabelOf(key: string): string {
  return CODE_SECURITY_SETTINGS.find((r) => r.key === key)?.label ?? "";
}

/**
 * assessDisabledFix is the place that fixes a daemon-run kind's "off" reason, so
 * a Start that is off still leaves the way to turn the kind on beside the
 * reason. The box assessment names it by its closed refusal code; the LLM red
 * team has no code, and its sentence names the switch by its label, so the link
 * is offered when the sentence names that label. Any other reason (a dashboard
 * with no runner) has no place of its own and gets no link.
 */
export function assessDisabledFix(k: Pick<AssessKind, "runner" | "box" | "disabled" | "disabled_code">): AssessDisabledFix {
  if (!k.disabled) return null;
  if (k.box) {
    const fix = boxFixFor(k.disabled_code);
    if (fix === "setting") return { kind: "setting", key: BOX_ENABLED_SETTING };
    if (fix === "isolation") return { kind: "setting", key: BOX_ISOLATION_SETTING };
    if (fix === "sandboxes") return { kind: "sandboxes" };
    return null;
  }
  if (k.runner) {
    const label = settingLabelOf(LLMRT_ENABLED_SETTING);
    if (label !== "" && k.disabled.includes(`"${label}"`)) return { kind: "setting", key: LLMRT_ENABLED_SETTING };
  }
  return null;
}

// ---- may Start be pressed ----

/** The words of the two reasons that do not come from the kind. */
export const ASSESS_NO_TERMINAL = "This dashboard cannot start a terminal";
export const ASSESS_NO_PROJECT = "No project with a folder on this machine is known yet";
/** Said while the list of projects is still being read: nothing is known yet, so nothing is claimed about there being none. */
export const ASSESS_PROJECTS_LOADING = "Still reading the list of projects on this machine";

/** The words in front of the server's sentence when a launch cannot start here. */
export const ASSESS_BLOCKED_PREFIX = "Cannot start on this machine right now: ";

/** Said beside a block the plan may lift. */
export const ASSESS_BLOCK_LIFTABLE_NOTE = "Start opens the plan, which may offer a wider sandbox network for this run.";

/** One reason Start is off: `code` says which rule, `text` is the words shown beside the button. */
export type AssessStartReason = { code: "disabled" | "blocked" | "terminal" | "loading" | "project"; text: string };

/** What the gate reads: the kind and the three facts about this machine and dashboard. */
export type AssessStartInput = {
  kind: AssessKind;
  /** The dashboard can open a terminal (the list's `launch`). */
  launch: boolean;
  /** A project with a folder on this machine is known. */
  hasProject: boolean;
  /** The list of projects is still being read (no answer yet, so `hasProject` is not yet a fact). Absent reads as false. */
  projectsLoading?: boolean;
  /** This machine is managed by an organization (the governance read); only a machine that decides for itself can tick a wider network. */
  managed: boolean;
};

/**
 * assessBlockLiftable says whether the plan dialog could lift the kind's block:
 * the sandbox network tier (code tier_not_confined) can be widened for one run
 * by the developer's own tick, on a kind that has relaxation rows, on a machine
 * that decides for itself (a managed machine's sandbox network is the
 * organization's setting: plan section 13.4 row T3). The card cannot see the
 * host list or the switch, so for this one code it leaves Start on and says
 * the plan decides; every other block is final.
 */
export function assessBlockLiftable(i: Pick<AssessStartInput, "kind" | "managed">): boolean {
  return i.kind.blocked_code === "tier_not_confined" && i.kind.relaxable === true && !i.managed;
}

type StartRule = {
  code: AssessStartReason["code"];
  applies: (i: AssessStartInput) => boolean;
  text: (i: AssessStartInput) => string;
};

const daemonRun = (k: AssessKind): boolean => k.runner === true || k.box === true || k.apitest === true;

/** The rules, in the order their lines are shown. A row says every rule that holds, not only the first. */
const START_RULES: readonly StartRule[] = [
  // An Observer-run kind that is off, or has no sender or sandbox here: the plan cannot be finished until it is turned on.
  { code: "disabled", applies: (i) => daemonRun(i.kind) && !!i.kind.disabled, text: (i) => i.kind.disabled ?? "" },
  // A launch the machine refuses now (no confining sandbox, the network tier ...), unless the plan can lift it.
  { code: "blocked", applies: (i) => !!i.kind.blocked && !assessBlockLiftable(i), text: (i) => `${ASSESS_BLOCKED_PREFIX}${i.kind.blocked ?? ""}` },
  // An agent kind starts in a terminal; an Observer-run kind needs none.
  { code: "terminal", applies: (i) => !daemonRun(i.kind) && !i.launch, text: () => ASSESS_NO_TERMINAL },
  // The list of projects has not come yet: say so, and do not claim there is none.
  { code: "loading", applies: (i) => i.projectsLoading === true && !i.hasProject, text: () => ASSESS_PROJECTS_LOADING },
  { code: "project", applies: (i) => !i.hasProject && i.projectsLoading !== true, text: () => ASSESS_NO_PROJECT },
];

/** assessStartReasons is every reason Start is off for a launchable kind; empty means Start is on offer. A kind with no launch has no Start. */
export function assessStartReasons(i: AssessStartInput): AssessStartReason[] {
  if (!i.kind.launchable) return [];
  return START_RULES.filter((r) => r.applies(i)).map((r) => ({ code: r.code, text: r.text(i) }));
}

/** The Assessments tab's address parameters for a link from the Findings list to one run's result: the run's id and the finding's id in that result. */
export const ASSESS_RUN_PARAM = "run";
export const ASSESS_ITEM_PARAM = "item";
