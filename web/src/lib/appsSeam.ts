// appsSeam - the pure half of the node dashboard's AI Apps governance seam
// surfaces (apps seam build contract 2.8, 2.9, 2.10, 2.12; decision D8):
// what the nav shows, which guidance a page shows, the app-only switch's
// state, the Policies sign-in line, the Leave dialog's admission lines and
// the served-apps rows. Decision logic as data (CLAUDE.md #5): each table is
// walked top-down, one test per row (appsSeam.test.ts). Pure: no React, no
// fetch, no path aliases, so `node --test` loads it.

import type { AppsSignIn, AdmissionCopy, FirstRunApps, ServedApp } from "./firstRun.ts";
import type { GuidanceState } from "./unavailableGuidance.ts";

// ------------------------------------------------------------ nav (2.9)

/** navHiddenIds is what the nav leaves out for this machine's own state.
 *  Contract 2.9: a page is never hidden because its component is inactive
 *  or because the AI Apps routes do not answer; the page renders an empty
 *  state that says why and what to do. The one state-driven hide left is
 *  Messages on a machine that is not enrolled (D-695). An organization's
 *  hide (governance) is applied separately and stays a hide. */
export function navHiddenIds(facts: { messagesShown: boolean }): string[] {
  return facts.messagesShown ? [] : ["messages"];
}

/** The coding-agent pages: their data comes from coding-agent capture
 *  (hooks, the proxy, the watcher), so app-only mode leaves them with only
 *  history. Overview, the AI Apps pages, and configuration pages are not
 *  coding pages. */
export const CODING_NAV_IDS: readonly string[] = [
  "live",
  "sessions",
  "actions",
  "projects",
  "security",
  "search",
  "cost",
  "plans",
  "analysis",
  "tools",
  "compression",
  "cache",
  "suggestions",
  "routing",
  "benchmarks",
  "discovery",
  "patterns",
  "agent-config",
  "terminals",
];

/** The obs component: the AI Apps pages, policies and egress. */
export const APPS_COMPONENT = "obs";

// ------------------------------------------------------------ page guidance (2.9)

/** What a page's component guard knows. */
export type PageGuidanceFacts = {
  /** The page's nav id ("" when it has none). */
  navId: string;
  /** The page's owning component ("" or "core" when none). */
  component: string;
  /** Its resolver state, or undefined while unknown. */
  componentState?: "active" | "available" | "absent" | "blocked" | string;
  /** App-only edge mode is in force (apps status apps_only_effective). */
  appsOnly: boolean;
};

/** What a page shows instead of (or above) itself. */
export type PageGuidance =
  | { kind: "none" }
  /** The component is not in this build: an install step. */
  | { kind: "not_in_build"; state: GuidanceState }
  /** The component is installed but off: turn it back on. */
  | { kind: "switched_off"; state: GuidanceState }
  /** The page renders, with a note above it. */
  | { kind: "note"; state: GuidanceState };

type PageRule = { name: string; when: (f: PageGuidanceFacts) => boolean; out: (f: PageGuidanceFacts) => PageGuidance };

const inactive = (f: PageGuidanceFacts) =>
  f.component !== "" && f.component !== "core" && f.componentState != null && f.componentState !== "active";

/** PAGE_GUIDANCE_RULES: walked top-down, one test per row. */
export const PAGE_GUIDANCE_RULES: readonly PageRule[] = [
  {
    name: "AI Apps is not in this build",
    when: (f) => f.component === APPS_COMPONENT && f.componentState === "absent",
    out: () => ({ kind: "not_in_build", state: "apps_not_in_build" }),
  },
  {
    name: "another component is not in this build",
    when: (f) => inactive(f) && f.componentState === "absent",
    out: () => ({ kind: "not_in_build", state: "apps_not_in_build" }),
  },
  {
    name: "a coding page's component is off, in app-only mode",
    when: (f) => inactive(f) && f.appsOnly && CODING_NAV_IDS.includes(f.navId),
    out: () => ({ kind: "switched_off", state: "coding_apps_only" }),
  },
  {
    name: "AI Apps is installed but off",
    when: (f) => inactive(f) && f.component === APPS_COMPONENT,
    out: () => ({ kind: "switched_off", state: "no_app_configured" }),
  },
  {
    name: "a component is installed but off",
    when: (f) => inactive(f),
    out: () => ({ kind: "switched_off", state: "coding_off" }),
  },
  {
    name: "a coding page in app-only mode",
    when: (f) => f.appsOnly && CODING_NAV_IDS.includes(f.navId),
    out: () => ({ kind: "note", state: "coding_apps_only" }),
  },
  { name: "the page itself", when: () => true, out: () => ({ kind: "none" }) },
];

/** pageGuidance walks PAGE_GUIDANCE_RULES. */
export function pageGuidance(f: PageGuidanceFacts): PageGuidance {
  const r = PAGE_GUIDANCE_RULES.find((x) => x.when(f)) ?? PAGE_GUIDANCE_RULES[PAGE_GUIDANCE_RULES.length - 1];
  return r.out(f);
}

/** notInBuildWhy names the missing piece: AI Apps uses the table's own
 *  sentence, any other component its own title. */
export function notInBuildWhy(component: string, title: string): string | undefined {
  if (component === APPS_COMPONENT) return undefined;
  return `${title} isn't in this build.`;
}

/** notInBuildStep is the install step for a component this build lacks:
 *  the table's Developer edition step when that edition carries it (or for
 *  AI Apps), else the editions that do, else a source build. */
export function notInBuildStep(component: string, distros: readonly string[]): { next?: string; command?: string } {
  if (component === APPS_COMPONENT || distros.includes("developer")) return {};
  if (distros.length > 0) return { next: `Install an edition that includes it: ${distros.join(", ")}.`, command: "" };
  return { next: "No prebuilt edition includes it: build Observer from source with it enabled.", command: "" };
}

// ------------------------------------------------------------ app-only switch (2.10)

/** The app-only switch's state. */
export type AppsOnlyState = "off" | "on" | "set_not_in_force" | "refused";

type AppsOnlyRule = { name: string; when: (a: FirstRunApps) => boolean; state: AppsOnlyState };

/** APPS_ONLY_RULES: walked top-down, one test per row. */
export const APPS_ONLY_RULES: readonly AppsOnlyRule[] = [
  { name: "refused by the organization", when: (a) => !!a.apps_only && !!a.apps_only_refused, state: "refused" },
  { name: "saved and in force", when: (a) => !!a.apps_only && !!a.apps_only_effective, state: "on" },
  { name: "saved, not in force yet", when: (a) => !!a.apps_only, state: "set_not_in_force" },
  { name: "off", when: () => true, state: "off" },
];

/** appsOnlyState walks APPS_ONLY_RULES ("off" for an older daemon). */
export function appsOnlyState(a: FirstRunApps | null | undefined): AppsOnlyState {
  if (!a) return "off";
  return (APPS_ONLY_RULES.find((r) => r.when(a)) ?? APPS_ONLY_RULES[APPS_ONLY_RULES.length - 1]).state;
}

/** APPS_ONLY_LABEL is the switch's label (contract 2.10). */
export const APPS_ONLY_LABEL = "Run AI Apps only on this machine";

/** APPS_ONLY_TIMING is the switch's timing line: the daemon reads the key at
 *  start, so every change waits for the next start. */
export const APPS_ONLY_TIMING = "Takes effect at the next start: hooks, the proxy and the watcher are not started while it is on.";

/** appsOnlyStateLine is the one line under the switch. */
export function appsOnlyStateLine(state: AppsOnlyState): string {
  switch (state) {
    case "on":
      return "On: this machine runs AI Apps only. Coding agents are not captured.";
    case "set_not_in_force":
      return "Saved on. It takes effect at the next start.";
    case "refused":
      return "Saved on, but not applied.";
    default:
      return "Off: coding agents and AI Apps are both captured.";
  }
}

// ------------------------------------------------------------ Policies sign-in line (2.8)

/** A sentence with one linked word: before + link + after. link is empty
 *  when the sentence has no link. */
export type LinkedLine = { before: string; link: string; href: string; after: string };

/** policiesSignInLine is the Policies page's sign-in sentence (contract 2.8,
 *  exact text), or null when nothing applies (signed out, no copy). */
export function policiesSignInLine(signIn: AppsSignIn | null | undefined, copy: AdmissionCopy | null | undefined): LinkedLine | null {
  if (signIn?.signed_in) {
    const org = signIn.org_name || "your organization";
    const href = signIn.dashboard_url || "";
    if (signIn.managed) {
      return {
        before: `Signed in to ${org}. Your organization sets the AI app policy on this machine: modify it `,
        link: "online",
        href,
        after: ", or sign out to modify it locally.",
      };
    }
    return { before: `Signed in to ${org}: modify policy `, link: "online", href, after: ", or sign out to modify it locally." };
  }
  if (copy && copy.version > 0) {
    const org = copy.org || "your organization";
    return {
      before: `Signed out. Local policy applies: a copy of ${org}'s policy version ${copy.version}, without its judged rules.`,
      link: "",
      href: "",
      after: "",
    };
  }
  return null;
}

/** linkedLineText is the plain text of a LinkedLine. */
export function linkedLineText(l: LinkedLine): string {
  return l.before + l.link + l.after;
}

// ------------------------------------------------------------ Leave dialog (2.8)

/** The overview's leave_admission block (dashapi.EnrolLeaveAdmission). */
export type LeaveAdmission = { org: string; version: number; judged: string[]; managed: boolean };

/** leaveAdmissionLines are the Leave dialog's warning lines (contract 2.8,
 *  exact text), or [] when the machine holds no org admission policy. */
export function leaveAdmissionLines(la: LeaveAdmission | null | undefined, orgLabel: string): string[] {
  if (!la) return [];
  const org = la.org || orgLabel || "your organization";
  const lines = [
    "Judged rules are removed, because they need the org's judge.",
    `Local policy starts as a copy of ${org}'s policy version ${la.version} without them.`,
  ];
  if (la.managed) lines.push("Your organization is alerted that this machine signed out.");
  return lines;
}

// ------------------------------------------------------------ served apps (2.12)

/** servedAppRoute is the route cell: the route and where it came from. */
export function servedAppRoute(a: ServedApp): string {
  return a.route_source ? `${a.route} (${a.route_source})` : a.route || "none";
}

/** servedAppPolicy is the policy cell: the version the app runs and, when
 *  the organization published a newer one, the stale marker. */
export function servedAppPolicy(a: ServedApp): string {
  const runs = a.policy_version > 0 ? `v${a.policy_version}` : "none";
  return a.stale ? `${runs}, org published v${a.org_published_version}` : runs;
}

/** servedAppSdk is the SDK cell. */
export function servedAppSdk(a: ServedApp): string {
  return [a.sdk_lang, a.sdk_version].filter(Boolean).join(" ") || "unknown";
}
