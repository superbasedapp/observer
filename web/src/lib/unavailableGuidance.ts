// unavailableGuidance - the copy rule for every unavailable or refused state the node
// dashboard shows (apps seam build contract 2.9, decision D8): never stop at
// "not available". Each state says why, the next step that gets the user
// what they want (a command where one exists, per OS when it differs) and a
// deep link to where that step happens.
//
// This is a mirror of internal/planechoice/guidance.go's table: the same
// states, in the same order, with byte-identical text. unavailableGuidance.test.ts
// reads the Go file and fails when the two drift. Pure: no React, no fetch,
// no path aliases, so `node --test` loads it.

/** One unavailable or refused state (planechoice.GuidanceState). */
export type GuidanceState =
  | "apps_not_in_build"
  | "no_app_configured"
  | "coding_off"
  | "coding_apps_only"
  | "no_coding_sessions"
  | "apps_only_refused"
  | "capability_mismatch"
  | "key_not_bound"
  | "service_mismatch"
  | "sign_out_judged_removed";

/** The Developer edition install commands (planechoice.InstallDeveloper*). */
export const INSTALL_DEVELOPER_UNIX = "curl -fsSLO https://superbased.app/install.sh && sh install.sh --edition developer";
export const INSTALL_DEVELOPER_WINDOWS =
  "curl.exe -fsSLo install.ps1 https://superbased.app/install.ps1; powershell -ExecutionPolicy Bypass -File install.ps1 -Edition developer";

/** What one state shows (planechoice.Guidance). */
export type Guidance = {
  state: GuidanceState;
  /** Why says what is missing or refused. */
  why: string;
  /** Next is the step that gets the user what they want. */
  next: string;
  /** The command for next on Linux and macOS ("" when it is not a command). */
  command?: string;
  /** The Windows command ("" or absent = the same as command). */
  commandWindows?: string;
  /** Where the step happens: a dashboard route, a Settings anchor or a docs
   *  URL. Never empty. */
  link: string;
};

/** GUIDANCE is the one copy table, in planechoice's order. */
export const GUIDANCE: readonly Guidance[] = [
  {
    state: "apps_not_in_build",
    why: "AI Apps isn't in this build.",
    next: "Install the Developer edition to add it.",
    command: INSTALL_DEVELOPER_UNIX,
    commandWindows: INSTALL_DEVELOPER_WINDOWS,
    link: "https://superbased.app/docs/getting-started/install#edition-installer",
  },
  {
    state: "no_app_configured",
    why: "No AI app has been configured.",
    next: "Turn AI Apps on, then point an app's SDK at this machine.",
    command: "observer apps on",
    link: "/apps",
  },
  {
    state: "coding_off",
    why: "Coding agents are switched off.",
    next: "Turn the switched-off components back on in Settings > Components.",
    command: "observer components status",
    link: "/settings/components",
  },
  {
    state: "coding_apps_only",
    why: "Coding agents are switched off: this machine runs AI Apps only.",
    next: "Capture coding agents again (takes effect at the next start).",
    command: "observer apps on --full",
    link: "/settings?section=observability",
  },
  {
    state: "no_coding_sessions",
    why: "No coding agent was used here.",
    next: "Connect your coding agents, then start a session.",
    command: "observer init",
    link: "https://superbased.app/docs/getting-started/quickstart",
  },
  {
    state: "apps_only_refused",
    why: "Your organization requires coding-agent capture on this machine, so AI Apps only is not applied.",
    next: "Ask your organization's admin to allow AI Apps only for this machine, or keep full capture.",
    command: "observer apps on --full",
    link: "/settings?section=observability",
  },
  {
    state: "capability_mismatch",
    why: "Your organization's AI app policy uses a check this version of Observer cannot run.",
    next: "Update Observer to the latest release (a team machine gets it from its organization); the policy applies once it can run.",
    command: "observer update check",
    link: "https://superbased.app/docs/getting-started/install",
  },
  {
    state: "key_not_bound",
    why: "This app's SDK key is not bound to an app.",
    next: "Bind the key to this app: for your own key from observer sdk sign-in, run the command with the app's service.name (any member may); for a key from superbased-sdk setup, run setup again in the app; an admin can bind any key on the organization's Apps & SDKs page.",
    command: "observer sdk sign-in --app <service.name>",
    link: "https://superbased.app/docs/sdk/quickstart-machine",
  },
  {
    state: "service_mismatch",
    why: "The app named a service its SDK key is not bound to.",
    next: "Use the service the key is bound to, or run SDK setup for this app.",
    command: "superbased-sdk setup",
    link: "https://superbased.app/docs/sdk/quickstart-machine",
  },
  {
    state: "sign_out_judged_removed",
    why: "Judged rules are removed, because they need the org's judge.",
    next: "Review the local policy after signing out, or sign in again to use the organization's judge.",
    link: "/policies",
  },
];

/** guidanceFor returns one state's guidance. Every state has a row
 *  (unavailableGuidance.test.ts), so the lookup cannot miss for a typed state. */
export function guidanceFor(state: GuidanceState): Guidance {
  const g = GUIDANCE.find((r) => r.state === state);
  if (!g) throw new Error(`guidance: no row for ${state}`);
  return g;
}

/** The OS a command is shown for. */
export type GuidanceOS = "unix" | "windows";

/** guidanceOS reads the browser's platform (the dashboard runs on the
 *  machine it describes, so the viewer's OS is the machine's). */
export function guidanceOS(platform: string | undefined): GuidanceOS {
  return /win/i.test(platform ?? "") ? "windows" : "unix";
}

/** commandFor is the command to show on os ("" when the step has none). */
export function commandFor(g: Guidance, os: GuidanceOS): string {
  if (os === "windows" && g.commandWindows) return g.commandWindows;
  return g.command ?? "";
}

/** isExternalLink: a docs URL opens in a new tab; a dashboard route or a
 *  Settings anchor stays in the app. */
export function isExternalLink(link: string): boolean {
  return /^https?:\/\//.test(link);
}

/** linkHref turns a table link into the dashboard's own route spelling: a
 *  Settings anchor ("/settings#observability") opens that section
 *  ("/settings?section=observability"), and "/settings#components" opens
 *  the Components page. Docs URLs and dashboard routes pass through. */
export function linkHref(link: string): string {
  if (link === "/settings#components") return "/settings/components";
  const m = /^\/settings#([a-z0-9_-]+)$/.exec(link);
  if (m) return `/settings?section=${m[1]}`;
  return link;
}

/** linkLabel is the link's text: where the step happens. */
export function linkLabel(link: string): string {
  if (isExternalLink(link)) return "Read the docs";
  if (link.startsWith("/settings#") || link.startsWith("/settings/") || link.startsWith("/settings?")) return "Open Settings";
  if (link === "/settings") return "Open Settings";
  if (link === "/apps") return "Open AI Apps";
  if (link === "/policies") return "Open App policies";
  return "Open";
}
