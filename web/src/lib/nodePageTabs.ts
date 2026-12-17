// Page-tab models for the node dashboard pages restructured by the platform
// tabs plan (docs/audits/platform-ia-tabs-audit-2026-10-02.md §2.2, lane N).
//
// One table per page: the `?tab=` ids in strip order (the FIRST id is the
// default, written as the param's absence by useUrlTab) and the visible
// labels. Pure data plus a few tiny mappings, no React, no imports, so
// nodePageTabs.test.ts runs under plain `node --test` and pins the ids every
// deep link, help entry and redirect relies on.
//
// Node data is the developer's own (no audit-on-read), so none of these tabs
// carries an `audited` marker: tabs here are pure information architecture
// (lazy per tab, kept mounted once visited, `?tab=` + Back/Forward).

/** A page's tab table: ids in strip order and their labels. */
export type PageTabs<T extends string> = {
  /** Ids in strip order; ids[0] is the default tab. */
  ids: readonly T[];
  /** Visible label per id (at most about 14 characters). */
  labels: Readonly<Record<T, string>>;
  /** The page's rider tabs (RiderTab), each id mapped to the id of the tab
   *  that governs it. Absent on a page without riders. */
  riders?: Readonly<Record<string, string>>;
};

/**
 * A rider tab is a tab a page shows that has no node-governance id of its
 * own. It is shown and hidden with another tab of the same page
 * (`governedBy`), whose daemon routes it shares, and it sits in the strip
 * right after the tab `after`.
 *
 * Riders are the THIRD argument of pageTabs on purpose. The generator of the
 * organization's tab vocabulary (internal/policyfam/nodegov/navtabsrc, which
 * writes navtabs_gen.go) reads only a table's first two arguments: the
 * governed ids and their labels. So a rider never becomes an id an
 * organization can hide on its own, and adding one needs no new vocabulary
 * level (nodegov/vocablevel.go). withHiddenRiders below is how a rider
 * follows its host on this machine.
 */
export type RiderTab<G extends string> = { label: string; after: G; governedBy: G };

function pageTabs<T extends string, R extends string = never>(
  ids: readonly T[],
  labels: Record<T, string>,
  riders?: Readonly<Record<R, RiderTab<NoInfer<T>>>>,
): PageTabs<T | R> {
  if (!riders) return { ids, labels } as PageTabs<T | R>;
  const entries = Object.entries(riders) as [R, RiderTab<T>][];
  const strip: (T | R)[] = [];
  for (const id of ids) {
    strip.push(id);
    for (const [rider, r] of entries) if (r.after === id) strip.push(rider);
  }
  const all = { ...labels } as Record<T | R, string>;
  const hosts: Record<string, string> = {};
  for (const [rider, r] of entries) {
    all[rider] = r.label;
    hosts[rider] = r.governedBy;
  }
  return { ids: strip, labels: all, riders: hosts };
}

/** The separator of a "<page>/<tab>" governance id: lib/tabVisibility.ts
 *  TAB_ID_SEP and nodegov.NavTabSep (nodePageTabs.test.ts pins the three
 *  together). Repeated here because this file imports nothing. */
const GOV_TAB_SEP = "/";

/** A tabbed page as withHiddenRiders reads it (lib/pageTabRoutes.ts
 *  NODE_TAB_ROUTES rows). */
type RiderRoute = { navId: string; tabs: { riders?: Readonly<Record<string, string>> } };

/**
 * withHiddenRiders returns `hidden` (the "<page>/<tab>" ids an organization
 * hid on this machine) plus every rider tab of `routes` whose governing tab
 * is in it, so a rider is neither shown nor reachable by `?tab=` while its
 * host is hidden. It returns `hidden` itself when that adds nothing, so a
 * machine with nothing hidden (every individual node) keeps the identity.
 */
export function withHiddenRiders(hidden: readonly string[], routes: readonly RiderRoute[]): readonly string[] {
  if (hidden.length === 0) return hidden;
  const set = new Set(hidden);
  const add: string[] = [];
  for (const r of routes) {
    for (const [rider, host] of Object.entries(r.tabs.riders ?? {})) {
      const id = `${r.navId}${GOV_TAB_SEP}${rider}`;
      if (set.has(`${r.navId}${GOV_TAB_SEP}${host}`) && !set.has(id)) add.push(id);
    }
  }
  return add.length === 0 ? hidden : [...hidden, ...add];
}

/** defaultTab is a page's default tab (the first id). */
export function defaultTab<T extends string>(p: PageTabs<T>): T {
  return p.ids[0];
}

// ---------- Security (N1, plan P1, mockup M4) ----------

export const SECURITY_TABS = pageTabs(
  ["overview", "verdicts", "rules", "budgets", "prompt-guard", "mcp", "coverage"] as const,
  {
    overview: "Overview",
    verdicts: "Verdicts",
    rules: "Rules",
    budgets: "Budgets",
    "prompt-guard": "Prompt guard",
    mcp: "MCP",
    coverage: "Coverage & evidence",
  },
);
export type SecurityTab = (typeof SECURITY_TABS.ids)[number];

/** How many verdicts the Overview tab previews before "See all in Verdicts". */
export const SECURITY_RECENT_VERDICTS = 5;

// ---------- Code security (security pillar plan sections 4.10 and 6.3) ----------

// The page redesign (docs/plans/code-security-page-redesign-plan-2026-11-06.md
// section 4.1): Overview is the default ("am I safe, and what do I fix
// first"); Projects, Coverage and Scanners hold what used to share the
// Findings tab's one long scroll. Findings, Exceptions and Baselines keep
// their ids, so an old `?tab=findings` link still opens the same tab.
//
// Assessments (UX audit docs/audits/code-security-ux-audit-2026-12-14.md
// P2-1) moved the agent-run security assessments out of the bottom of
// Overview. It is a rider of Overview (RiderTab): the assessment routes are
// governed as code-security/overview (internal/intelligence/dashboard
// dashboard.go), so an organization that hides Overview hides it too, and
// the org's tab vocabulary is unchanged.
//
// Eight tabs, one over the design system's seven (docs/app-design-system.md
// "Page tabs"). Eight is fine here because each tab is an independent facet
// with its own loader, not configuration a section rail would suit; the
// labels are one short word each, so the strip is about as wide as the
// seven-tab Security page's (it scrolls on a narrow screen, like every
// strip); and the alternative, folding assessments back into Overview, is
// the problem the audit found. A ninth would mean regrouping (a rail).
export const CODE_SECURITY_TABS = pageTabs(
  ["overview", "findings", "projects", "coverage", "scanners", "exceptions", "baselines"] as const,
  {
    overview: "Overview",
    findings: "Findings",
    projects: "Projects",
    coverage: "Coverage",
    scanners: "Scanners",
    exceptions: "Exceptions",
    baselines: "Baselines",
  },
  {
    assessments: { label: "Assessments", after: "projects", governedBy: "overview" },
  },
);
export type CodeSecurityTab = (typeof CODE_SECURITY_TABS.ids)[number];

// ---------- Cost (plan P2; absorbs /report as Statement, §3 row 9) ----------

export const COST_TABS = pageTabs(
  ["overview", "by-model", "budgets", "statement", "reconciliation"] as const,
  {
    overview: "Overview",
    "by-model": "By model",
    budgets: "Budgets",
    statement: "Statement",
    reconciliation: "Reconciliation",
  },
);
export type CostTab = (typeof COST_TABS.ids)[number];

// ---------- Tools (T-935: the always-available capture coverage list) ----------
// Activity is the page as it was (per-tool aggregates over the window);
// Coverage lists every supported AI tool with whether it was found here and
// how it is captured. Not windowed, so it does not follow the filter bar.

export const TOOLS_TABS = pageTabs(["activity", "coverage"] as const, {
  activity: "Activity",
  coverage: "Coverage",
});
export type ToolsTab = (typeof TOOLS_TABS.ids)[number];

// ---------- Compression (plan P2) ----------

export const COMPRESSION_TABS = pageTabs(
  ["savings", "events", "experiments", "advanced"] as const,
  {
    savings: "Savings",
    events: "Events",
    experiments: "Experiments",
    advanced: "Advanced",
  },
);
export type CompressionTab = (typeof COMPRESSION_TABS.ids)[number];

// ---------- Cache (plan P2) ----------

export const CACHE_TABS = pageTabs(["overview", "events"] as const, {
  overview: "Overview",
  events: "Events",
});
export type CacheTab = (typeof CACHE_TABS.ids)[number];

// ---------- Routing (plan P2) ----------
// The Decisions tab keeps its feed filters in `?reason=&applied=` beside
// `?tab=decisions` (they survive tab switches, so Back restores both).

export const ROUTING_TABS = pageTabs(["overview", "decisions", "policy", "shadow"] as const, {
  overview: "Overview",
  decisions: "Decisions",
  policy: "Policy",
  shadow: "Shadow & apply",
});
export type RoutingTab = (typeof ROUTING_TABS.ids)[number];

// ---------- Remote access (plan P2) ----------

export const REMOTE_TABS = pageTabs(["pairing", "terminal-control", "tailscale", "audit"] as const, {
  pairing: "Pairing",
  "terminal-control": "Terminal control",
  tailscale: "Tailscale",
  audit: "Access audit",
});
export type RemoteTab = (typeof REMOTE_TABS.ids)[number];

// ---------- Terminals (plan P2: SegmentedControl -> TabStrip) ----------

export const TERMINALS_TABS = pageTabs(["workspace", "settings", "sandboxes", "arena"] as const, {
  workspace: "Workspace",
  settings: "Settings",
  sandboxes: "Sandboxes",
  arena: "Arena",
});
export type TerminalsTab = (typeof TERMINALS_TABS.ids)[number];

// ---------- Policies (plan P3: tab moved from local state to `?tab=`) ----------

export const POLICIES_TABS = pageTabs(
  ["overview", "templates", "guardrails", "routing", "test", "activity"] as const,
  {
    overview: "Overview",
    templates: "Templates",
    guardrails: "Guardrails",
    routing: "Routing",
    test: "Test",
    activity: "Activity",
  },
);
export type PoliciesTab = (typeof POLICIES_TABS.ids)[number];

// ---------- AI tool settings (adapter config editor, backlog items 2 and 7) ----------

export const AGENT_CONFIG_TABS = pageTabs(
  ["tools", "projects", "common", "instructions", "organization", "coverage", "history"] as const,
  {
    tools: "By tool",
    projects: "Projects",
    common: "All AI tools",
    instructions: "Instructions",
    organization: "Organization",
    coverage: "Coverage",
    history: "History",
  },
);
export type AgentConfigTab = (typeof AGENT_CONFIG_TABS.ids)[number];

/** The in-page anchor on the Terminals Settings tab that other pages link to. */
export const TERMINALS_LAUNCH_POLICY_HASH = "#launch-policy";
/** The Folder Selection card (the allowed project roots), T-489. */
export const TERMINALS_FOLDERS_HASH = "#folder-selection";
/** The Remote systems card (the SSH profile editor), T-488. */
export const TERMINALS_REMOTE_SYSTEMS_HASH = "#remote-systems";
/** The sandbox card's Backends list (the enabled backends), which the New
 *  Terminal Isolation picker links to for a backend that is not enabled. */
export const TERMINALS_SANDBOX_BACKENDS_HASH = "#sandbox-backends";
/** The Hosted sandboxes panel (each provider's template), which the New
 *  Terminal dialog's hosted tool notice links to. */
export const TERMINALS_HOSTED_SANDBOXES_HASH = "#hosted-sandboxes";
/** The sandbox card's Network field (none, proxy only, internet, host), which an
 *  assessment that needs the box confined to the model proxy links to. */
export const TERMINALS_SANDBOX_NETWORK_HASH = "#sandbox-network";

/** Every in-page anchor on the Terminals Settings tab. The hash minus its
 *  "#" is the card's element id, which the page scrolls to. */
export const TERMINALS_SETTINGS_ANCHORS: readonly string[] = [
  TERMINALS_LAUNCH_POLICY_HASH,
  TERMINALS_FOLDERS_HASH,
  TERMINALS_REMOTE_SYSTEMS_HASH,
  TERMINALS_SANDBOX_BACKENDS_HASH,
  TERMINALS_HOSTED_SANDBOXES_HASH,
  TERMINALS_SANDBOX_NETWORK_HASH,
];

/**
 * terminalsHashTab names the tab an old in-page anchor lives on, or null.
 * `/terminals#launch-policy` (the New Terminal dialog's picker legend)
 * must open Settings, where the launch-policy card is.
 */
export function terminalsHashTab(hash: string): TerminalsTab | null {
  return TERMINALS_SETTINGS_ANCHORS.includes(hash) ? "settings" : null;
}

/**
 * reportToCostSearch maps an old `/report?month=&project=` query string to
 * the Cost page's Statement tab (`/cost?tab=statement&month=&project=`),
 * keeping every param. For lane R's redirect of the retired /report route.
 */
export function reportToCostSearch(search: string): string {
  const p = new URLSearchParams(search);
  p.delete("tab");
  const rest = p.toString();
  return `?tab=statement${rest ? `&${rest}` : ""}`;
}
