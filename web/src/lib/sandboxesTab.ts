// sandboxesTab.ts - the pure half of the Terminals > Sandboxes tab
// (components/SandboxesTab.tsx): the words it shows. No React, no imports,
// so sandboxesTab.test.ts runs under plain `node --test`.
//
// The tab is a governed page tab (nodePageTabs.ts TERMINALS_TABS,
// vocabulary level 15), so an organization can hide it; its routes are
// registered with it.
//
// Two vocabularies, each where it belongs: a SandHold node's targets and
// runs read in SandHold's tiers (Shared, Shielded, Sealed, Vault); this
// machine's backends and runs read in Observer's own class words (Process
// sandbox, Container, User-space kernel, Virtual machine). Network is
// None, Limited or Open everywhere.

// Observer's isolation class -> SandHold's tier (internal/sandboxremote/
// sandhold/vocab.go classTier).
const CLASS_TIER: Record<string, string> = {
  process: "Shared",
  container: "Shielded",
  userspace_kernel: "Sealed",
  hw_vm: "Vault",
};

/** tierForClass is an isolation class in SandHold's words ("" for none). */
export function tierForClass(cls: string | undefined): string {
  return (cls && CLASS_TIER[cls]) || "";
}

// Observer's own words for an isolation class (lib/sandboxIsolation
// CLASS_LABELS, capitalised for a chip), for this machine's backends.
const CLASS_WORDS: Record<string, string> = {
  process: "Process sandbox",
  container: "Container",
  userspace_kernel: "User-space kernel",
  hw_vm: "Virtual machine",
};

/** classWord is an isolation class in Observer's words ("" for none). */
export function classWord(cls: string | undefined): string {
  return (cls && CLASS_WORDS[cls]) || "";
}

/**
 * isolationWord is a class in the words of where it runs: SandHold's tier
 * on a SandHold node, Observer's class word on this machine.
 */
export function isolationWord(cls: string | undefined, onSandHold: boolean): string {
  return onSandHold ? tierForClass(cls) : classWord(cls);
}

/** tierTitle capitalises a node tier word ("shielded" -> "Shielded"). */
export function tierTitle(tier: string | undefined): string {
  if (!tier) return "";
  return tier.charAt(0).toUpperCase() + tier.slice(1).toLowerCase();
}

// Observer's network tier (sandboxvocab) -> SandHold's network word.
const EGRESS_NETWORK: Record<string, string> = {
  none: "None",
  proxy_only: "Limited",
  internet: "Open",
  host: "Open (host network)",
};

/** networkForEgress is a run's network tier in SandHold's words. */
export function networkForEgress(tier: string | undefined): string {
  if (!tier) return "";
  return EGRESS_NETWORK[tier] ?? tier;
}

/** networkWord capitalises a node network word ("limited" -> "Limited"). */
export function networkWord(n: string): string {
  return tierTitle(n);
}

/**
 * runIsolationWords is a run's isolation and network for the page: the
 * recorded class (SandHold's tier for a run on a SandHold node, Observer's
 * class word for a run on this machine) and network tier.
 */
export function runIsolationWords(r: { isolation_class: string; egress_tier?: string; backend?: string }): {
  isolation: string;
  network: string;
  title: string;
} {
  return {
    isolation: isolationWord(r.isolation_class, r.backend === "sandhold") || r.isolation_class,
    network: networkForEgress(r.egress_tier),
    title: `Observer class: ${r.isolation_class}`,
  };
}

/** durationText is a run's length: "48 s", "14 min", "2 h 5 min". */
export function durationText(seconds: number | undefined): string {
  if (seconds === undefined || seconds < 0) return "";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const m = Math.round(seconds / 60);
  if (m < 60) return `${m} min`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

/** One run of GET /api/terminal/sandbox/runs. */
export type SandboxRun = {
  run_id: string;
  tool: string;
  kind: string;
  launched_at: string;
  ended_at?: string;
  duration_seconds?: number;
  state: string;
  exit_code?: number;
  end_reason?: string;
  backend: string;
  stack?: string[];
  isolation_class: string;
  egress_tier?: string;
  capture_level?: string;
  refused?: number;
  refused_may_be_more?: boolean;
};

/**
 * findingsText is what Observer recorded for a run: the connections its
 * sandbox refused. Empty when nothing is on record, never an invented
 * "nothing found".
 */
export function findingsText(r: SandboxRun): string {
  const n = r.refused ?? 0;
  if (n > 0) {
    const s = `${n} connection${n === 1 ? "" : "s"} refused`;
    return r.refused_may_be_more ? `${s}, maybe more` : s;
  }
  return r.refused_may_be_more ? "connections may have been refused" : "";
}

/** statusText is a run's state in a few words. */
export function statusText(r: SandboxRun): string {
  if (r.state === "running") return "running";
  if (r.state === "abandoned") return "lost (no live terminal)";
  if (r.exit_code !== undefined && r.exit_code !== null) return `ended, exit ${r.exit_code}`;
  return "ended";
}

/** One question of the node's advisor (GET /v1/advise, in its words). */
export type AdviseChoice = { id: string; label: string; means?: string; hosts?: string[] };
export type AdviseQuestion = { id: string; ask: string; choices: AdviseChoice[] };

/** The answers the panel holds: one choice for runs and trust, a set for reach. */
export type AdviseAnswers = { runs: string; trust: string; reach: string[] };

/** adviseReady says whether the two single-choice questions are answered. */
export function adviseReady(a: AdviseAnswers): boolean {
  return a.runs !== "" && a.trust !== "";
}

/**
 * adviseBody is the POST body: the reach choices are package sources by id
 * (the node opens their hosts), extra hosts typed by the person are hosts.
 */
export function adviseBody(
  a: AdviseAnswers,
  extraHosts: string,
): {
  runs: string;
  trust: string;
  reach: { packages: string[]; hosts: string[] };
} {
  const hosts = extraHosts
    .split(/[\s,]+/)
    .map((h) => h.trim().toLowerCase())
    .filter((h) => h !== "");
  return { runs: a.runs, trust: a.trust, reach: { packages: [...a.reach], hosts: [...new Set(hosts)] } };
}

/** nodeError reads the daemon's {error, fix} answer, else the raw text. */
export function nodeError(body: string): { error: string; fix?: string } {
  try {
    const v = JSON.parse(body) as { error?: unknown; fix?: unknown };
    if (typeof v.error === "string" && v.error !== "") {
      return { error: v.error, fix: typeof v.fix === "string" && v.fix !== "" ? v.fix : undefined };
    }
  } catch {
    // not JSON
  }
  return { error: body.trim() || "the request failed" };
}

/** The selection verdict for a row that does not run on this platform. */
export const VERDICT_UNSUPPORTED_PLATFORM = "unsupported_platform";

/**
 * placesGroups splits this machine's backends for the Places column: `here`
 * are the rows that run or can be turned on here, `needsModule` those that
 * wait for a module, `other` those that do not run on this platform at all
 * (folded under "Other platforms"). A row is judged by the verdict it would
 * get once enabled, so a row that is both off and for another platform is
 * "other".
 */
export function placesGroups<T extends { verdict?: string; when_enabled_verdict?: string; available?: boolean }>(
  rows: T[],
  stateOf: (b: T) => string,
): { here: T[]; needsModule: T[]; other: T[] } {
  const out = { here: [] as T[], needsModule: [] as T[], other: [] as T[] };
  for (const b of rows) {
    if (
      !b.available &&
      (b.verdict === VERDICT_UNSUPPORTED_PLATFORM || b.when_enabled_verdict === VERDICT_UNSUPPORTED_PLATFORM)
    ) {
      out.other.push(b);
    } else if (stateOf(b) === "needs_module") {
      out.needsModule.push(b);
    } else {
      out.here.push(b);
    }
  }
  return out;
}

/**
 * The plan box reads the node again on its own: when the panel is shown or
 * the window regains focus, every PLAN_REFRESH_MS while it stays visible,
 * and after a launch the node refused. PLAN_MIN_GAP_MS keeps focus and
 * visibility, which fire together, to one call.
 */
export const PLAN_REFRESH_MS = 5 * 60_000;
export const PLAN_MIN_GAP_MS = 15_000;

/** planRefreshDue says whether the plan may be read again now. */
export function planRefreshDue(lastMs: number, nowMs: number, visible: boolean): boolean {
  return visible && nowMs - lastMs >= PLAN_MIN_GAP_MS;
}

/**
 * planRefusedSince says whether a SandHold launch was refused after the
 * plan was last read: the node's answer may have changed the plan (the
 * usage credit used up, say). Without a time the plan was read, any
 * refused launch counts.
 */
export function planRefusedSince(runs: SandboxRun[], checkedAt?: string): boolean {
  const since = checkedAt ? Date.parse(checkedAt) : NaN;
  return runs.some((r) => {
    if (r.backend !== "sandhold" || !/^launch_refused\b|refused the sandbox/.test(r.end_reason ?? "")) return false;
    const at = Date.parse(r.ended_at ?? r.launched_at);
    return Number.isNaN(since) || Number.isNaN(at) || at > since;
  });
}

/** The query an automatic plan read carries (the daemon's `?auto=1`). */
export const PLAN_AUTO_QUERY = { auto: "1" } as const;

/**
 * PLAN_AUTO_OFF is the daemon's refusal code of an automatic plan read for
 * an org connection: its SandHold use is the organization's, so nothing
 * reads its plan on a timer (the daemon refuses it before building any
 * credential, so no token is exchanged).
 */
export const PLAN_AUTO_OFF = "plan_auto_off";

/**
 * planAutoOn says whether the plan box reads the node on its own: only for
 * a connection that is not the organization's, once the person turned it
 * on by reading the plan (a plan is on record), with the page's confirm
 * token, and not after an automatic read was stopped.
 */
export function planAutoOn(i: { connected: boolean; via?: string; hasPlan: boolean; token: string; stopped: boolean }): boolean {
  return i.connected && i.via !== "org" && i.hasPlan && i.token !== "" && !i.stopped;
}

/**
 * planAutoStops says whether an automatic read's answer stops the reads:
 * the daemon refused it as an org connection's (PLAN_AUTO_OFF), or the
 * plan it read is an org connection's. Either means the connection changed
 * under the open tab (a terminal ran `connect --org`).
 */
export function planAutoStops(a: { code?: unknown; plan?: { org?: boolean } | null }): boolean {
  return a.code === PLAN_AUTO_OFF || !!a.plan?.org;
}

/**
 * planAutoResets says whether a place the tab read again turns the
 * automatic reads back on after a stop: it is a connection that is not the
 * organization's (the person reconnected with a key in the same open tab,
 * or SANDHOLD_API_KEY is set), so a stop an org connection caused no longer
 * holds. An org place, a place with a problem, no connection or no place yet
 * (a reload in flight) keeps the stop until Refresh.
 */
export function planAutoResets(place?: { connected?: boolean; via?: string; problem?: string } | null): boolean {
  return !!place && !!place.connected && !place.problem && place.via !== "org";
}

/** planAutoRefusal reads an automatic read's error body ({} when it is not JSON). */
export function planAutoRefusal(body: string): { code?: unknown; plan?: { org?: boolean } | null } {
  try {
    const v = JSON.parse(body) as unknown;
    return v && typeof v === "object" ? (v as { code?: unknown }) : {};
  } catch {
    return {};
  }
}

/**
 * The Sandboxes tab's shape on this machine, from whether the build
 * compiled the tab (web/compgen SANDBOXES_TAB) and the terminals.sandbox
 * component's state (GET /api/components/state):
 *   - hidden: the tab leaves the strip (no sandbox module in this build);
 *   - off / blocked: the tab shows one notice saying how to turn the
 *     module on (or why it cannot be), and reads nothing else;
 *   - pending: the state is still being read; the tab shows nothing yet;
 *   - unread: the state could not be read; the tab fails open (its reads
 *     run) and says so;
 *   - on: the tab's reads run.
 */
export type SandboxesTabShape = "hidden" | "off" | "blocked" | "pending" | "unread" | "on";

/** The component the tab belongs to. */
export const SANDBOXES_TAB_COMPONENT = "terminals.sandbox";

type ShapeInput = {
  compiledIn: boolean;
  /** The component's state, or undefined when the view has no row. */
  state: string | undefined;
  /** The component state was read (a view is in hand). */
  known: boolean;
  /** The component state read failed. */
  failed: boolean;
};

// SANDBOXES_TAB_SHAPE_RULES, top to bottom; the first that matches wins.
// A failed read fails open to the tab as it was (the convention of
// lib/componentState) and says so ("unread"); a view with no row for the
// component (an older daemon) is the tab as it was.
const SANDBOXES_TAB_SHAPE_RULES: ReadonlyArray<{ when: (i: ShapeInput) => boolean; shape: SandboxesTabShape }> = [
  { when: (i) => !i.compiledIn, shape: "hidden" },
  { when: (i) => i.known && i.state === "absent", shape: "hidden" },
  { when: (i) => i.known && i.state === "blocked", shape: "blocked" },
  { when: (i) => i.known && i.state === "available", shape: "off" },
  { when: (i) => !i.known && !i.failed, shape: "pending" },
  { when: (i) => !i.known && i.failed, shape: "unread" },
];

/** sandboxesTabShape walks SANDBOXES_TAB_SHAPE_RULES. */
export function sandboxesTabShape(i: ShapeInput): SandboxesTabShape {
  for (const r of SANDBOXES_TAB_SHAPE_RULES) if (r.when(i)) return r.shape;
  return "on";
}

/**
 * withoutHiddenSandboxesTab drops the Sandboxes tab from a page's tab ids
 * when its shape is hidden, so the strip and the ?tab= parser never offer
 * it (the default tab is ids[0], never this one).
 */
export function withoutHiddenSandboxesTab<T extends string>(
  tabs: { ids: readonly T[]; labels: Readonly<Record<T, string>> },
  shape: SandboxesTabShape,
): { ids: readonly T[]; labels: Readonly<Record<T, string>> } {
  if (shape !== "hidden" || !tabs.ids.includes("sandboxes" as T)) return tabs;
  return { ids: tabs.ids.filter((id) => id !== "sandboxes"), labels: tabs.labels };
}
