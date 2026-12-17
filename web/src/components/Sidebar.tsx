import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import clsx from "clsx";
import { BookOpen, ChevronLeft, RotateCw, ShieldQuestion, Telescope, X } from "lucide-react";
import { APPS_NAV_IDS, NAV_GROUPS, navGroupsForTrack } from "@/lib/nav";
import { FIRST_RUN_PATH, type FirstRunResponse } from "@/lib/firstRun";
import { useApi } from "@/lib/useApi";
import { filterNavGroups, useGovernance, useGovernanceVisibility } from "@/lib/governance";
import { hiddenNavIds, type GovernancePosture } from "@/lib/visibility";
import { filterNavByComponents } from "@/lib/componentState";
import { useObsRoutesUp } from "@/lib/useObsRoutesUp";
import { navHiddenIds } from "@/lib/appsSeam";
import { APPS_START_NAV_ID, APPS_START_PATH, appsStartNavShown, withAppsStart } from "@/lib/planeaFirstRun";
import { PRODUCT_NAMES } from "@shared/lib/productNames";
import { fmtBytes, fmtCompact } from "@/lib/format";
import { navCounts, NO_NAV_COUNTS, type NavCounts } from "@/lib/navCounts";
import { BrandMark, Icon, LiveDot, Tooltip } from "@/components/primitives";
import { CAPTURE_DOT, liveDotProps, withDotClass } from "@/lib/liveSignals";
import { slideFromX } from "@shared/lib/motion";
import type { StatusSnapshot, SetupClaude, WatcherHealth } from "@/lib/types";
import { WATCHER_LINE_LABEL, WATCHER_LINE_TOOLTIP, watcherLineState } from "@/lib/watcherLine";
import { useMessagesSummary } from "@/lib/useMessagesSummary";
import { navBadge, showMessagesNav } from "@/lib/adminMessages";
import { DisplayControls } from "@/components/TopBar";
import { RestartControl } from "@/components/RestartControl";
import { NavAdvancedToggle } from "@/components/NavAdvanced";
import { layoutNav, readNavOpen, readNavPins, writeNavOpen, writeNavPins } from "@/lib/navLayout";

export function Sidebar({
  open = false,
  onClose,
}: {
  // open/onClose drive the mobile (< lg) overlay drawer. On desktop the
  // sidebar is a static sibling and these are inert.
  open?: boolean;
  onClose?: () => void;
} = {}) {
  // Live-capture refresh: 5s on the status snapshot, so the sidebar's nav
  // counts follow fresh activity within seconds. Note the 5s is the POLL
  // cadence, not the freshness guarantee — the daemon memoizes /api/status
  // for ~15s because it is an unfiltered scan of every table, so on a large
  // database a count can lag reality by up to ~20s. Fine for badges; do not
  // build anything that needs to-the-second accuracy on these numbers.
  //
  // The nav reads only the badge counts, selected by value, so a poll that
  // moves only the per-request fields (uptime) re-renders nothing here; the
  // footer (which shows uptime) subscribes to the full payload itself.
  const counts = useApi<StatusSnapshot, NavCounts>(
    "/api/status",
    undefined,
    [],
    { refreshMs: 5000, select: navCounts },
  ).data ?? NO_NAV_COUNTS;
  const setupClaude = useApi<SetupClaude>("/api/setup/claude");
  // Watcher health (P1.7): behind/orphan/misroute counts only — a
  // slow 60s cadence is plenty for a lag signal.
  const watcherHealth = useApi<WatcherHealth>("/api/health/watcher", undefined, [], {
    refreshMs: 60000,
  });
  // Governed nodes (enrolled + granted dashboard.visibility authority)
  // may have nav sections hidden by their organization — a no-op on
  // an ordinary solo node (gov.data is {active: false, ...} or null
  // while loading, both of which filterNavGroups passes through
  // unchanged).
  const gov = useGovernance();
  // Filtering fails CLOSED until the posture is known (Sol A4-05): only the
  // floor pages are listed while /api/governance is pending or failing.
  const visibility = useGovernanceVisibility();
  // Pages of components that are not active on this machine, and the AI
  // Apps pages while their routes do not answer, stay in the nav (apps seam
  // contract 2.9, D8): a visit renders an empty state that says why and
  // what to do (NotInstalled, the AI apps route guard), never a missing
  // page. Messages shows only on an enrolled node (D-695): until the
  // summary says so, or when it cannot be read, the item stays out.
  const messages = useMessagesSummary().data;
  const navHidden = navHiddenIds({ messagesShown: showMessagesNav(messages) });
  const governed = filterNavGroups(NAV_GROUPS, visibility.gov);
  const filtered = filterNavByComponents(governed, navHidden);
  // While the posture is pending or failing the nav fails closed (above);
  // the access row says so and counts the pages waiting on it, instead of
  // the nav silently shrinking (L-266 item 1).
  const accessWaiting =
    visibility.posture === "ready" ? 0 : navItemCount(filterNavByComponents(NAV_GROUPS, navHidden)) - navItemCount(filtered);
  // The persistent AI Apps item (review E-71): while the AI Apps pages are
  // not in the nav it stands in for their group and opens the first-run
  // page, after "Not now" too; never where the organization hides them.
  const orgHidesApps = !governed.some((g) => g.items.some((it) => APPS_NAV_IDS.includes(it.id)));
  const placed = appsStartNavShown(useObsRoutesUp(), orgHidesApps)
    ? withAppsStart(NAV_GROUPS, filtered, {
        id: "apps",
        label: PRODUCT_NAMES.planea_local,
        items: [{ id: APPS_START_NAV_ID, label: PRODUCT_NAMES.planea, path: APPS_START_PATH, icon: Telescope }],
      })
    : filtered;
  // The getting-started track (first-run plan revision 2, 2.4): for apps or
  // both, the AI Apps group moves to the top. Order only; the daemon decides
  // the track (the brief first-run read, shared with the Overview surface).
  const track = useApi<FirstRunResponse, string | null>(FIRST_RUN_PATH, { brief: "1" }, [], {
    select: (d) => d.plane?.track ?? null,
  }).data;
  const navGroups = navGroupsForTrack(placed, track);
  const messagesBadge = navBadge(messages);
  // The sidebar lists a short main set and folds the rest under Advanced
  // (lib/navLayout.ts decides placement; the page table and the filters
  // above are unchanged). What a person unfolds or keeps in the main list is
  // remembered in this browser.
  const { pathname } = useLocation();
  const [advancedOpen, setAdvancedOpen] = useState<boolean>(readNavOpen);
  const [pins, setPins] = useState<string[]>(readNavPins);
  const layout = layoutNav(navGroups, { pins, open: advancedOpen, pathname });
  function toggleAdvanced() {
    setAdvancedOpen((v) => {
      writeNavOpen(!v);
      return !v;
    });
  }
  function pinNav(id: string, pinned: boolean) {
    setPins((cur) => {
      const next = pinned ? [...cur.filter((p) => p !== id), id] : cur.filter((p) => p !== id);
      writeNavPins(next);
      return next;
    });
  }
  // Desktop (lg+) icon-only rail collapse. The pref is persisted in
  // localStorage ("1"/"0", ProcessesSection pattern) and only bites at
  // lg+ — the mobile drawer keeps full width + labels regardless (the
  // collapsed classes are all `lg:` variants). The unused
  // --sidebar-w-collapsed token (tokens.css) is wired here at last.
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem("sb_nav_collapsed") === "1";
    } catch {
      return false;
    }
  });
  // Collapse motion, transform/opacity only: the rail's WIDTH switches in
  // one frame (one layout and one chart resize instead of a width tween that
  // re-laid-out the whole page, and every ResponsiveContainer chart, on each
  // frame). The visible motion is (1) the content column sliding from where
  // it was to where it now sits (FLIP, compositor-only; the column is the
  // aside's next sibling, <main> in App.tsx), (2) the labels fading in with a
  // short slide on expand (sb-nav-reveal, only after a toggle so a page load
  // never replays it) and (3) the chevron rotating. All three honour
  // prefers-reduced-motion.
  const asideRef = useRef<HTMLElement>(null);
  const flipFrom = useRef<number | null>(null);
  const [toggled, setToggled] = useState(false);
  const reveal = toggled && !collapsed ? "sb-nav-reveal" : undefined;
  useLayoutEffect(() => {
    const from = flipFrom.current;
    flipFrom.current = null;
    const col = asideRef.current?.nextElementSibling;
    if (from != null && col instanceof HTMLElement) slideFromX(col, from);
  }, [collapsed]);
  function toggleCollapsed() {
    const col = asideRef.current?.nextElementSibling;
    flipFrom.current = col instanceof HTMLElement ? col.getBoundingClientRect().left : null;
    setToggled(true);
    setCollapsed((v) => {
      const next = !v;
      try {
        localStorage.setItem("sb_nav_collapsed", next ? "1" : "0");
      } catch {
        /* ignore — persistence is best-effort */
      }
      return next;
    });
  }
  return (
    <>
      {/* Backdrop — only on mobile while the drawer is open. Tapping it
          closes the drawer. Hidden entirely at lg+ (static sidebar). */}
      {open && (
        <div
          className="fixed inset-0 z-30 bg-black/50 lg:hidden"
          aria-hidden
          onClick={onClose}
        />
      )}
      <aside
        ref={asideRef}
        id="app-sidebar"
        className={clsx(
          "flex w-[var(--sidebar-w)] shrink-0 flex-col border-r border-line-1 bg-bg-1",
          // Mobile: fixed overlay drawer that slides in from the left.
          // Desktop (lg+): a normal static flex sibling, always visible.
          // Only transform animates (the mobile slide); the desktop collapse
          // snaps the width and slides the content column instead (above).
          "fixed inset-y-0 left-0 z-40 transition-transform duration-200 ease-out lg:static lg:z-auto lg:translate-x-0",
          open ? "translate-x-0" : "-translate-x-full",
          // Collapse is desktop-only: shrink to the icon rail at lg+ while
          // the mobile drawer keeps the full 220px.
          collapsed && "lg:w-[var(--sidebar-w-collapsed)]",
        )}
      >
        <Brand onClose={onClose} collapsed={collapsed} reveal={reveal} />
        {/* The nav scrolls when the window is shorter than the full list
            (at 1440x900 the Configure group sits below the fold). The bottom
            fade says "more below" instead of a row that looks cut off, and
            pb-8 keeps the last row clear of the fade once scrolled to the
            end (T-803). */}
        <nav
          className="flex flex-1 flex-col overflow-y-auto px-3 pb-8 pt-4"
          style={{
            maskImage: "linear-gradient(to bottom, black calc(100% - 28px), transparent)",
            WebkitMaskImage: "linear-gradient(to bottom, black calc(100% - 28px), transparent)",
          }}
        >
          {visibility.posture !== "ready" && (
            <GovernanceAccessRow
              posture={visibility.posture}
              waiting={accessWaiting}
              onRetry={visibility.reload}
              collapsed={collapsed}
            />
          )}
          {layout.sections.map((g, gi) => (
            <div
              key={g.id}
              className={clsx(
                g.tier === "advanced" ? "mb-3" : "mb-5",
                // The account and settings strip sits at the bottom of the
                // list when there is room, and scrolls with it when not.
                g.tier === "foot" && "mt-auto border-t border-line-1 pt-3",
              )}
            >
              {g.toggle && (
                <NavAdvancedToggle
                  open={advancedOpen}
                  onToggle={toggleAdvanced}
                  folded={layout.folded}
                  choices={layout.choices}
                  onPin={pinNav}
                  collapsed={collapsed}
                  reveal={reveal}
                />
              )}
              <div
                className={clsx(
                  "mb-2 px-2 text-[10px] font-semibold uppercase tracking-[0.08em] text-fg-3",
                  // The main list and the bottom strip carry no heading.
                  g.label === "" && "hidden",
                  // Group labels are noise on the icon rail — hide at lg+
                  // when collapsed; the mobile drawer still shows them.
                  collapsed && "lg:hidden",
                  reveal,
                )}
              >
                {g.label}
              </div>
              {/* On the icon rail a rule takes the label's place, so the
                  groups (and the AI apps plane, labelled in its tooltip)
                  stay apart (L-266 item 1). */}
              {collapsed && gi > 0 && g.label !== "" && (
                <Tooltip content={g.label} side="right">
                  <div
                    aria-hidden
                    data-testid={`nav-rail-rule-${g.id}`}
                    className={clsx(
                      "mx-2 mb-2 hidden h-px lg:block",
                      g.id === "apps" ? "bg-info/60" : "bg-line-2",
                    )}
                  />
                </Tooltip>
              )}
              {g.items.map((it) => (
                // Collapsed-rail affordance: a themed tooltip (side="right"
                // reads naturally on a left rail) shows the label only when
                // the rail is collapsed; the expanded rail stays tooltip-free
                // (content={null} makes Tooltip a no-op passthrough).
                <Tooltip
                  key={it.id}
                  content={collapsed ? it.label : null}
                  side="right"
                >
                  <NavLink
                    to={it.path}
                    end={it.path === "/"}
                    onClick={onClose}
                    data-tour={`nav-${it.id}`}
                    className={({ isActive }) =>
                      clsx(
                        "group relative flex items-center gap-2 rounded-2 px-2 py-1.5 text-[12.5px] transition-colors",
                        collapsed && "lg:justify-center",
                        isActive
                          ? "bg-bg-3 text-fg-0"
                          : "text-fg-2 hover:bg-bg-2 hover:text-fg-1",
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {/* Active indicator: a 2px accent bar pinned to the
                            row's left edge. It sits inside the row box, so it
                            follows the row on the collapsed rail too. */}
                        {isActive && (
                          <span
                            aria-hidden
                            className="absolute inset-y-1 left-0 w-[2px] rounded-pill bg-accent"
                          />
                        )}
                        <Icon
                          icon={it.icon}
                          size={14}
                          className={clsx(
                            "shrink-0 transition-colors",
                            isActive
                              ? "text-accent"
                              : "text-fg-3 group-hover:text-fg-2",
                          )}
                        />
                        <span
                          className={clsx("flex-1 truncate", collapsed && "lg:hidden", reveal)}
                        >
                          {it.label}
                        </span>
                        {it.id === "messages" && messagesBadge && (
                          <span
                            title={`${messagesBadge} unread from your admins`}
                            aria-label={`${messagesBadge} unread from your admins`}
                            className={clsx(
                              "shrink-0 rounded-pill bg-accent px-1.5 text-center font-mono text-[10px] font-semibold leading-4 tabular-nums text-accent-on",
                              collapsed && "lg:absolute lg:right-1 lg:top-0.5 lg:px-1",
                            )}
                          >
                            {messagesBadge}
                          </span>
                        )}
                        {counts[it.id] && (
                          // Most gutter numbers are ALL-TIME totals, while the
                          // pages window their tables (T-803: "Sessions 5.2K"
                          // here beside "1,871" on the 30-day Sessions table);
                          // Live, Overview and Code security count something
                          // else. Each badge's title says what it counts, for
                          // screen readers and on hover (lib/navCounts).
                          <span
                            title={counts[it.id].title}
                            aria-label={counts[it.id].title}
                            className={clsx(
                              "shrink-0 font-mono text-[10px] tabular-nums text-fg-4",
                              collapsed && "lg:hidden",
                              reveal,
                            )}
                          >
                            {fmtCompact(counts[it.id].value)}
                          </span>
                        )}
                      </>
                    )}
                  </NavLink>
                </Tooltip>
              ))}
            </div>
          ))}
        </nav>
        {/* Guide (T23, Rahul 2026-12-08: "We should host the guides on the web
            ui"): the dashboard guide, a plain same-origin page the server
            serves from the embed (docs/guide-site/dashboard.md), not an SPA
            route, so a full page load. */}
        <Tooltip content="Guide: the dashboard step by step" side="right">
          <a
            href="/guide/"
            className={clsx(
              "flex items-center gap-2 border-t border-line-1 px-3 py-2 text-[12px] text-fg-2 transition-colors hover:bg-bg-2 hover:text-fg-1",
              collapsed && "lg:justify-center",
            )}
          >
            <span className="grid h-6 w-6 shrink-0 place-items-center">
              <Icon icon={BookOpen} size={14} />
            </span>
            <span className={clsx(collapsed && "lg:hidden", reveal)}>Guide</span>
          </a>
        </Tooltip>
        {/* Below sm the top bar gives the theme's room to the page, so the
            theme lives here too; at sm and up the bar carries it. Compact
            is a switch in Settings, Appearance (L-266 item 7). */}
        <div
          className={clsx(
            "flex items-center justify-between gap-2 border-t border-line-1 px-3 py-2 sm:hidden",
            // The collapsed rail has no room for it; the drawer still shows it.
            collapsed && "lg:hidden",
          )}
        >
          <span className="text-[11px] text-fg-3">Theme</span>
          <DisplayControls />
        </div>
        {/* Restart (L-495): the top bar's Restart control, which the bar has
            no room for below sm. */}
        <div
          className={clsx(
            "border-t border-line-1 px-3 py-2 sm:hidden",
            collapsed && "lg:hidden",
          )}
        >
          <RestartControl variant="drawer" />
        </div>
        {/* Desktop-only collapse toggle — always reachable (visible in
            both expanded and collapsed states). Centered on the rail
            when collapsed; labeled when expanded. */}
        <Tooltip
          content={collapsed ? "Expand navigation" : "Collapse navigation"}
          side="right"
        >
          <button
            type="button"
            onClick={toggleCollapsed}
            aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
            aria-expanded={!collapsed}
            aria-controls="app-sidebar"
            className={clsx(
              "hidden items-center gap-2 border-t border-line-1 px-3 py-2 text-[11px] text-fg-3 transition-colors hover:bg-bg-2 hover:text-fg-1 lg:flex",
              collapsed && "lg:justify-center",
            )}
          >
            <span className="grid h-6 w-6 shrink-0 place-items-center">
              <Icon
                icon={ChevronLeft}
                size={14}
                className={clsx(
                  "transition-transform duration-base ease-out",
                  collapsed && "rotate-180",
                )}
              />
            </span>
            {!collapsed && <span className={reveal}>Collapse</span>}
          </button>
        </Tooltip>
        {/* Governed-node notice — persistent, never a silent absence.
            Only renders when this machine is actually governed AND
            pages were actually hidden, so it never appears on a solo
            node. Hidden at lg+ when collapsed for the same overflow
            reason as Foot below. */}
        {hiddenNavIds(gov.data).length > 0 && (
          <NavLink
            to="/privacy"
            onClick={onClose}
            className={clsx(
              "block border-t border-line-1 px-4 py-2 text-[10.5px] text-fg-3 hover:bg-bg-2 hover:text-fg-1",
              collapsed && "lg:hidden",
            )}
          >
            {gov.data?.online?.kind === "personal"
              ? "Some pages are hidden by your personal dashboard"
              : "Some pages are hidden by your organization"}
          </NavLink>
        )}
        {/* Footer detail overflows the 56px rail — hide it at lg+ when
            collapsed. The mobile drawer (always full width) keeps it. */}
        <div className={clsx(collapsed && "lg:hidden", reveal)}>
          <Foot
            setup={setupClaude.data}
            watcher={watcherHealth.data}
          />
        </div>
      </aside>
    </>
  );
}

// navItemCount counts the pages of a nav.
function navItemCount(groups: readonly { items: readonly unknown[] }[]): number {
  return groups.reduce((n, g) => n + g.items.length, 0);
}

/**
 * GovernanceAccessRow is the nav's visible "checking" state (L-266 item 1):
 * while this machine's page visibility (/api/governance) is pending or
 * failing, the nav lists only the pages that never wait on it (fail-closed,
 * Sol A4-05). The row says so, counts the pages waiting, and on a failure
 * offers Retry, which re-reads /api/governance.
 */
export function GovernanceAccessRow({
  posture,
  waiting,
  onRetry,
  collapsed = false,
}: {
  posture: Exclude<GovernancePosture, "ready">;
  waiting: number;
  onRetry: () => void;
  collapsed?: boolean;
}) {
  const failed = posture === "unavailable";
  const title = failed ? "Couldn't load access" : "Checking access…";
  const pages = `${waiting} page${waiting === 1 ? "" : "s"}`;
  const detail = failed
    ? `${pages} stay hidden until it loads.`
    : `${pages} appear once it answers.`;
  return (
    <div
      role="status"
      data-testid={failed ? "nav-access-failed" : "nav-access-pending"}
      className={clsx(
        "mb-4 rounded-2 border px-2 py-1.5 text-[11px]",
        failed ? "border-warn/40 bg-warn-soft" : "border-line-2 bg-bg-2",
        collapsed && "lg:border-0 lg:bg-transparent lg:p-0",
      )}
    >
      {/* The icon rail keeps one icon (its tooltip carries the words);
          the drawer and the expanded rail show the row. */}
      <Tooltip content={collapsed ? `${title} ${detail}` : null} side="right">
        <button
          type="button"
          onClick={failed ? onRetry : undefined}
          disabled={!failed}
          aria-label={failed ? `${title}. Retry` : title}
          className={clsx(
            "hidden h-7 w-full place-items-center rounded-2 text-fg-3 hover:bg-bg-2 disabled:cursor-default",
            collapsed && "lg:grid",
            failed && "text-warn",
          )}
        >
          <Icon icon={failed ? ShieldQuestion : RotateCw} size={14} className={failed ? undefined : "animate-spin motion-reduce:animate-none"} />
        </button>
      </Tooltip>
      <div className={clsx("flex items-start gap-2", collapsed && "lg:hidden")}>
        <Icon
          icon={failed ? ShieldQuestion : RotateCw}
          size={13}
          className={clsx("mt-px shrink-0", failed ? "text-warn" : "animate-spin text-fg-3 motion-reduce:animate-none")}
        />
        <div className="min-w-0 flex-1">
          <div className={clsx("font-medium", failed ? "text-warn" : "text-fg-1")}>{title}</div>
          <div className="text-[10.5px] text-fg-3">{detail}</div>
        </div>
        {failed && (
          <button
            type="button"
            onClick={onRetry}
            data-testid="nav-access-retry"
            className="sb-press shrink-0 rounded-2 border border-line-2 bg-bg-1 px-1.5 py-0.5 text-[10.5px] font-medium text-fg-1 hover:bg-bg-3"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  );
}

function Brand({
  onClose,
  collapsed = false,
  reveal,
}: {
  onClose?: () => void;
  collapsed?: boolean;
  reveal?: string;
}) {
  return (
    <div
      className={clsx(
        "flex h-[var(--header-h)] items-center gap-2 border-b border-line-1 px-4",
        // Center the logo on the icon rail (lg+ collapsed); the mobile
        // drawer keeps the full brand row.
        collapsed && "lg:justify-center lg:gap-0 lg:px-2",
      )}
    >
      {/* The superbased wordmark, matching the marketing site's .sb-brand:
          the two-square U+259E mark in Blueprint (the shared SVG BrandMark,
          so it never falls back to an OS font), then lowercase "superbased"
          in the mono face. The standalone glyph - NOT a badge box. */}
      <BrandMark size={17} className="shrink-0" />
      <div
        className={clsx(
          "flex flex-col leading-tight",
          collapsed && "lg:hidden",
          reveal,
        )}
      >
        <b className="font-mono text-[15px] font-medium tracking-tight text-fg-0">
          superbased
        </b>
      </div>
      {/* Close button — mobile drawer only. */}
      <button
        type="button"
        onClick={onClose}
        aria-label="Close navigation"
        className="ml-auto grid h-7 w-7 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-3 hover:bg-bg-3 hover:text-fg-0 lg:hidden"
      >
        <Icon icon={X} size={14} />
      </button>
    </div>
  );
}

function Foot({
  setup,
  watcher,
}: {
  setup: SetupClaude | null;
  watcher: WatcherHealth | null;
}) {
  // The footer shows uptime / db size / last activity, so it reads the full
  // status payload (the Sidebar above keeps the 5 s poll alive). Its
  // "last activity Xs ago" walks on its own 5 s tick between fetches.
  const status = useApi<StatusSnapshot>("/api/status").data;
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const id = window.setInterval(() => setTick((t) => t + 1), 5000);
    return () => window.clearInterval(id);
  }, []);
  void tick;
  // The watcher line follows the watcher itself (watcher_running on the
  // watcher-health payload), not the Claude Code proxy-route setup
  // status it used to borrow (T-585).
  const watcherState = watcherLineState(watcher);
  // Watcher-lag signal (P1.7): transcripts the watcher is behind on
  // risk dropped capture; misroute/orphan cursors mean rows silently
  // not landing. Surface a warn line the moment either is non-zero.
  //
  // Both counts arrive already filtered by cursor semantics: rows
  // whose saved cursor is a SQLite watermark, whose store is
  // encrypted, or which never emit actions by design are excluded
  // server-side (they're still listed in `files` with a cursor_kind +
  // excluded_reason). Without that filter these numbers were
  // dominated by files the recovery flow can never close, so the warn
  // line could never go away — see help "glossary.watcher_lag".
  const lagging = (watcher?.behind_count ?? 0) > 0;
  const misrouted = (watcher?.suspected_misrouted_count ?? 0) > 0;
  return (
    <div className="border-t border-line-1 px-4 py-3 text-[11px] text-fg-3">
      <Tooltip maxWidth={300} content={WATCHER_LINE_TOOLTIP[watcherState]}>
        <div tabIndex={0} className="mb-0.5 flex items-center gap-1.5 text-fg-2 focus:outline-none">
          <LiveDot
            {...withDotClass(
              liveDotProps(
                CAPTURE_DOT,
                watcherState === "active" ? "active" : watcherState === "off" ? "paused" : "absent",
              ),
              "h-1.5 w-1.5 shrink-0",
            )}
          />
          {WATCHER_LINE_LABEL[watcherState]}
          {setup?.proxy_port ? (
            <>
              {" · "}
              <span className="font-mono text-fg-3">proxy :{setup.proxy_port}</span>
            </>
          ) : null}
        </div>
      </Tooltip>
      {(lagging || misrouted) && (
        <Tooltip
          maxWidth={320}
          content={
            (lagging
              ? `Watcher is behind on ${watcher!.behind_count} append-only transcript(s) (${fmtBytes(watcher!.behind_total_bytes)} unread) - recent activity may not be captured yet. A rescan (Settings → Backfill) catches up if it persists. `
              : "") +
            (misrouted
              ? `${watcher!.suspected_misrouted_count} transcript(s) look misrouted (cursor at EOF, zero rows emitted). `
              : "") +
            "Files whose cursor is a SQLite watermark, whose store is encrypted, or that only ever carry tokens are excluded from both counts - that comparison can't close, so counting it would pin this warning on forever."
          }
        >
          {/* tabIndex={0} makes the warning keyboard-focusable so the Tooltip
              (which opens on focus) is reachable without a pointer. */}
          <div tabIndex={0} className="mb-0.5 flex items-center gap-1.5 text-[10px] text-warn">
            <LiveDot tone="warn" still className="h-1.5 w-1.5 shrink-0" />
            {lagging && <>behind {watcher!.behind_count} file{watcher!.behind_count === 1 ? "" : "s"}</>}
            {lagging && misrouted && " · "}
            {misrouted && <>{watcher!.suspected_misrouted_count} misrouted</>}
          </div>
        </Tooltip>
      )}
      {status && (
        // The schema version is a support detail: it rides the tooltip, not
        // the line (T-803). The database size stays visible: it is the
        // disk Observer uses on this machine.
        <Tooltip content={`Database schema version ${status.schema_version}`}>
          <div tabIndex={0} className="font-mono text-[10px] text-fg-4 focus:outline-none">
            {status.db_size_bytes != null ? <>database {fmtBytes(status.db_size_bytes)}</> : <>database</>}
            {status.uptime_seconds != null && status.uptime_seconds > 0 && (
              <> · up {fmtUptime(status.uptime_seconds)}</>
            )}
          </div>
        </Tooltip>
      )}
      {status?.last_action_at && (
        <div className="font-mono text-[10px] text-fg-4">
          last activity {fmtRelative(status.last_action_at)} ago
        </div>
      )}
    </div>
  );
}

function fmtUptime(sec: number): string {
  if (sec < 3600) return `${Math.max(1, Math.floor(sec / 60))}m`;
  const hr = Math.floor(sec / 3600);
  if (hr < 48) return `${hr}h`;
  return `${Math.floor(hr / 24)}d`;
}

function fmtRelative(iso: string): string {
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "-";
  const sec = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h`;
  return `${Math.floor(hr / 24)}d`;
}
