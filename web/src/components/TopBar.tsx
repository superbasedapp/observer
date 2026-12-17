import { useEffect, useState } from "react";
import { Link as RouterLink, useLocation } from "react-router-dom";
import clsx from "clsx";
import {
  ArrowUp,
  CircleHelp,
  Download,
  ExternalLink,
  Menu,
  RefreshCw,
  UserRound,
  X,
} from "lucide-react";
import { NAV_GROUPS, PLANE_HOME, PLANE_LABEL, planeForPath, type Plane } from "@/lib/nav";
import { navCrumb } from "@/lib/navLayout";
import { exportTargetFor } from "@/lib/exportTarget";
import { exportJSONText } from "@/lib/costExport";
import { useFilters, windowParams } from "@/lib/filters";
import { nodeTabCrumb } from "@/lib/pageTabRoutes";
import { useApi, useApiActivity } from "@/lib/useApi";
import { fmtDuration } from "@/lib/format";
import { useTheme } from "@/lib/theme";
import { ThemeToggle as SharedThemeToggle } from "@shared/primitives/ThemeToggle";
import type { EnrolmentStatus, SetupClaude, StatusSnapshot } from "@/lib/types";
import { isUpdateAvailable, useUpdateCheck } from "@/lib/version";
import { npmUpdateCommand } from "@/lib/npmCommand";
import { useHostOS } from "@/lib/keyPlatform";
import { Icon, LiveDot, Tooltip } from "@/components/primitives";
import { OpenInBrowser } from "@shared/primitives/PageLinkTools";
import {
  ACTIVITY_DOT,
  CAPTURE_DOT,
  CLOUD_SIGN_IN_DOT,
  liveDotProps,
  withDotClass,
} from "@/lib/liveSignals";
import { topBarAccountView } from "@/lib/getStarted";
import { useConnectHandoff } from "@/lib/useConnectHandoff";
import { useAccount, useConnectFlow } from "@/lib/useConnectFlow";
import { capturePillView, type CapturePillState } from "@/lib/capturePill";
import { InstanceSwitcher } from "@/components/InstanceSwitcher";
import { RemoteMachineChip } from "@/components/RemoteMachineChip";
import { NotificationBell } from "@/components/NotificationBell";
import { avatarInitials, identityLabel, type MeMachine } from "@/lib/you";
import { PhoneTerminalButton } from "@/components/LaunchDock";
import { RibbonChip } from "@/components/ribbon/RibbonChip";
import { TOPBAR_WIDE_CHIP_CLASS, TOPBAR_WIDE_TEXT_CLASS } from "@/lib/topBarWidths";
import { RestartControl } from "@/components/RestartControl";

// `dashboard-refresh` is a window-level CustomEvent that useApi
// listens for to re-fire its fetch. TopBar's Refresh button is the
// only emitter for now; later we may add a per-window-blur retry.
export const REFRESH_EVENT = "dashboard-refresh";


export function TopBar({
  onHelp,
  onMenu,
}: {
  onHelp?: () => void;
  // onMenu opens the mobile nav drawer (< lg). Renders a hamburger.
  onMenu?: () => void;
}) {
  const { pathname, search } = useLocation();
  // The open page tab is the breadcrumb's last segment (lib/pageTabRoutes.ts,
  // the table the command palette reads too); a default tab adds nothing.
  const tabLabel = nodeTabCrumb(pathname, search);
  // The first segment is the page's Advanced sub-group; a page in the
  // sidebar's main list or bottom strip stands alone (lib/navLayout.ts).
  const group = navCrumb(NAV_GROUPS, pathname);
  const item = group?.item;
  // The plane crumb (L-266 item 1): which half of the dashboard this page
  // belongs to, at every width.
  const plane = planeForPath(pathname);
  // Live-capture refresh: 5s on the lightweight status surface so the
  // header's "last seen" and counters stay current. Setup config is
  // static; no refresh.
  // The header reads two fields; select them so a poll that only moves the
  // per-request fields (uptime) does not re-render the header.
  const status = useApi<StatusSnapshot, TopBarStatus>("/api/status", undefined, [], {
    refreshMs: 5000,
    select: selectTopBarStatus,
  });
  const setup = useApi<SetupClaude>("/api/setup/claude");
  const lastSeen = status.data?.last_action_at;

  function refresh() {
    window.dispatchEvent(new CustomEvent(REFRESH_EVENT));
  }

  // Export downloads the page's own data with the filters the page shows
  // (lib/exportTarget.ts, one table); a page with nothing to export says so
  // instead of downloading the status snapshot.
  const { win, customRange, tool, project, model } = useFilters();
  const exportTarget = exportTargetFor(pathname, search, {
    window: windowParams(win, customRange),
    tool,
    project,
    model,
  });
  const exportNone = "none" in exportTarget ? exportTarget.none : null;
  const [exportError, setExportError] = useState<string | null>(null);
  useEffect(() => setExportError(null), [pathname, search]);

  async function exportCurrent() {
    if ("none" in exportTarget) return;
    setExportError(null);
    try {
      const res = await fetch(exportTarget.url);
      if (!res.ok) {
        // A refused read (a hidden page, a local-only route on a remote
        // view) is reported, never downloaded as if it were the data.
        setExportError(`Export failed (HTTP ${res.status})`);
        return;
      }
      // The download follows the developer cost display (T-204): in the
      // token-usage view its dollar fields are left out (lib/costExport).
      const blob = new Blob([exportJSONText(await res.text())], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${item?.id ?? "data"}-${new Date()
        .toISOString()
        .slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setExportError(e instanceof Error ? `Export failed: ${e.message}` : "Export failed");
    }
  }

  return (
    <header className="flex h-[var(--header-h)] items-center justify-between gap-3 border-b border-line-1 bg-bg-1 px-3 sm:px-5">
      {/* The breadcrumb side takes the room that is left and truncates
          first; the status side never wraps or shrinks (demo bug #10: at
          1,600 px the chips wrapped onto two lines - "last / activity",
          "Enrolled in / localhost:8443" - while the breadcrumb was cut to
          "Securi... / Prompt gu..."). */}
      <div className="flex min-w-0 flex-1 items-center gap-2 text-[12px] text-fg-3">
        {onMenu && (
          <button
            type="button"
            onClick={onMenu}
            aria-label="Open navigation"
            className="grid h-7 w-7 shrink-0 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-2 hover:bg-bg-3 hover:text-fg-0 lg:hidden"
          >
            <Icon icon={Menu} size={15} />
          </button>
        )}
        <div className="flex min-w-0 items-center gap-2 whitespace-nowrap">
          <PlaneCrumb plane={plane} />
          {group && (
            // Below sm only the plane crumb shows: the page names itself in
            // its own header, and at 375 px the title had no room beside the
            // bar's buttons.
            <span className="hidden min-w-0 items-center gap-2 sm:flex">
              {/* The group label waits for 2xl (1,536 px): below it the
                  status chips leave the breadcrumb too little room, and the
                  label cut the page's own name ("Overvi...", "Code s..." at
                  1,440 px, e2e finding n4; U-32 follow-up at 1,195 px). The
                  page name is the segment that must fit. The AI apps group's
                  label is the plane crumb already, so it is not repeated; a page
                  in the main list or bottom strip has no group (fork,
                  lib/navLayout.ts). */}
              {group.label !== "" && group.id !== "apps" && (
                <>
                  <span className={BREADCRUMB_GROUP_CLASS} data-testid="crumb-group">
                    {group.label}
                  </span>
                  <span className={BREADCRUMB_GROUP_CLASS}>/</span>
                </>
              )}
              {tabLabel ? (
                <>
                  <RouterLink to={pathname} className="truncate hover:text-fg-1">
                    {item?.label ?? "-"}
                  </RouterLink>
                  <span>/</span>
                  <b className="truncate text-fg-1">{tabLabel}</b>
                </>
              ) : (
                <b className="truncate text-fg-1">{item?.label ?? "-"}</b>
              )}
            </span>
          )}
        </div>
        <RemoteMachineChip />
      </div>
      <div className="flex shrink-0 items-center gap-1.5 whitespace-nowrap text-[11px] text-fg-3 sm:gap-2">
        {/* The live ribbon's chip (components/ribbon): "No agent running ·
            Start one" when nothing is live, "N live" when the strip under
            the bar is folded away. Renders nothing when the ribbon is off or
            the org hid the Live page. Below sm the idle chip is hidden: the
            phone's New terminal button beside the bell starts one, and at
            375 px the chip pushed the bar about 60 px past the screen edge
            (U-32). The live chip stays: it is the phone's way to /live. */}
        <span className="contents max-sm:[&>[data-state=idle]]:hidden">
          <RibbonChip />
        </span>
        {/* Secondary status + Export — hidden on phones (< md) to keep
            the header uncluttered; the drawer + Refresh stay reachable.
            Between md and xl the column is too narrow for every chip (at
            1,024 px they ran about 100 px past the edge and gave the page a
            horizontal scrollbar, 2026-11-06), so the lowest-value ones
            (last activity, the cloud chip, density, the link tools) wait.
            Last activity waits for 1,600 px (lib/topBarWidths.ts): below
            it the page name had no room (v1.45.0 e2e Minor 3). */}
        <div className="hidden items-center gap-2 md:flex">
          <span className={TOPBAR_WIDE_CHIP_CLASS}>
            <LastActivity iso={lastSeen} />
          </span>
          <UpdateAvailablePill current={status.data?.version} />
          <CaptureStatePill setup={setup.data} />
          {/* Instance switcher — renders nothing unless the operator has
              configured [[terminal.ssh.profiles]], so a solo install's header
              is unchanged. */}
          <InstanceSwitcher />
          <div className="mx-1 h-4 w-px bg-line-2" />
          {exportError && (
            <span role="status" className="text-[11px] text-danger">
              {exportError}
            </span>
          )}
          <Tooltip content={exportNone ?? "Export the current page's data as JSON, with the filters in view"}>
            <button
              type="button"
              onClick={exportCurrent}
              aria-disabled={exportNone != null}
              aria-label={exportNone ? `Export: ${exportNone}` : "Export the current page's data as JSON"}
              className={clsx(
                "flex h-7 items-center gap-1.5 rounded-2 border border-line-2 bg-bg-2 px-2.5 text-[11px]",
                exportNone ? "cursor-not-allowed text-fg-4" : "text-fg-2 hover:bg-bg-3 hover:text-fg-0",
              )}
            >
              <Icon icon={Download} size="xs" />
              Export
            </button>
          </Tooltip>
        </div>
        {/* The account control (Getting started v2): Sign in, or where this
            machine is connected with Open online, at EVERY width. It
            replaced the widest-only sentence chip, the enrolment chip and
            the cloud sign-in chip. */}
        <AccountControl />
        <Tooltip content="Reload data on every visible card">
          <button
            type="button"
            onClick={refresh}
            className="sb-press flex h-7 items-center gap-1.5 rounded-2 bg-accent px-2.5 text-[11px] font-semibold text-accent-on hover:bg-accent-strong"
          >
            {/* Spins while any foreground request is in flight, so a click
                visibly does something (the refetch itself is silent). */}
            <RefreshGlyph />
            <span className="hidden sm:inline">Refresh</span>
          </button>
        </Tooltip>
        {/* Restart (L-495): the daemon restart, on every page, beside
            Refresh. Below sm the bar has no room, so it lives in the
            navigation drawer (Sidebar) as the theme does. */}
        <span className="hidden sm:inline-flex">
          <RestartControl variant="bar" />
        </span>
        {/* No "Open in new tab" / "Copy link" here (L-266 item 7): this
            address is a 127.0.0.1 URL nobody else can open, and a browser
            tab already has a new tab. Inside the VS Code panel, which has no
            address bar, one "Open in browser" takes its place; it renders
            nothing in a browser tab. */}
        <OpenInBrowser />
        {/* The notification bell (D-323): what needs the developer, from
            the daemon's feed. Renders nothing on a remote view. */}
        {/* Below lg the floating terminal dock is hidden (it sat on
            primary actions like Send); its compact top-bar button takes its
            place (T-855). */}
        <span className="inline-flex lg:hidden">
          <PhoneTerminalButton />
        </span>
        <NotificationBell />
        {/* The theme is low value on a phone, where the bar needs the room
            for the page title: below sm it lives in the navigation drawer
            instead (Sidebar, DisplayControls). Compact is a switch in
            Settings, Appearance (L-266 item 7), not a bar control. */}
        <span className="hidden items-center gap-2 sm:flex">
          <ThemeToggle dataTour="topbar-theme" />
        </span>
        {onHelp && (
          <span data-tour="topbar-help" className="inline-flex">
            <IconButton
              title={<>Help <kbd>?</kbd></>}
              onClick={onHelp}
            >
              <Icon icon={CircleHelp} size="sm" />
            </IconButton>
          </span>
        )}
        <YouChip />
      </div>
    </header>
  );
}

/** BREADCRUMB_GROUP_CLASS shows the breadcrumb's group label only from the
 *  2xl width (1,536 px) up, where the page name still fits beside it (e2e
 *  finding n4). */
export const BREADCRUMB_GROUP_CLASS = "hidden 2xl:inline";

// PLANE_CRUMB_TONE: the AI apps plane reads in the info tone, the coding
// agents plane in the neutral one, so a glance tells them apart.
const PLANE_CRUMB_TONE: Record<Plane, string> = {
  agents: "border-line-2 bg-bg-2 text-fg-2 hover:bg-bg-3 hover:text-fg-0",
  apps: "border-info/40 bg-info-soft text-info hover:bg-info/20",
};

/** PlaneCrumb is the breadcrumb's first segment (L-266 item 1): "Coding
 *  agents" or "Your AI apps", at every width, linking to the plane's first
 *  page. It carries breadcrumb semantics (FB-LOCAL FBL-5): a nav labelled
 *  "Breadcrumb" whose item is marked as the current page, since below sm it
 *  is the only segment the bar shows. */
export function PlaneCrumb({ plane }: { plane: Plane }) {
  return (
    <nav aria-label="Breadcrumb" className="flex shrink-0">
      <RouterLink
        to={PLANE_HOME[plane]}
        aria-current="page"
        data-testid="plane-crumb"
        data-plane={plane}
        className={clsx(
          "flex h-6 shrink-0 items-center rounded-pill border px-2 text-[10.5px] font-medium whitespace-nowrap",
          PLANE_CRUMB_TONE[plane],
        )}
      >
        {PLANE_LABEL[plane]}
      </RouterLink>
    </nav>
  );
}

// Light / Dark / System: the shared ThemeToggle over the shared theme state.
function ThemeToggle({ dataTour }: { dataTour?: string }) {
  const { mode, setMode, modes } = useTheme();
  return <SharedThemeToggle value={mode} onChange={setMode} modes={modes} dataTour={dataTour} />;
}

/** DisplayControls is the theme control for the phone navigation drawer:
 *  below sm the top bar hides it so the page title has room. Compact lives
 *  in Settings, Appearance (L-266 item 7). */
export function DisplayControls() {
  return (
    <span className="flex items-center gap-2">
      <ThemeToggle />
    </span>
  );
}

type TopBarStatus = { last_action_at?: string; version?: string };

function selectTopBarStatus(s: StatusSnapshot): TopBarStatus {
  return { last_action_at: s.last_action_at, version: s.version };
}

function LastActivity({ iso }: { iso?: string }) {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!iso) return;
    const id = window.setInterval(() => setTick((t) => t + 1), 5000);
    return () => window.clearInterval(id);
  }, [iso]);
  // tick is read to force a re-render every 5s so the relative
  // string updates without re-fetching /api/status.
  void tick;
  if (!iso) return null;
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return null;
  const fresh = ms < 60_000;
  return (
    <span className="flex items-center gap-1.5">
      <LiveDot {...withDotClass(liveDotProps(ACTIVITY_DOT, fresh ? "live" : "idle"), "h-1.5 w-1.5 shrink-0")} />
      last activity{" "}
      <span className="text-fg-2">{fmtDuration(ms)} ago</span>
    </span>
  );
}

// UpdateAvailablePill surfaces a subtle "↑ vX.Y.Z available" chip when
// the running daemon (per /api/status's version field) is behind the
// latest @superbased/observer release on npm. Clicking opens the
// GitHub release notes. Renders nothing on dev builds, when the
// version field is empty, when the install is already up-to-date, or
// (as of the zero-network hardening pass) when no one has clicked
// "Check for updates" yet in this tab (or a prior tab within the last
// 6h) — so the header is identical to today's surface on the happy
// path. This component NEVER triggers the npm fetch itself; it only
// reads whatever useUpdateCheck() hydrated from cache. The clickable
// check lives in Settings → Health.
function UpdateAvailablePill({ current }: { current?: string }) {
  const { latest } = useUpdateCheck();
  const hostOS = useHostOS();
  if (!isUpdateAvailable(current, latest)) return null;
  const href = `https://github.com/superbasedapp/observer/releases/tag/v${latest}`;
  return (
    <Tooltip
      content={
        <>
          Running v{current} - v{latest} is on npm. Click to view the release
          notes. Update with <kbd>{npmUpdateCommand(hostOS)}</kbd> or{" "}
          <kbd>pipx upgrade superbased-observer</kbd>, or run the new
          installer from superbased.app/download.
        </>
      }
    >
      <a
        href={href}
        target="_blank"
        rel="noreferrer"
        className="flex h-6 items-center gap-1.5 rounded-pill border border-accent/40 bg-accent-soft px-2 text-[10.5px] font-medium text-accent hover:bg-accent/20"
      >
        <Icon icon={ArrowUp} size={10} />
        v{latest} available
      </a>
    </Tooltip>
  );
}

// AccountControl is the top bar's account control (Getting started v2,
// lib/getStarted.ts topBarAccountView decides it): "Sign in" (or "Connect"
// once signed in) starts the same connect flow as the Overview Get started
// panel; while it waits it says so (the code is in the tooltip and on the
// panel); once connected it names where this machine is connected, linking
// to Settings > Account, plus an "Open online" button for the online
// dashboard. The address itself is never printed. On a phone the labels
// shrink to their icons.
function AccountControl() {
  const flow = useConnectFlow();
  const { account, enrolment } = useAccount(flow);
  const handoff = useConnectHandoff(account);
  const view = topBarAccountView({
    account,
    available: flow.available,
    progress: flow.progress,
    managed: !!enrolment?.enrolled && enrolment.tenancy === "managed",
    handoffWaiting: handoff.phase === "waiting",
  });
  switch (view.kind) {
    case "hidden":
      return null;
    case "connected":
      return (
        <span className="flex min-w-0 shrink items-center gap-1" data-tour="topbar-account">
          <Tooltip content={view.tooltip}>
            <RouterLink
              to="/settings?section=account"
              data-testid="account-chip"
              className={clsx(
                "flex h-6 min-w-0 max-w-[96px] items-center gap-1.5 rounded-pill border px-2 text-[10.5px] font-medium sm:max-w-[140px] xl:max-w-[180px]",
                view.managed
                  ? "border-warn/40 bg-warn-soft text-warn hover:bg-warn/20"
                  : "border-success/30 bg-success-soft text-success hover:bg-success/20",
              )}
            >
              <LiveDot {...withDotClass(liveDotProps(CLOUD_SIGN_IN_DOT, "signed_in"), "h-1.5 w-1.5 shrink-0")} />
              {/* Below sm the chip is its dot (the label stays the link's
                  accessible name): the label is in the tooltip and on the
                  Account page, and the bar needs the room (U-32). */}
              <span className="sr-only sm:not-sr-only sm:truncate">{view.label}</span>
            </RouterLink>
          </Tooltip>
          {view.onlineUrl && (
            <Tooltip content={view.onlineTooltip}>
              <a
                href={view.onlineUrl}
                target="_blank"
                rel="noreferrer noopener"
                data-testid="open-online"
                aria-label="Open online"
                className="flex h-6 shrink-0 items-center gap-1 rounded-2 border border-line-2 bg-bg-2 px-2 text-[10.5px] font-medium text-fg-2 hover:bg-bg-3 hover:text-fg-0"
              >
                <Icon icon={ExternalLink} size={11} />
                <span className={TOPBAR_WIDE_TEXT_CLASS}>Open online</span>
              </a>
            </Tooltip>
          )}
        </span>
      );
    case "connecting":
      // U-23: the waiting chip names the sign-in service and carries a
      // Cancel (POST /api/connect/cancel with the confirm token) whenever
      // this page owns the flow; the installer's terminal flow stops there.
      return (
        <span className="flex min-w-0 shrink-0 items-center gap-1" data-tour="topbar-account">
          <Tooltip content={flow.error ?? view.tooltip}>
            <RouterLink
              to="/"
              data-testid="account-connecting"
              aria-label={view.service ? `${view.label} on ${view.service}` : view.label}
              className="flex h-7 min-w-0 items-center gap-1.5 rounded-2 border border-info/30 bg-info-soft px-2 text-[11px] font-medium text-info"
            >
              <LiveDot {...withDotClass(liveDotProps(CLOUD_SIGN_IN_DOT, "signing_in"), "h-1.5 w-1.5 shrink-0")} />
              <span className="hidden sm:inline">{view.label}</span>
              {view.service && <span className="hidden truncate font-normal text-fg-3 xl:inline">on {view.service}</span>}
            </RouterLink>
          </Tooltip>
          {view.cancelable && (
            <Tooltip content="Stop signing in. Nothing is connected.">
              <button
                type="button"
                data-testid="account-connect-cancel"
                onClick={() => void flow.cancel()}
                disabled={flow.busy}
                aria-label="Cancel sign-in"
                className="sb-press flex h-7 shrink-0 items-center gap-1 rounded-2 border border-line-2 bg-bg-2 px-2 text-[11px] font-medium text-fg-2 hover:bg-bg-3 hover:text-fg-0 disabled:opacity-60"
              >
                <Icon icon={X} size="xs" />
                <span className="hidden sm:inline">Cancel</span>
              </button>
            </Tooltip>
          )}
        </span>
      );
    default:
      return (
        <Tooltip content={flow.error ?? view.tooltip}>
          <button
            type="button"
            data-tour="topbar-account"
            data-testid="account-sign-in"
            onClick={() => void flow.start()}
            disabled={flow.busy}
            aria-label={view.label}
            className="sb-press flex h-7 shrink-0 items-center gap-1.5 rounded-2 border border-accent/50 bg-accent-soft px-2.5 text-[11px] font-semibold text-accent hover:bg-accent/20 disabled:opacity-60"
          >
            <Icon icon={UserRound} size="xs" />
            <span className="hidden min-[400px]:inline">{view.label}</span>
          </button>
        </Tooltip>
      );
  }
}

// The pill's tone per state (lib/capturePill.ts decides the state).
const CAPTURE_PILL_TONE: Record<CapturePillState, string> = {
  active: "border-success/40 bg-success-soft text-success",
  paused: "border-warn/40 bg-warn-soft text-warn",
  absent: "border-line-2 bg-bg-2 text-fg-3",
};

function CaptureStatePill({ setup }: { setup: SetupClaude | null }) {
  const view = capturePillView(setup);
  if (view.hidden) return null;
  return (
    <Tooltip content={view.tooltip}>
      <span
        tabIndex={0}
        data-testid="capture-state-pill"
        data-state={view.state}
        className={clsx(
          "flex h-6 cursor-help items-center gap-1.5 rounded-pill border px-2 text-[10.5px] font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-ring)]",
          CAPTURE_PILL_TONE[view.state],
        )}
      >
        <LiveDot {...withDotClass(liveDotProps(CAPTURE_DOT, view.state), "h-1.5 w-1.5 shrink-0")} />
        {view.label}
      </span>
    </Tooltip>
  );
}

function IconButton({
  children,
  title,
  onClick,
}: {
  children: React.ReactNode;
  title: React.ReactNode;
  onClick: () => void;
}) {
  return (
    <Tooltip content={title}>
      <button
        type="button"
        onClick={onClick}
        className="grid h-7 w-7 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-3 hover:bg-bg-3 hover:text-fg-0"
      >
        {children}
      </button>
    </Tooltip>
  );
}

// RefreshGlyph spins while any foreground request is in flight. A leaf so the
// busy/idle flip re-renders only this icon, not the TopBar.
function RefreshGlyph() {
  const busy = useApiActivity() > 0;
  return (
    <span className={busy ? "inline-flex animate-spin" : "inline-flex"} aria-hidden>
      <Icon icon={RefreshCw} size="xs" />
    </span>
  );
}

// YouChip is the avatar at the far right of the bar: initials from the best
// identity known (the org email, else the OS user) linking to the You page.
function YouChip() {
  const enrol = useApi<EnrolmentStatus>("/api/enrolment/status", undefined, [], { refreshMs: 30000 });
  const me = useApi<MeMachine>("/api/me/machine");
  const who = identityLabel(enrol.data?.enrolled ? enrol.data.user_email : undefined, me.data?.os_user);
  return (
    <Tooltip content={who ? `You: ${who}` : "You"}>
      <RouterLink
        to="/you"
        aria-label={who ? `You: ${who}` : "You"}
        className="grid h-7 w-7 shrink-0 place-items-center rounded-pill border border-line-2 bg-bg-2 text-[10.5px] font-semibold text-fg-1 hover:bg-bg-3 hover:text-fg-0"
      >
        {who ? avatarInitials(who) : "?"}
      </RouterLink>
    </Tooltip>
  );
}
