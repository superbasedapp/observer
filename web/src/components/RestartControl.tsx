import { useEffect, useState } from "react";
import clsx from "clsx";
import { Copy, Power } from "lucide-react";
import { Icon, Tooltip } from "@/components/primitives";
import { RestartOverlay } from "@/components/RestartOverlay";
import { useApi } from "@/lib/useApi";
import { isRemoteView } from "@/lib/remote";
import { explainRestartUnavailable, useDaemonRestart, type RestartStatus } from "@/lib/useDaemonRestart";
import { RESTART_PENDING_EVENT, getRestartPending } from "@/lib/restartPending";
import { RESTART_REQUEST_EVENT, restartControlView, type RestartControlView } from "@/lib/restartControl";
import { TOPBAR_WIDE_TEXT_CLASS } from "@/lib/topBarWidths";

// RestartControl: the dashboard frame's Restart (operator ruling L-495,
// 2026-12-15: "a general app restart button available clearly"). It is the
// same daemon restart as Settings > Health's Restart daemon and the pending
// banner's Restart now (useDaemonRestart: the confirm dialog with the live
// proxy count, the reconnect overlay, the live sandboxed runs question), in
// the top bar on every page from sm up, and in the navigation drawer below
// sm, where the bar has no room (the theme's precedent). Its state is one
// rule table (lib/restartControl.ts):
//
//   - Restart: the daemon restarts on a click, after the confirm dialog.
//   - Restart needed: a saved setting waits for a restart; the same click.
//   - unavailable: a remote view, the standalone `observer dashboard`, or a
//     refusal of this daemon (a Windows daemon on a machine whose
//     organization maintains the routes). The click explains why and names
//     the command to run on the machine; it never posts a restart that
//     would fail.
//   - Restarting: the overlay is up.
//
// The command palette's "Restart Observer" fires RESTART_REQUEST_EVENT; the
// top bar's control (variant "bar", mounted on every page) answers it, so
// one control owns the question and the overlay.

/** RestartControlVariant is where the control sits. */
export type RestartControlVariant = "bar" | "drawer";

/** RestartControl reads the restart report (owner-local: never on a remote
 *  view) and the pending store, and renders RestartControlButton. */
export function RestartControl({ variant }: { variant: RestartControlVariant }) {
  const remote = isRemoteView();
  const report = useApi<RestartStatus>(remote ? null : "/api/admin/restart");
  const [pending, setPending] = useState(() => getRestartPending() != null);
  const { restarting, error, restart } = useDaemonRestart();
  useEffect(() => {
    const onChange = () => setPending(getRestartPending() != null);
    window.addEventListener(RESTART_PENDING_EVENT, onChange);
    return () => window.removeEventListener(RESTART_PENDING_EVENT, onChange);
  }, []);
  const view = restartControlView({ remote, status: report.data, pending, restarting });

  function act() {
    switch (view.kind) {
      case "ready":
      case "needed":
        void restart({
          title: "Restart Observer now?",
          lead:
            view.kind === "needed"
              ? "This applies the settings you saved."
              : "Observer restarts: its proxy, watcher and dashboard, with the same settings.",
          confirmLabel: "Restart",
        });
        return;
      case "unavailable":
        void explainRestartUnavailable(view);
        return;
      default:
        return;
    }
  }

  // The palette's command reaches the bar's control only, so one click runs
  // one restart.
  useEffect(() => {
    if (variant !== "bar") return;
    const onRequest = () => act();
    window.addEventListener(RESTART_REQUEST_EVENT, onRequest);
    return () => window.removeEventListener(RESTART_REQUEST_EVENT, onRequest);
  });

  if (restarting) {
    return (
      <RestartOverlay
        title="Restarting Observer…"
        body="This page reconnects on its own when the new process answers, and reloads into it."
      />
    );
  }
  return <RestartControlButton view={view} variant={variant} error={error} onClick={act} />;
}

// The control's tone per state.
const TONE: Record<RestartControlView["kind"], string> = {
  ready: "border-line-2 bg-bg-2 text-fg-2 hover:bg-bg-3 hover:text-fg-0",
  needed: "border-warn/50 bg-warn-soft text-warn hover:bg-warn/20",
  restarting: "border-line-2 bg-bg-2 text-fg-3",
  unavailable: "border-line-2 bg-bg-2 text-fg-3 hover:bg-bg-3 hover:text-fg-1",
};

/** BAR_LABEL_CLASS: when the bar shows the label beside the icon. "Restart
 *  needed" is a call to act, so it shows from md up (the md+ status group's
 *  width); a plain Restart waits for the bar's wide width, as the other
 *  low-value words do (lib/topBarWidths.ts: below 1,600 px the page name had
 *  no room). The accessible name and the tooltip are there at every width. */
const BAR_LABEL_CLASS: Record<RestartControlView["kind"], string> = {
  ready: TOPBAR_WIDE_TEXT_CLASS,
  needed: "hidden md:inline",
  restarting: TOPBAR_WIDE_TEXT_CLASS,
  unavailable: TOPBAR_WIDE_TEXT_CLASS,
};

/** RestartControlButton is the control's view, pure so every state renders
 *  in a component test. In the bar the icon always shows and the label
 *  beside it by BAR_LABEL_CLASS (the accessible name is always the full
 *  sentence); in the drawer it is a labelled row. An unavailable control stays focusable and says so
 *  (aria-describedby carries the reason), since its click explains. */
export function RestartControlButton({
  view,
  variant,
  error,
  onClick,
}: {
  view: RestartControlView;
  variant: RestartControlVariant;
  error?: string | null;
  onClick: () => void;
}) {
  const unavailable = view.kind === "unavailable";
  const name =
    view.kind === "needed"
      ? "Restart needed: restart Observer to apply saved settings"
      : unavailable
        ? "Restart Observer: not available here, shows how to restart it on the machine"
        : view.kind === "restarting"
          ? "Observer is restarting"
          : "Restart Observer";
  const descId = `restart-control-${variant}-desc`;
  const button = (
    <button
      type="button"
      onClick={onClick}
      disabled={view.kind === "restarting"}
      aria-label={name}
      aria-describedby={descId}
      data-testid={`restart-control-${variant}`}
      data-state={view.kind}
      className={clsx(
        "sb-press flex shrink-0 items-center gap-1.5 rounded-2 border font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-ring)] disabled:opacity-60",
        variant === "bar" ? "h-7 px-2 text-[11px]" : "h-8 w-full px-3 text-[12px]",
        TONE[view.kind],
      )}
    >
      <Icon icon={unavailable ? Copy : Power} size="xs" />
      <span className={variant === "bar" ? BAR_LABEL_CLASS[view.kind] : undefined}>{view.label}</span>
    </button>
  );
  return (
    <span className={clsx("flex items-center gap-1.5", variant === "drawer" && "w-full flex-col items-stretch")}>
      <span id={descId} className="sr-only">
        {unavailable ? `${view.reason} Run ${view.command} on the machine.` : view.hint}
      </span>
      {variant === "bar" ? <Tooltip content={unavailable ? `${view.reason} On the machine: ${view.command}` : view.hint}>{button}</Tooltip> : button}
      {error && (
        <span role="alert" data-testid={`restart-control-${variant}-error`} className="text-[11px] text-danger">
          {variant === "bar" ? (
            <Tooltip content={error}>
              <span tabIndex={0} className="cursor-help">
                Restart failed
              </span>
            </Tooltip>
          ) : (
            error
          )}
        </span>
      )}
    </span>
  );
}
