import { useEffect, useId, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import clsx from "clsx";
import { X } from "lucide-react";
import { Icon } from "./Icon";
import { Tooltip } from "./Tooltip";
import { DUR, prefersReducedMotion } from "../lib/motion";
import { focusableWithin, restoreFocusAfterOverlay, trapTarget } from "../lib/focusTrap";
import { browserGateDeps, createPassthroughGate, overlayPointerEvents, passthroughTargetAt, type PassthroughGate } from "../lib/overlayPassthrough";
import { lockScroll } from "../lib/scrollLock";
import { overlayClosesOn } from "../lib/overlayEscape";
import { STABLE_SCROLL_Y } from "../lib/scroll";

// Right-side slide-over drawer with backdrop - the ONE owner for web/ and
// web2/ (web2's fork was folded in here; its additive `bodyClassName` and
// `footer` slots came with it).
//
// Behaviour:
//   - Escape closes; clicking the backdrop closes. An Escape a control
//     inside the panel already handled (a picker closing its list calls
//     preventDefault) is left alone: shared/lib/overlayEscape.ts.
//   - A backdrop click over the app's navigation chrome (a region marked
//     data-overlay-passthrough: web2's sidebar and top bar) closes the
//     drawer AND, once the drawer has actually closed, activates the link or
//     button under it, so ONE click on a sidebar link closes the drawer and
//     navigates (E2E-7). An onClose that declines (an unsaved-changes guard
//     answered "Keep editing") drops the click, so a half-filled form is
//     never navigated away from (createPassthroughGate). While closing
//     (mounted through the exit transition) the backdrop and panel take no
//     pointer events, so a click right after a close is never swallowed by
//     the fading scrim. Both rules: shared/lib/overlayPassthrough.ts.
//   - Modal focus: focus moves into the panel on open, Tab / Shift+Tab wrap
//     inside it (a real focus trap, not just an initial focus), and focus
//     returns to the element that opened it when it closes, or, when that
//     element is gone, to the page heading / main region
//     (shared/lib/focusTrap.ts restoreFocusAfterOverlay). The dialog is
//     named by its title (aria-labelledby).
//   - Scroll lock: the page behind does not scroll. That is `body` in web/
//     (the document scrolls) but web2's shell scrolls `<main>`, so every
//     scrolling ancestor of the panel is locked too, not only `body`.
//
// Motion is CSS-owned (shared/styles/tokens.css --dur-* / --ease-*), so
// prefers-reduced-motion collapses it to zero through the tokens and neither
// app pulls framer-motion in for the drawer. The panel stays mounted through
// the exit transition, then unmounts.
//
// Width defaults to 880px; pages can pass a larger value, and
// SessionDetailPanel passes 1400. We clamp to min(width, 96vw) via
// max-width on the panel container so even on narrow viewports the
// panel stays inside the window.
export function SlideOver({
  open,
  onClose,
  title,
  subtitle,
  children,
  width = 880,
  zIndex,
  bodyClassName = "",
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  width?: number;
  /**
   * Base stacking level for the scrim; the panel sits at `zIndex + 2`.
   *
   * Defaults to the page level (40/50) that every page-level slide-over has
   * always used. It exists for ONE case: a slide-over opened from the terminal
   * workspace, which is itself an overlay stack - the expanded-terminal
   * backdrop sits at z-80 and the floating project/session panels occupy the
   * bounded band [90,110] (see LaunchDock's layering note). A page-level
   * slide-over would render *underneath* those. Callers there pass 112, which
   * clears the band while staying below the guided tour (z-120/130) and the
   * terminal's own context menu (z-200).
   */
  zIndex?: number;
  /** Applied to the scrolling body container. Defaults to "" - callers that
   * predate it supply their own padding. */
  bodyClassName?: string;
  /** Optional sticky bottom action row, rendered below the scroll area. */
  footer?: ReactNode;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const scrimRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  // `render` keeps the panel mounted through the exit transition; `shown`
  // drives the enter/exit transform + opacity.
  const [render, setRender] = useState(open);
  const [shown, setShown] = useState(false);

  // The live open prop, and the scrim click held until a close is decided.
  const openRef = useRef(open);
  openRef.current = open;
  const gateRef = useRef<PassthroughGate<HTMLElement> | null>(null);
  const gate = () => (gateRef.current ??= createPassthroughGate(browserGateDeps(() => [scrimRef.current, panelRef.current])));
  useEffect(() => {
    if (!open) gateRef.current?.closed();
  }, [open]);
  // Unmounting is a close too: a page that renders the drawer only while
  // open removes it instead of passing open={false}.
  useEffect(
    () => () => {
      gateRef.current?.closed();
      gateRef.current?.dispose();
    },
    [],
  );

  // Mount / unmount lifecycle.
  useEffect(() => {
    if (open) {
      setRender(true);
      return;
    }
    setShown(false);
    const t = window.setTimeout(() => setRender(false), prefersReducedMotion() ? 0 : DUR.slow);
    return () => window.clearTimeout(t);
  }, [open]);

  // Open-transition concerns: slide in, focus the panel, lock scroll, and
  // remember what to hand focus back to. Keyed on `open` + `render` ALONE -
  // deliberately NOT on `onClose`. Pages pass `onClose` as an inline arrow and
  // many auto-poll (refreshMs), so re-including it would re-run this effect on
  // every poll and re-`focus()` the panel, stealing focus from whatever the
  // user is in (e.g. an embedded terminal launched from this panel - the
  // "terminal loses focus every few seconds" bug).
  useEffect(() => {
    if (!open || !render) return;
    const panel = panelRef.current;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const unlock = lockScroll(panel);
    const id = requestAnimationFrame(() => {
      setShown(true);
      panel?.focus({ preventScroll: true });
    });
    return () => {
      cancelAnimationFrame(id);
      unlock();
      // Hand focus back only if it is still ours (inside the panel, or lost
      // to <body>); never yank it from something the user moved to. An
      // opener that is gone hands focus to the page heading / main instead.
      restoreFocusAfterOverlay(panel, opener);
    };
  }, [open, render]);

  // Escape-to-close needs the live `onClose`, so it keeps that dep. Adding/
  // removing a keydown listener on re-render is cheap and focus-neutral.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (overlayClosesOn(e)) onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  // Focus trap. React events bubble through portals, so a Tab pressed in a
  // popover portalled out of this panel still arrives here: only act when
  // focus really is inside the panel. A nested slide-over wraps first and
  // marks the event handled (defaultPrevented), so the outer one stands down.
  // A terminal (xterm) inside the panel consumes Tab itself and stops it
  // propagating, so a shell's tab completion is unaffected.
  const onPanelKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "Tab" || e.defaultPrevented) return;
    const panel = panelRef.current;
    const active = document.activeElement;
    if (!panel || !(active instanceof HTMLElement) || !(active === panel || panel.contains(active))) {
      return;
    }
    const items = focusableWithin(panel);
    if (items.length === 0) {
      e.preventDefault();
      return;
    }
    const target = trapTarget(items, active, e.shiftKey);
    if (target) {
      e.preventDefault();
      target.focus();
    }
  };

  // A backdrop click closes; over a passthrough region (the sidebar) it is
  // also forwarded to the link / button under it, after the close.
  // The click is held until the drawer really closes: an onClose that is an
  // unsaved-changes guard may decline, or close only after its confirm, and
  // a declined close must not navigate away from the form
  // (createPassthroughGate).
  const onScrimClick = (e: MouseEvent<HTMLDivElement>) => {
    const target = passthroughTargetAt(e, [scrimRef.current, panelRef.current]);
    const result: unknown = onClose();
    if (target) gate().clicked(target, result, () => openRef.current);
  };

  if (!render) return null;
  const pointerEvents = overlayPointerEvents(open);

  return (
    <>
      <div
        ref={scrimRef}
        aria-hidden
        onClick={onScrimClick}
        // Tailwind's z-40/z-50 remain the default so the rendered class
        // list is unchanged for every existing caller; an explicit
        // zIndex overrides via inline style (which wins over the class).
        style={{
          transition: "opacity var(--dur) var(--ease-out)",
          pointerEvents,
          ...(zIndex != null ? { zIndex } : null),
        }}
        className={clsx("fixed inset-0 z-40 bg-black/60", shown ? "opacity-100" : "opacity-0")}
      />
      <div
        ref={panelRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onPanelKeyDown}
        style={{
          width,
          maxWidth: "96vw",
          transition: "transform var(--dur-slow) var(--ease-out)",
          pointerEvents,
          ...(zIndex != null ? { zIndex: zIndex + 2 } : null),
        }}
        className={clsx(
          "fixed inset-y-0 right-0 z-50 flex flex-col border-l border-line-2 bg-bg-1 shadow-drawer focus:outline-none",
          shown ? "translate-x-0" : "translate-x-full",
        )}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line-1 px-5 py-3">
          <div className="min-w-0">
            {/* `truncate` (overflow-hidden + nowrap + ellipsis) is right for a
                plain string title, but a composite ReactNode title (e.g. a
                ToolBadge + SurfaceBadge + IdChip row) needs to be able to wrap
                onto a second line at narrow widths instead of having its nowrap
                ancestor clip the last chip. */}
            {/* A heading (role, not <h2>: a composite title may hold block
                content) so a screen reader can jump to the drawer's title. */}
            <div
              id={titleId}
              role="heading"
              aria-level={2}
              className={clsx(
                "text-[14px] font-semibold text-fg-0",
                typeof title === "string" || typeof title === "number" ? "truncate" : "min-w-0",
              )}
            >
              {title}
            </div>
            {subtitle && (
              <div
                className={clsx(
                  "mt-0.5 text-[11.5px] text-fg-3",
                  typeof subtitle === "string" || typeof subtitle === "number"
                    ? "truncate"
                    : "min-w-0",
                )}
              >
                {subtitle}
              </div>
            )}
          </div>
          <Tooltip content={<>Close <kbd>Esc</kbd></>}>
            <button
              type="button"
              onClick={onClose}
              className="grid h-7 w-7 shrink-0 place-items-center rounded-2 border border-line-2 bg-bg-2 text-[14px] text-fg-2 hover:bg-bg-3 hover:text-fg-0"
              aria-label="Close"
            >
              <Icon icon={X} size="sm" />
            </button>
          </Tooltip>
        </header>
        <div className={clsx("min-h-0 flex-1", STABLE_SCROLL_Y, bodyClassName)}>{children}</div>
        {footer && (
          <footer className="shrink-0 border-t border-line-1 bg-bg-1 px-5 py-3">{footer}</footer>
        )}
      </div>
    </>
  );
}
