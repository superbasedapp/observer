import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import clsx from "clsx";
import { X, type LucideIcon } from "lucide-react";
import { Icon } from "./Icon";
import { DUR, prefersReducedMotion } from "../lib/motion";
import { focusableWithin, restoreFocusAfterOverlay, trapTarget } from "../lib/focusTrap";
import { overlayPointerEvents } from "../lib/overlayPassthrough";
import { lockScroll } from "../lib/scrollLock";
import { overlayClosesOn } from "../lib/overlayEscape";
import { STABLE_SCROLL_Y } from "../lib/scroll";

// Modal: the one centred dialog for every app (SlideOver's sibling; the
// hand-rolled `fixed inset-0` dialogs folded into it). Same contract as
// SlideOver: Escape and the backdrop close (unless `dismissible` is false,
// e.g. while a submit is in flight), focus moves in on open, Tab wraps
// inside, focus returns to the opener, and the page behind stops scrolling.
// Motion is CSS-owned: the scrim fades and the card scales in from 96%
// (tokens, so reduced motion collapses it); the dialog stays mounted through
// the exit transition, then unmounts.
export function Modal({
  open,
  onClose,
  title,
  subtitle,
  icon,
  children,
  footer,
  width = 520,
  zIndex = 60,
  dismissible = true,
  labelledBy,
  describedBy,
  bodyClassName = "px-5 py-4",
  className,
  fullOnPhone = false,
}: {
  open: boolean;
  onClose: () => void;
  /** Header title; omit to render a bare card (then pass `labelledBy`). */
  title?: ReactNode;
  subtitle?: ReactNode;
  icon?: LucideIcon;
  children: ReactNode;
  /** Action row under the body (buttons right-aligned by the caller). */
  footer?: ReactNode;
  width?: number;
  /** Stacking level for the scrim; the card sits one above it. */
  zIndex?: number;
  /** false: Escape / backdrop / the close button do nothing. */
  dismissible?: boolean;
  /** id of an element that names the dialog when there is no `title`. */
  labelledBy?: string;
  /** id of the element that describes the dialog (aria-describedby). */
  describedBy?: string;
  bodyClassName?: string;
  className?: string;
  /** Below the sm breakpoint the card fills the whole screen (no gutter, no
   * rounded corners), for a flow that needs the room, such as a long picker. */
  fullOnPhone?: boolean;
}) {
  const cardRef = useRef<HTMLDivElement>(null);
  const titleId = useRef(`sb-modal-${Math.random().toString(36).slice(2, 9)}`).current;
  const [render, setRender] = useState(open);
  const [shown, setShown] = useState(false);

  useEffect(() => {
    if (open) {
      setRender(true);
      return;
    }
    setShown(false);
    const t = window.setTimeout(() => setRender(false), prefersReducedMotion() ? 0 : DUR.slow);
    return () => window.clearTimeout(t);
  }, [open]);

  // Keyed on open + render only (not onClose), for the same reason as
  // SlideOver: an inline onClose re-created by a poll must not re-focus.
  useEffect(() => {
    if (!open || !render) return;
    const card = cardRef.current;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const unlock = lockScroll(card);
    const id = requestAnimationFrame(() => {
      setShown(true);
      const first = card ? focusableWithin(card)[0] : undefined;
      (first ?? card)?.focus({ preventScroll: true });
    });
    return () => {
      cancelAnimationFrame(id);
      unlock();
      // Same rule as SlideOver: back to the opener while focus is ours, else
      // (opener gone) to the page heading / main.
      restoreFocusAfterOverlay(card, opener);
    };
  }, [open, render]);

  useEffect(() => {
    if (!open || !dismissible) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      // Same rule as SlideOver: an Escape a control inside the card
      // already handled (defaultPrevented) is not ours.
      if (overlayClosesOn(e)) onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, dismissible, onClose]);

  const onCardKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "Tab" || e.defaultPrevented) return;
    const card = cardRef.current;
    const active = document.activeElement;
    if (!card || !(active instanceof HTMLElement) || !(active === card || card.contains(active))) return;
    const items = focusableWithin(card);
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

  if (!render) return null;

  // grid-cols-[minmax(0,1fr)]: the single grid column is the padded viewport
  // width, never the card's `width`. With the implicit `auto` column the
  // track grew to fit a 440px/520px card, so the card's `maxWidth: 100%`
  // resolved against the oversized track and the dialog ran off the right
  // edge of a phone-width window (375px).
  const dialog = (
    <div
      className={clsx(
        "fixed inset-0 grid grid-cols-[minmax(0,1fr)] place-items-center",
        fullOnPhone ? "p-0 sm:p-6" : "p-4 sm:p-6",
      )}
      // A closing dialog (mounted through its exit transition) takes no
      // clicks, so a click right after a close reaches the page (E2E-7).
      style={{ zIndex, pointerEvents: overlayPointerEvents(open) }}
    >
      <div
        aria-hidden
        onClick={dismissible ? onClose : undefined}
        style={{ transition: "opacity var(--dur) var(--ease-out)" }}
        className={clsx("absolute inset-0 bg-black/60", shown ? "opacity-100" : "opacity-0")}
      />
      <div
        ref={cardRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={title != null ? titleId : labelledBy}
        aria-describedby={describedBy}
        onKeyDown={onCardKeyDown}
        style={{
          width,
          maxWidth: "100%",
          transition: "opacity var(--dur) var(--ease-out), transform var(--dur-slow) var(--ease-out)",
        }}
        className={clsx(
          "relative flex flex-col overflow-hidden border-line-2 bg-bg-1 shadow-drawer focus:outline-none",
          fullOnPhone
            ? "h-full max-h-full sm:h-auto sm:max-h-[calc(100vh-3rem)] sm:rounded-4 sm:border"
            : "max-h-[calc(100vh-2rem)] rounded-4 border",
          shown ? "scale-100 opacity-100" : "scale-[0.96] opacity-0",
          className,
        )}
      >
        {title != null && (
          <header className="flex items-start justify-between gap-3 border-b border-line-1 px-5 py-3">
            <div className="flex min-w-0 items-start gap-2">
              {icon && <Icon icon={icon} size="md" className="mt-0.5 shrink-0 text-fg-3" />}
              <div className="min-w-0">
                <h2 id={titleId} className="text-[14px] font-semibold text-fg-0">
                  {title}
                </h2>
                {subtitle && <div className="mt-0.5 text-[11.5px] text-fg-3">{subtitle}</div>}
              </div>
            </div>
            {dismissible && (
              <button
                type="button"
                onClick={onClose}
                aria-label="Close"
                className="grid h-7 w-7 shrink-0 place-items-center rounded-2 border border-line-2 bg-bg-2 text-fg-2 hover:bg-bg-3 hover:text-fg-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-ring"
              >
                <Icon icon={X} size="sm" />
              </button>
            )}
          </header>
        )}
        <div className={clsx("min-h-0 flex-1", STABLE_SCROLL_Y, bodyClassName)}>{children}</div>
        {footer && (
          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-line-1 px-5 py-3">
            {footer}
          </footer>
        )}
      </div>
    </div>
  );
  // Rendered into document.body. A `position: fixed` overlay is placed
  // against its nearest TRANSFORMED ancestor, not the viewport, and every
  // route's page wrapper runs a transform animation as it enters
  // (PageTransition's sb-page-enter). A dialog a page opened while it was
  // still entering - the budget banner's "Ask for a budget increase" opening
  // the Requests form - was centred in the page column, right of the
  // viewport's centre, then jumped when the animation ended (demo bug #18).
  // Server rendering (the component tests) has no document and renders the
  // dialog in place.
  return typeof document === "undefined" ? dialog : createPortal(dialog, document.body);
}
