// overlayPassthrough: the ONE light-dismiss click-through rule for a modal
// overlay's scrim (SlideOver; finding E2E-7).
//
// A slide-over's scrim covers the whole window, the app's navigation chrome
// included, and clicking the scrim closes the drawer. Without this rule a
// click on a sidebar link while a drawer was open only closed the drawer: the
// link never saw the click, so a second click was needed. Now a plain
// primary click on the scrim that lands over an ACTIONABLE element inside a
// region the app marked `data-overlay-passthrough` (web2's sidebar and top
// bar) closes the drawer AND is passed to that element. Anything else (the
// page content behind the drawer, a modified click, another button) only
// closes the drawer, as before: page content under a modal stays inert.
//
// The second half of E2E-7: during the exit transition the overlay is still
// mounted (it unmounts after --dur-slow) and used to take pointer events, so
// a click right after closing was swallowed by an invisible scrim.
// overlayPointerEvents is that rule: a closing overlay never takes clicks.
//
// The decision (passesThrough, overlayPointerEvents) is pure and unit-tested;
// passthroughTargetAt / forwardPassthroughClick are the browser halves.

/** The attribute an app puts on a chrome region whose controls stay
 *  reachable through a scrim (web2: Sidebar's <aside>, TopBar's <header>). */
export const PASSTHROUGH_ATTR = "data-overlay-passthrough";

const REGION = `[${PASSTHROUGH_ATTR}]`;

/** The elements a passed-through click may activate. */
export const PASSTHROUGH_ACTIONABLE = [
  "a[href]",
  "button:not([disabled])",
  "[role='link']",
  "[role='button']",
  "[role='tab']",
  "[role='menuitem']",
].join(",");

/** The facts of a scrim click the rule reads. */
export interface PassthroughFacts {
  /** MouseEvent.button: 0 is the primary button. */
  button: number;
  /** Any of ctrl / meta / shift / alt held. */
  modified: boolean;
  /** The point lands inside a data-overlay-passthrough region. */
  inRegion: boolean;
  /** The point lands on (or inside) an actionable element of that region. */
  actionable: boolean;
}

/** passesThrough: a plain primary click over an actionable element in a
 *  passthrough region is forwarded; anything else only dismisses. */
export function passesThrough(f: PassthroughFacts): boolean {
  return f.button === 0 && !f.modified && f.inRegion && f.actionable;
}

/** overlayPointerEvents: an overlay that is closing (still mounted through
 *  its exit transition) takes no pointer events, so a click right after a
 *  close reaches the page instead of the fading scrim. */
export function overlayPointerEvents(open: boolean): "auto" | "none" {
  return open ? "auto" : "none";
}

/** passthroughTargetAt returns the element a scrim click at (x, y) should be
 *  forwarded to, or null. `skip` holds the overlay's own nodes (scrim,
 *  panel), which are ignored when hit-testing. Browser-only. */
export function passthroughTargetAt(
  e: { clientX: number; clientY: number; button: number; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean },
  skip: readonly (Element | null)[],
): HTMLElement | null {
  if (typeof document === "undefined" || typeof document.elementsFromPoint !== "function") return null;
  const hit = document
    .elementsFromPoint(e.clientX, e.clientY)
    .find((el) => !skip.some((s) => s != null && (s === el || s.contains(el))));
  const region = hit?.closest(REGION) ?? null;
  const actionable = hit?.closest<HTMLElement>(PASSTHROUGH_ACTIONABLE) ?? null;
  const ok = passesThrough({
    button: e.button,
    modified: e.ctrlKey || e.metaKey || e.shiftKey || e.altKey,
    inRegion: region != null,
    actionable: actionable != null && region != null && region.contains(actionable),
  });
  return ok ? actionable : null;
}

/** PassthroughGateDeps are the browser halves the gate is handed (tests
 *  hand fakes): forward activates the target, later runs a function on the
 *  next task, otherModalOpen reports another modal dialog over the page (a
 *  "Discard changes?" confirm the close opened), and watchModals calls back
 *  whenever the dialogs on the page may have changed, returning a stop. */
export interface PassthroughGateDeps<T> {
  forward: (target: T) => void;
  later: (fn: () => void) => void;
  otherModalOpen: () => boolean;
  watchModals: (onChange: () => void) => () => void;
}

/** PassthroughGate holds a scrim click until the overlay's close is decided. */
export interface PassthroughGate<T> {
  /** clicked: a scrim click over `target`; `result` is what the overlay's
   *  onClose returned (a promise when the close is async); isOpen reads the
   *  overlay's live open prop. Call it after onClose. */
  clicked: (target: T, result: unknown, isOpen: () => boolean) => void;
  /** closed: the overlay really closed (open went false, or it unmounted):
   *  a held click goes to its target now. */
  closed: () => void;
  /** dispose drops any held click and stops watching. */
  dispose: () => void;
}

/** createPassthroughGate is the rule that a scrim click reaches the sidebar
 *  link under it only once the overlay has actually closed (review of
 *  E2E-7). An onClose may decline (an unsaved-changes guard: "Keep
 *  editing") or close late (after the confirm's "Discard"), so the click is
 *  held, not forwarded on the spot:
 *
 *    - the overlay closes (open goes false, or it unmounts)  -> forward
 *    - still open once onClose has settled, no other modal   -> drop
 *    - still open and another modal is up (the confirm)      -> wait for
 *      it to go, then forward if the overlay closed, else drop
 *
 *  onClose settles when its promise does, or on the next task when it
 *  returned nothing. A dropped click never fires later, so a later close
 *  (the X, Escape) never navigates. */
export function createPassthroughGate<T>(deps: PassthroughGateDeps<T>): PassthroughGate<T> {
  let pending: { target: T } | null = null;
  let stopWatching: (() => void) | null = null;
  const unwatch = () => {
    stopWatching?.();
    stopWatching = null;
  };
  const drop = () => {
    pending = null;
    unwatch();
  };
  return {
    clicked(target, result, isOpen) {
      unwatch();
      const mine = { target };
      pending = mine;
      const decide = () => {
        if (pending !== mine || !isOpen()) return; // closed already forwarded it
        if (!deps.otherModalOpen()) {
          drop();
          return;
        }
        unwatch();
        stopWatching = deps.watchModals(() => {
          if (pending !== mine || deps.otherModalOpen()) return;
          unwatch();
          deps.later(() => {
            if (pending === mine && isOpen()) drop();
          });
        });
      };
      const settle = () => deps.later(decide);
      const thenable = result as { then?: unknown } | null | undefined;
      if (thenable && typeof thenable.then === "function") {
        (result as PromiseLike<unknown>).then(settle, settle);
      } else {
        settle();
      }
    },
    closed() {
      const p = pending;
      drop();
      if (p) deps.forward(p.target);
    },
    dispose: drop,
  };
}

const OTHER_MODALS = '[role="dialog"][aria-modal="true"], [role="alertdialog"]';

/** browserGateDeps are createPassthroughGate's browser halves for an overlay
 *  whose own nodes are `own` (they never count as another modal). */
export function browserGateDeps(own: () => readonly (Element | null)[]): PassthroughGateDeps<HTMLElement> {
  return {
    forward: forwardPassthroughClick,
    later: (fn) => {
      window.setTimeout(fn, 0);
    },
    otherModalOpen: () => {
      const mine = own();
      return Array.from(document.querySelectorAll(OTHER_MODALS)).some(
        (el) => !mine.some((m) => m != null && (m === el || m.contains(el))),
      );
    },
    watchModals: (onChange) => {
      const mo = new MutationObserver(onChange);
      mo.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["role", "aria-modal"] });
      return () => mo.disconnect();
    },
  };
}

/** forwardPassthroughClick activates the target after the overlay's own
 *  close has been handled (next task): focus moves to the target first, so
 *  the overlay's focus return sees focus is no longer its own and leaves it
 *  there, then a click runs the target's own handler (a router link
 *  navigates, a button acts). Browser-only. */
export function forwardPassthroughClick(target: HTMLElement): void {
  window.setTimeout(() => {
    if (!target.isConnected) return;
    target.focus({ preventScroll: true });
    target.click();
  }, 0);
}
