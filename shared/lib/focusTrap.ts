// Focus-trap helpers for modal surfaces (SlideOver).
//
// trapTarget is the pure decision: given the panel's focusable elements in
// DOM order, the currently focused element and the Tab direction, it returns
// the element focus should wrap to, or null to let the browser move focus
// normally. It never touches the DOM, so it runs under node --test.
//
// Rules, in order:
//   1. nothing focusable       -> null (the caller keeps focus on the panel)
//   2. focus is not on an item  -> first item (Shift+Tab: last item). This
//      covers the panel container itself, which holds focus right after open.
//   3. Tab on the last item     -> first item
//   4. Shift+Tab on the first   -> last item
//   5. anything else            -> null (normal browser order inside the panel)
export function trapTarget<T>(items: readonly T[], active: T | null, shift: boolean): T | null {
  if (items.length === 0) return null;
  const first = items[0];
  const last = items[items.length - 1];
  const idx = active == null ? -1 : items.indexOf(active);
  if (idx === -1) return shift ? last : first;
  if (!shift && idx === items.length - 1) return first;
  if (shift && idx === 0) return last;
  return null;
}

// FOCUSABLE_SELECTOR lists the elements a Tab key can land on. Visibility and
// `inert` are checked separately by focusableWithin.
export const FOCUSABLE_SELECTOR = [
  "a[href]",
  "area[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "iframe",
  "[contenteditable='true']",
  "[tabindex]:not([tabindex='-1'])",
].join(",");

// focusableWithin returns the tabbable, rendered elements inside root in DOM
// order. Browser-only (it reads layout); callers guard for a DOM.
export function focusableWithin(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) =>
      el.tabIndex >= 0 &&
      el.getClientRects().length > 0 &&
      el.closest("[inert]") === null &&
      el.closest("[aria-hidden='true']") === null,
  );
}

// focusReturnTarget is the pure rule for where focus goes when a modal
// overlay (SlideOver, Modal) closes:
//   1. focus is not the overlay's (the user already moved it to something
//      else, e.g. the sidebar link a scrim click passed through to) -> null,
//      leave it alone
//   2. the opener is still usable (in the document, not inside the overlay,
//      not <body>)                                       -> the opener
//   3. another modal dialog is still open over the page   -> null: the
//      page's heading sits behind that dialog, and moving focus there would
//      take it out of the dialog the user is in (review item 7c)
//   4. otherwise                                          -> the fallback
//      (the page's heading or main region), or null when there is none
export function focusReturnTarget<T>(f: {
  ours: boolean;
  opener: T | null;
  openerUsable: boolean;
  fallback: T | null;
  /** Another modal dialog (not this overlay) is open. */
  otherModalOpen?: boolean;
}): T | null {
  if (!f.ours) return null;
  if (f.opener != null && f.openerUsable) return f.opener;
  if (f.otherModalOpen) return null;
  return f.fallback;
}

// OPEN_MODAL_SELECTOR finds an open modal dialog on the page.
const OPEN_MODAL_SELECTOR = '[role="dialog"][aria-modal="true"], [role="alertdialog"]';

// FOCUS_FALLBACK_SELECTOR names where focus lands when an overlay closes and
// the element that opened it is gone: the page's heading, else its main
// region. Both are made programmatically focusable (tabindex=-1) on demand.
export const FOCUS_FALLBACK_SELECTOR = ["main h1", "main"];

// restoreFocusAfterOverlay applies focusReturnTarget in the browser. Call it
// from the overlay's close cleanup with the overlay's container and the
// element that held focus when it opened. Browser-only; a no-op without a
// document.
export function restoreFocusAfterOverlay(container: HTMLElement | null, opener: HTMLElement | null): void {
  if (typeof document === "undefined") return;
  const active = document.activeElement;
  const ours = active == null || active === document.body || (container != null && container.contains(active));
  const openerUsable =
    opener != null &&
    opener !== document.body &&
    opener.isConnected &&
    (container == null || !container.contains(opener));
  let fallback: HTMLElement | null = null;
  for (const sel of FOCUS_FALLBACK_SELECTOR) {
    const el = document.querySelector<HTMLElement>(sel);
    if (el && (container == null || !container.contains(el))) {
      fallback = el;
      break;
    }
  }
  const otherModalOpen = Array.from(document.querySelectorAll(OPEN_MODAL_SELECTOR)).some(
    (el) => container == null || !(el === container || container.contains(el) || el.contains(container)),
  );
  const target = focusReturnTarget({ ours, opener, openerUsable, fallback, otherModalOpen });
  if (!target) return;
  if (target === fallback && !target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
  target.focus({ preventScroll: true });
}
