// overlayEscape: the ONE Escape rule shared by every overlay and every
// control that can sit inside one.
//
//   - An inner popover (EntityMultiPicker's list, ComboChip, ConfirmButton's
//     reason field, DateRangePopover) that consumes an Escape calls
//     preventDefault (and stopPropagation) on it.
//   - An overlay (SlideOver, Modal) listens for Escape on `document` and
//     closes only on an Escape nobody handled first.
//
// So Escape in a picker inside a drawer closes the picker list, and the next
// Escape closes the drawer; the form in the drawer is never dropped by a key
// meant for the list. Pure, so the predicate is unit-tested.

/** The two facts of a keydown the overlay rule reads. */
export interface OverlayKeyFacts {
  key: string;
  defaultPrevented: boolean;
}

/** overlayClosesOn: an overlay closes on Escape unless a control inside it
 *  already handled that Escape (defaultPrevented). */
export function overlayClosesOn(e: OverlayKeyFacts): boolean {
  return e.key === "Escape" && !e.defaultPrevented;
}

/** The parts of a keydown an inner popover's Escape rule touches. */
export interface PopoverKeyEvent {
  key: string;
  preventDefault(): void;
  stopPropagation(): void;
}

/** consumePopoverEscape is the inner-popover half of the rule: an Escape
 *  while the popover is open is the popover's (preventDefault +
 *  stopPropagation, so the enclosing overlay stays open) and the caller
 *  closes it; a closed popover, or another key, is left alone. Returns
 *  whether the key was consumed. EntityMultiPicker's input and root both use
 *  it, so an Escape from a focused row (EX-8) is handled the same way. */
export function consumePopoverEscape(e: PopoverKeyEvent, open: boolean): boolean {
  if (e.key !== "Escape" || !open) return false;
  e.preventDefault();
  e.stopPropagation();
  return true;
}
