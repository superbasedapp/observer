// tableKeys: the keyboard rules of DataTable's clickable rows and sortable
// headers (an accessibility pass, 2026-12). Pure, so the rules are unit-tested.
//
// A row with onRowClick (and a sortable header) is a tab stop: Enter or
// Space on the row / header itself activates it, exactly as a click does. A
// key pressed on a control INSIDE the row (a checkbox, an "Open turn"
// button, a link) is that control's own and never also activates the row.

/** The facts of a keydown the activation rule reads. */
export interface ActivationKeyFacts {
  key: string;
  /** The key was pressed on the row / header itself, not on a descendant. */
  onSelf: boolean;
  /** An auto-repeat of a held key. */
  repeat?: boolean;
  /** Any of ctrl / meta / alt held (a shortcut, not an activation). */
  modified?: boolean;
}

/** activatesOnKey: Enter or Space on the element itself, no modifier, not an
 *  auto-repeat. */
export function activatesOnKey(f: ActivationKeyFacts): boolean {
  if (!f.onSelf || f.repeat || f.modified) return false;
  return f.key === "Enter" || f.key === " " || f.key === "Spacebar";
}

/** ariaSortFor maps a TanStack sort state onto aria-sort for a sortable
 *  header. */
export function ariaSortFor(sorted: false | "asc" | "desc"): "ascending" | "descending" | "none" {
  return sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : "none";
}

/** FOCUS_RING_INSET is the visible keyboard-focus ring of a focusable table
 *  row or header cell (an inset outline: a box-shadow ring is not painted on
 *  a <tr>). */
export const FOCUS_RING_INSET =
  "focus:outline-none focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent";
