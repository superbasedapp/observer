import { createContext, useContext } from "react";

// scanOpener: the Code security page's way to open its Scan dialog, handed
// to cards deep in a tab (the Scanners tab's osv-scanner row offers "Scan
// now") without threading a prop through every tab between. The page
// provides it around its tabs; outside the page (a component test, another
// page) it is null and the card hides what needs it.

/** ScanOpenerContext carries the page's "open the Scan dialog" (all projects). */
export const ScanOpenerContext = createContext<(() => void) | null>(null);

/** useScanOpener is the page's Scan dialog opener, or null outside the page. */
export function useScanOpener(): (() => void) | null {
  return useContext(ScanOpenerContext);
}
