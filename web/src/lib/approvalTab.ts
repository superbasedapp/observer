// approvalTab decides when the connect flow's approval page opens in a new
// tab (RELAY-LT-1, bug 2 of the sealed relay's live test).
//
// A browser lets a page open a tab only inside a user gesture, and the
// approval address arrives a second or two after the click (the daemon asks
// the cloud for it). The old way opened an empty tab inside the click and
// pointed it at the address later; in the live test that tab stayed blank
// (the later navigation of the pre-opened tab did not happen), so the person
// got a dead tab to close and still had to press "Open approval page".
//
// Now no tab opens until there is an address to put in it, so at most ONE
// tab opens and it is always the approval page:
//
//   - the click arms the page (armApprovalTab);
//   - when the address arrives, the page opens it itself only while the
//     browser still counts the click as a user gesture
//     (navigator.userActivation.isActive), once per click
//     (maybeOpenApproval);
//   - otherwise nothing opens, and the "Open approval page" button (a click
//     of its own, never blocked) opens it.
//
// The state is module-level on purpose: the top bar, the Get started panel
// and Settings > Account each run the connect hook, and only one of them may
// open the tab.

/** How the approval tab is opened; the browser's own by default. */
export type ApprovalTabEnv = {
  /** Opens url in a new tab (noopener). */
  open: (url: string) => void;
  /** The browser still counts the last click as a user gesture. */
  activationActive: () => boolean;
};

/** A click on this page started a flow and its tab is not opened yet. */
let armed = false;

/** armApprovalTab records that a click on this page started a flow. */
export function armApprovalTab(): void {
  armed = true;
}

/** disarmApprovalTab forgets the click (the flow ended or failed). */
export function disarmApprovalTab(): void {
  armed = false;
}

/** approvalTabArmed reports whether a click is waiting for its address. */
export function approvalTabArmed(): boolean {
  return armed;
}

/**
 * maybeOpenApproval opens the approval page itself when this page's click
 * started the flow, the address is known, and the browser still counts the
 * click as a gesture. It tries at most once per click (a blocked attempt is
 * not retried: the button is the way through). It reports whether it tried.
 */
export function maybeOpenApproval(url: string | null, env: ApprovalTabEnv = browserApprovalEnv): boolean {
  if (!armed || !url) return false;
  armed = false;
  if (!env.activationActive()) return false;
  env.open(url);
  return true;
}

/** openApprovalPage opens url from the button's own click. */
export function openApprovalPage(url: string | null, env: ApprovalTabEnv = browserApprovalEnv): void {
  if (url) env.open(url);
}

/** browserApprovalEnv is the real browser. */
export const browserApprovalEnv: ApprovalTabEnv = {
  open: (url) => {
    try {
      window.open(url, "_blank", "noopener,noreferrer");
    } catch {
      // Blocked or unavailable: the button stays.
    }
  },
  activationActive: () => {
    try {
      const ua = (navigator as Navigator & { userActivation?: { isActive: boolean } }).userActivation;
      return !!ua?.isActive;
    } catch {
      return false;
    }
  },
};
