// signInModel - the pure rules of the console's signed-out entry (hosted
// sign-in fix, lane A): the sign-in and the sign-up ("Create an account")
// variants of the one page, the server start link each sends the browser to,
// and the copy. No React, no fetch: SignIn.tsx renders these and
// signInModel.test.ts pins them.

import { safeReturnTo } from "./connectModel.ts";

/** SignInVariant is which entry the page is: "/" (sign in) or "/sign-up"
 * (create an account). */
export type SignInVariant = "sign-in" | "sign-up";

/** WORKOS_START_PATH is the server's rate-limited sign-in start
 * (internal/cloudserver/api/portalauth.go handleWorkOSStart). The path keeps
 * the broker name; nothing a person reads does. */
export const WORKOS_START_PATH = "/portal/auth/workos/start";

/** SIGN_UP_ROUTE is the router path of the create-an-account entry (under the
 * /portal basename: https://cloud.superbased.app/portal/sign-up). */
export const SIGN_UP_ROUTE = "/sign-up";

/** START_SCREEN is the server start's screen_hint per variant: a sign-up
 * opens AuthKit's sign-up screen; a sign-in sends no hint (the default
 * screen). The server accepts exactly these values (parseScreenHint). */
const START_SCREEN: Readonly<Record<SignInVariant, string | null>> = {
  "sign-in": null,
  "sign-up": "sign-up",
};

/** startUrl is the server start link for a variant, carrying return_to when
 * it is a safe /portal/ path (connectModel.safeReturnTo; the server checks it
 * again). A sign-up also carries accept: the documents' list the page showed
 * (the server's auth-config signup_accept), which the server records with the
 * new account; without it the server refuses to create one. With it goes
 * accept_nonce, the one-time nonce this page asked the server for
 * (api.signupAcceptanceNonce): the server takes the acceptance only with
 * the nonce its cookie in this browser holds, so a link made elsewhere
 * cannot accept for anyone. */
export function startUrl(
  variant: SignInVariant,
  returnTo: string | null,
  accept?: string | null,
  acceptNonce?: string | null,
): string {
  const q = new URLSearchParams();
  const screen = START_SCREEN[variant];
  if (screen) q.set("screen_hint", screen);
  const back = safeReturnTo(returnTo);
  if (back) q.set("return_to", back);
  if (variant === "sign-up" && accept) {
    q.set("accept", accept);
    if (acceptNonce) q.set("accept_nonce", acceptNonce);
  }
  const qs = q.toString();
  return qs ? `${WORKOS_START_PATH}?${qs}` : WORKOS_START_PATH;
}

/** VariantText is one variant's copy. */
export interface VariantText {
  title: string;
  lead: string;
  /** primary is the main button, which starts this variant. */
  primary: string;
  /** busy is the main button's label while the browser leaves for sign-in. */
  busy: string;
  /** otherPrompt and otherAction offer the other variant. */
  otherPrompt: string;
  otherAction: string;
  sendsNothing: string;
  /** provider says where the next page is: the sign-in service's own page,
   * which carries little of superbased's look. */
  provider: string;
}

const SENDS_NOTHING = "Signing in alone sends nothing from your machine.";

/** PROVIDER_NAME is the sign-in service whose pages the buttons open. It is
 * named on purpose (operator, 2026-11-18): those pages are on a WorkOS
 * address with little of superbased's look, and a person told so beforehand
 * does not take them for a glitch or a phishing page. */
export const PROVIDER_NAME = "WorkOS";
const LEAD =
  "An account gives you one dashboard across your machines, teams, and AI session titles (opt-in).";

/** SIGN_IN_COPY is each variant's copy (index.html carries the sign-in lines
 * for a browser with JavaScript off). */
export const SIGN_IN_COPY: Readonly<Record<SignInVariant, VariantText>> = {
  "sign-in": {
    title: "Sign in to superbased",
    lead: LEAD,
    primary: "Continue with your superbased account",
    busy: "Opening sign-in",
    otherPrompt: "New to superbased?",
    otherAction: "Create an account",
    sendsNothing: SENDS_NOTHING,
    provider: `Sign-in opens on ${PROVIDER_NAME}, the sign-in service superbased uses, and brings you back here.`,
  },
  "sign-up": {
    title: "Create your superbased account",
    lead: LEAD,
    primary: "Create an account",
    busy: "Opening sign-up",
    otherPrompt: "Already have an account?",
    otherAction: "Sign in",
    sendsNothing: SENDS_NOTHING,
    provider: `Your account is created on ${PROVIDER_NAME}, the sign-in service superbased uses, and you come straight back here.`,
  },
};

/** SignupDocument is one document a new account accepts (auth-config
 * signup_documents). */
export interface SignupDocument {
  doc: string;
  version: string;
  title: string;
  url: string;
}

/** documentLabel names a document with its version: a Terms version is its
 * date, a Privacy Policy version its policy number. */
export function documentLabel(d: SignupDocument): string {
  return /^\d{4}-\d{2}-\d{2}$/.test(d.version) ? `${d.title} (${d.version})` : `${d.title} (version ${d.version})`;
}

/** needsAcceptance says whether a sign-up here records an acceptance: the
 * server named the documents, or the list a sign-up start carries back
 * (auth-config signup_documents / signup_accept). An older server names
 * neither. */
export function needsAcceptance(docs: readonly SignupDocument[], accept: string | null): boolean {
  return docs.length > 0 || Boolean(accept);
}

/** ACCEPT_AND_CREATE is the label of every button that starts a sign-up
 * carrying the acceptance. A new account's acceptance of the Terms needs
 * that click (v1.49.2 lead ruling): nothing starts a sign-up carrying it on
 * its own, and the button says what choosing it does. */
export const ACCEPT_AND_CREATE = "Accept and create an account";

/** signUpLabel is the label of a button that starts a sign-up: the
 * acceptance label when the sign-up records one, else the variant's own. */
export function signUpLabel(needs: boolean): string {
  return needs ? ACCEPT_AND_CREATE : SIGN_IN_COPY["sign-up"].primary;
}

/** acceptanceText is the line the create-an-account action carries: what the
 * person accepts by creating the account. Empty when the server named no
 * documents (an older server). */
export function acceptanceText(docs: readonly SignupDocument[]): string {
  if (docs.length === 0) return "";
  const names = docs.map(documentLabel);
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
  return `By creating an account you accept the ${list}.`;
}

/** SIGNALS_TEXT is the sign-up signal disclosure, shown when the server keeps
 * them (auth-config signup_signals): Rahul, 2026-12-06, balance provider
 * security with user transparency. The prefix is a /24 or /48 network, kept
 * and sent as it is (not hashed; v1.49.2 CLD-4), and the outbox's hourly
 * sweeper drops it at 90 days. */
export const SIGNALS_TEXT =
  "To stop free-trial abuse, your network prefix (never your full IP address) and your browser family are kept for at most 90 days.";

/** otherVariant is the variant the page's second action starts. */
export function otherVariant(v: SignInVariant): SignInVariant {
  return v === "sign-in" ? "sign-up" : "sign-in";
}

/** autoStarts says whether the page leaves for the provider by itself once
 * it knows browser sign-in is on: only the create-an-account entry does, and
 * only when the sign-up records no acceptance (needsAcceptance false, an
 * older server). Where it records one, a new account's acceptance needs a
 * click on ACCEPT_AND_CREATE (v1.49.2 lead ruling), so the page waits for
 * it. The page also does not leave when the server sent the visitor back
 * with a notice to read (signInErrorNotice). (A
 * "Get started" link should land on the sign-up screen, not on a button.)
 * It counts down AUTO_START_SECONDS first, saying where it is going, with
 * "Continue now" and "Stay on this page"; an instant hand-off flashed the
 * console and then a page without superbased's name, which read as a glitch
 * (operator, 2026-11-18). The page leaves with location.replace, so Back
 * from the provider returns to the page before it, never to a page that
 * leaves again. */
export function autoStarts(v: SignInVariant, needs: boolean): boolean {
  return v === "sign-up" && !needs;
}

/** AUTO_START_SECONDS is the create-an-account entry's countdown before it
 * leaves for the sign-up page by itself (autoStarts). */
export const AUTO_START_SECONDS = 10;

/** countdownText is the countdown's line for the seconds left: whole
 * seconds, never below zero, "1 second" singular. */
export function countdownText(secondsLeft: number): string {
  const s = Math.max(0, Math.ceil(secondsLeft));
  if (s === 0) return `Opening the ${PROVIDER_NAME} sign-up page now`;
  return `Opening the ${PROVIDER_NAME} sign-up page in ${s} ${s === 1 ? "second" : "seconds"}`;
}

/** COUNTDOWN_ACTIONS are the countdown's two buttons. */
export const COUNTDOWN_ACTIONS = {
  now: "Continue now",
  stay: "Stay on this page",
} as const;

/** SIGN_IN_ERROR_PARAM is the query parameter the server's callback sends a
 * browser back with when a sign-in cannot finish but signing in again will
 * (internal/cloudserver/api/portalauth.go callbackRefuse, L-142). */
export const SIGN_IN_ERROR_PARAM = "signin_error";

/** SignInErrorNotice is what the sign-in page says about a returned code. */
export interface SignInErrorNotice {
  title: string;
  body: string;
}

const START_AGAIN: SignInErrorNotice = {
  title: "Sign in again.",
  body:
    "That sign-in page was open too long, or was opened in another tab or browser. If you just created your account, it is ready: sign in to continue.",
};

/** SIGN_IN_ERROR_NOTICES maps each code the callback sends back to its
 * notice; a code not in the table shows nothing. */
const SIGN_IN_ERROR_NOTICES: Readonly<Record<string, SignInErrorNotice>> = {
  transaction_missing: START_AGAIN,
  state_mismatch: START_AGAIN,
  transaction_invalid: START_AGAIN,
  code_rejected: START_AGAIN,
  provider_error: {
    title: "Sign-in was cancelled.",
    body: "Nothing was changed. You can sign in again when you are ready.",
  },
  // A sign-in that would create an account without the acceptance
  // (internal/cloudserver/api/signup.go): sent to the sign-up page.
  acceptance_required: {
    title: "One more step to create your account.",
    body: `Read the terms below, then choose ${ACCEPT_AND_CREATE}. No account was created yet.`,
  },
  // A confirm-it's-you step finished after the console session it was for
  // had ended (signed out in another tab, or revoked): nothing was changed.
  session_ended: {
    title: "Your session ended.",
    body:
      "You were signed out while confirming it's you, so nothing was changed. Sign in again, then try the change once more.",
  },
  // A sign-in that had to be a fresh one (a team's sign-in asked for it, or
  // confirming it's you) that the sign-in service answered from the session
  // it already had (r4 S1): the console stops here instead of going back to
  // ask again, round after round. Signing out ends that session too, so the
  // next try asks.
  reauth_not_performed: {
    title: `${PROVIDER_NAME} did not ask you to sign in again.`,
    body:
      `It signed you in from the session it already had, so this did not count as a fresh sign-in and nothing that needed one was changed. Sign out, which also signs you out of ${PROVIDER_NAME}, then sign in again and try once more.`,
  },
  // The same, when the console holds no session id for the sign-in service
  // (it did not send one), so signing out here cannot end its session and
  // the next try would be answered the same way (r5 nit): the way back is to
  // end it in the browser.
  reauth_not_performed_no_signout: {
    title: `${PROVIDER_NAME} did not ask you to sign in again.`,
    body:
      `It signed you in from the session it already had, so this did not count as a fresh sign-in and nothing that needed one was changed. Signing out here cannot end that ${PROVIDER_NAME} session, so close every window of this browser (or clear its cookies for the sign-in page), then sign in again and try once more.`,
  },
  // Confirming it's you finished with an account other than the one signed
  // in on this browser.
  reauth_mismatch: {
    title: "That was a different account.",
    body:
      "You confirmed it's you with an account other than the one signed in here, so nothing was changed. Try again with the account you are signed in with.",
  },
};

/** SIGNED_IN_NOTICE_CODES are the codes the server sends a browser that is
 * still signed in with (portalauth.go portalNoticePath): the console shows
 * them in place of the home page, with a way to sign out. Every other code
 * means the browser holds no session and the sign-in page shows it. */
const SIGNED_IN_NOTICE_CODES: ReadonlySet<string> = new Set([
  "reauth_not_performed",
  "reauth_not_performed_no_signout",
  "reauth_mismatch",
]);

/** SignedInNotice is a returned notice for a signed-in visitor: the notice,
 * and whether signing out is the way forward (it is the first action). */
export interface SignedInNotice extends SignInErrorNotice {
  signOutFirst: boolean;
}

/** signedInNotice is the notice for a signed-in visitor's query string, or
 * null when it carries none meant for one. */
export function signedInNotice(search: string): SignedInNotice | null {
  const code = new URLSearchParams(search).get(SIGN_IN_ERROR_PARAM);
  if (!code || !SIGNED_IN_NOTICE_CODES.has(code)) return null;
  const n = signInErrorNotice(search);
  return n ? { ...n, signOutFirst: code === "reauth_not_performed" } : null;
}

/** signInErrorNotice is the notice for the page's query string, or null. */
export function signInErrorNotice(search: string): SignInErrorNotice | null {
  const code = new URLSearchParams(search).get(SIGN_IN_ERROR_PARAM);
  if (!code || !Object.prototype.hasOwnProperty.call(SIGN_IN_ERROR_NOTICES, code)) return null;
  return SIGN_IN_ERROR_NOTICES[code];
}

/** SIGNED_OUT_PARAM is the query parameter the console's signed-out page
 * carries (signed_out=1): where a sign-out lands, after AuthKit's own sign-out
 * when the server returned one (internal/cloudserver/api/portal.go
 * portalSignedOutPath, PORTAL-LOGOUT-1). */
export const SIGNED_OUT_PARAM = "signed_out";

/** SIGNED_OUT_PATH is the console's signed-out page: the sign-in entry with
 * signed_out=1. The server's AuthKit sign-out returns to the same place. */
export const SIGNED_OUT_PATH = `/portal/?${SIGNED_OUT_PARAM}=1`;

/** signedOut says whether the page's query string is the signed-out page. */
export function signedOut(search: string): boolean {
  return new URLSearchParams(search).get(SIGNED_OUT_PARAM) === "1";
}

/** SIGNED_OUT_COPY is the signed-out page's copy: it says the sign-out
 * happened, and offers to sign in again or as someone else. */
export const SIGNED_OUT_COPY = {
  title: "Signed out",
  lead: "You have signed out of superbased in this browser.",
  primary: "Continue",
  switchAccount: "Sign in with a different account",
} as const;

/** switchAccountUrl is the server start link for "Sign in with a different
 * account": a sign-in with reauth=1, which makes the provider ask who is
 * signing in rather than reuse a session it still holds. */
export function switchAccountUrl(returnTo: string | null): string {
  const q = new URLSearchParams();
  q.set("reauth", "1");
  const back = safeReturnTo(returnTo);
  if (back) q.set("return_to", back);
  return `${WORKOS_START_PATH}?${q.toString()}`;
}

/** SignOutOutcome is what a sign-out from a notice came to: where the
 * browser goes, or why it stays. */
export type SignOutOutcome = { destination: string } | { error: string };

/** signOutOutcome runs logout (api.logout) and says where the browser goes
 * after it: signOutDestination of the provider's sign-out URL. When logout
 * throws, the session may still be live and the provider's session was
 * certainly not ended, so the browser does not go to the signed-out page,
 * which would say it had signed out (r5 nit): the caller stays and shows the
 * error, and signing out can be tried again. */
export async function signOutOutcome(logout: () => Promise<string | null>): Promise<SignOutOutcome> {
  try {
    return { destination: signOutDestination(await logout()) };
  } catch (e) {
    const why = e instanceof Error && e.message ? e.message : "the request failed";
    return { error: `Signing out did not finish (${why}), so you are still signed in. Try again.` };
  }
}

/** signOutDestination is where the browser goes after the server ended the
 * session: the provider's own sign-out (logout_url, which ends the provider's
 * session too and comes back to SIGNED_OUT_PATH) when the server returned an
 * https one, else the signed-out page directly. Anything else in logout_url
 * is ignored, never followed. */
export function signOutDestination(logoutUrl: string | null | undefined): string {
  if (!logoutUrl) return SIGNED_OUT_PATH;
  let u: URL;
  try {
    u = new URL(logoutUrl);
  } catch {
    return SIGNED_OUT_PATH;
  }
  if (u.protocol !== "https:" || u.username !== "" || u.password !== "") return SIGNED_OUT_PATH;
  return u.toString();
}
