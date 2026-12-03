import type { CloudSignInView } from "./types.ts";

// cloudSignIn turns the `sign_in` block of GET /api/cloud/status into what
// Settings > Account says about an expired sign-in (RELAY-LT-1): a stored
// sign-in that expired and cannot renew itself is "Sign-in expired. Sign in
// again.", with the reason in plain words, never "Signed in".

/** What the account card shows for an expired sign-in. */
export type SignInExpiry = {
  /** The headline: "Sign-in expired. Sign in again." */
  headline: string;
  /** Why, as one sentence ("" when the cloud gave no reason). */
  reason: string;
};

export const SIGN_IN_EXPIRED_HEADLINE = "Sign-in expired. Sign in again.";

/** signInExpiry is the expired sign-in, or null when it is not expired. */
export function signInExpiry(si: CloudSignInView | null | undefined): SignInExpiry | null {
  if (!si || !si.known || !si.expired) return null;
  const why = (si.expired_text ?? "").trim();
  return {
    headline: SIGN_IN_EXPIRED_HEADLINE,
    reason: why ? `${why.charAt(0).toUpperCase()}${why.slice(1)}.` : "The sign-in expired and cannot renew itself.",
  };
}
