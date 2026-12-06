// TopBar - the full-width top status bar above <main>, matching the local
// dashboard's shell (web/src/components/TopBar.tsx). The portal has none of
// the dashboard's operational surfaces (export/refresh, status pills,
// instance switcher, help drawer) - this is the plain header the app needs:
// a page label on the left, and the signed-in account + theme toggle + sign
// out on the right. Compact is a switch in Settings, Appearance (L-266 item
// 7), not a bar control.
//
// The account chip shows WHO is signed in, in the most human form available:
// the display name the identity provider gave, then the email, then a
// shortened account id. The full email (and the account id, which support
// asks for) stays reachable through the chip's themed tooltip, so the bar
// carries the identity without spending a line of chrome on a UUID.

import { getAccountId, getProfile, logout } from "../api";
import { signOutDestination } from "../lib/signInModel";
import { clearConsentState } from "../consent";
import { ThemeToggle } from "./ThemeToggle";
import { BrandLockup } from "./BrandMark";
import { fmtShortId } from "@shared/lib/format";
import { Button } from "@shared/primitives/Button";
import { Tooltip } from "@shared/primitives/Tooltip";

/** accountChip resolves what to show and what to reveal on hover. Returns null
 * when nothing at all is known, so the chip is omitted rather than blank. */
function accountChip(
  accountId: string | null,
  profile: { email: string; display_name: string } | null,
): { label: string; title: string[]; mono: boolean } | null {
  const name = profile?.display_name?.trim() ?? "";
  const email = profile?.email?.trim() ?? "";

  // The tooltip always carries the full identity: the email when there is one,
  // and the account id, which is what support and the CLI ask for.
  const titleParts: string[] = [];
  if (email) titleParts.push(email);
  if (accountId) titleParts.push("Account " + accountId);
  const title = titleParts.length > 0 ? titleParts : ["Signed in"];

  if (name) return { label: name, title, mono: false };
  if (email) return { label: email, title, mono: false };
  if (accountId)
    return { label: fmtShortId(accountId), title, mono: true };
  return null;
}

export function TopBar() {
  const chip = accountChip(getAccountId(), getProfile());

  // Sign-out ends our session, then sends the browser through the identity
  // provider's own sign-out (when the server returned one) to the signed-out
  // page, which offers a sign-in with a different account (PORTAL-LOGOUT-1).
  async function onSignOut() {
    let logoutUrl: string | null = null;
    try {
      logoutUrl = await logout();
    } finally {
      clearConsentState();
      window.location.assign(signOutDestination(logoutUrl));
    }
  }

  return (
    <header className="topbar">
      {/* The page's own heading (with its intro line) names the page, so the
          bar no longer repeats it. On phones, where the sidebar collapses to
          a nav strip without its brand row, the bar carries the brand. */}
      <div className="topbar-brand">
        <BrandLockup size={17} />
      </div>
      <div className="topbar-actions">
        {chip && (
          <Tooltip
            side="bottom"
            content={
              <span className="flex flex-col gap-0.5">
                {chip.title.map((line) => (
                  <span key={line}>{line}</span>
                ))}
              </span>
            }
          >
            <span
              tabIndex={0}
              className={
                (chip.mono ? "topbar-account mono" : "topbar-account") +
                " focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-ring"
              }
            >
              {chip.label}
            </span>
          </Tooltip>
        )}
        <ThemeToggle />
        <Button variant="ghost" size="sm" onClick={onSignOut}>
          Sign out
        </Button>
      </div>
    </header>
  );
}
