import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { LogOut } from "lucide-react";
import { Button } from "@shared/primitives/Button";
import { Callout } from "@shared/primitives/Callout";
import { logout } from "../api";
import { AuthShell } from "../components/AuthShell";
import { signOutOutcome, type SignedInNotice } from "../lib/signInModel";

// ReturnedNotice is what a signed-in visitor sees when the sign-in callback
// sent them back with a notice (signInModel.signedInNotice): a forced sign-in
// the sign-in service answered from its own session (reauth_not_performed,
// r4 S1; reauth_not_performed_no_signout when signing out here cannot end
// that session, r5 nit), or a confirm-it's-you finished with another account
// (reauth_mismatch). It replaces the home page once; both ways on are one
// click: sign out (which ends the provider's session too, PORTAL-LOGOUT-1),
// or continue to the console.
export function ReturnedNotice({ notice }: { notice: SignedInNotice }) {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // A sign-out that failed leaves the browser here with the reason: the
  // signed-out page would say it had signed out, and the sign-in service's
  // session, which this notice is about ending, was not (signOutOutcome).
  async function onSignOut() {
    setBusy(true);
    setError(null);
    const outcome = await signOutOutcome(logout);
    if ("destination" in outcome) {
      window.location.assign(outcome.destination);
      return;
    }
    setError(outcome.error);
    setBusy(false);
  }

  const signOut = (
    <Button
      variant={notice.signOutFirst ? "primary" : "secondary"}
      iconLeft={LogOut}
      loading={busy}
      onClick={() => void onSignOut()}
    >
      Sign out
    </Button>
  );
  const proceed = (
    <Button variant={notice.signOutFirst ? "secondary" : "primary"} onClick={() => navigate("/home", { replace: true })}>
      Continue to the console
    </Button>
  );

  return (
    <AuthShell title={notice.title} intro={notice.body}>
      <div className="flex flex-col gap-3">
        {error && <Callout tone="danger">{error}</Callout>}
        {notice.signOutFirst ? (
          <>
            {signOut}
            {proceed}
          </>
        ) : (
          <>
            {proceed}
            {signOut}
          </>
        )}
      </div>
    </AuthShell>
  );
}
