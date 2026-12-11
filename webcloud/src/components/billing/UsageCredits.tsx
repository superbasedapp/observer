// UsageCredits - loads the account's usage-credits wallet and renders
// UsageCreditsCard. The Billing page mounts it only when the billing view
// says the deployment runs usage credits (usage_credits), so the credits
// API is never called otherwise; a 501 still renders nothing. A card or
// top-up opens Paddle's checkout for the server's transaction through the
// portal's one Paddle.js owner (paddleCheckout.ts); on a simulated local
// service it opens the session's own page. A checkout that cannot open
// rejects, and the panel says why. The webhook settles the card or credit, so the view
// is reloaded when Paddle reports the checkout completed.

import { ErrorPanel } from "../LoadState";
import { invalidatePortal, usePortalQuery } from "../../lib/query";
import { getCredits, setCreditsCap, startCreditsSession, turnAutoTopUpOn } from "../../api";
import type { CreditsSession, CreditsView } from "../../api";
import { ensurePaddleReady, loadPaddleJs } from "./paddleCheckout";
import { UsageCreditsCard } from "./UsageCreditsCard";

async function openCheckout(s: CreditsSession): Promise<void> {
  if (!s.paddle) {
    // With "noopener" window.open always answers null, so open a plain tab
    // and drop the opener; null then means a blocked pop-up.
    const w = window.open(s.url, "_blank");
    if (!w) {
      throw new Error("the browser blocked the new tab");
    }
    w.opener = null;
    return;
  }
  await loadPaddleJs();
  const paddle = ensurePaddleReady(
    { available: true, environment: s.paddle.environment, client_token: s.paddle.clientToken, prices: [], trial_days: 0 },
    (event) => {
      if (event.name === "checkout.completed") {
        // The webhook lands shortly after; reload then.
        window.setTimeout(() => invalidatePortal("credits"), 3000);
      }
    },
  );
  paddle.Checkout.open({ transactionId: s.paddle.transactionId, settings: { displayMode: "overlay" } });
}

export function UsageCredits() {
  const q = usePortalQuery<CreditsView | null>("credits", getCredits, []);
  if (q.error && q.data === undefined) {
    return <ErrorPanel what="usage credits" error={q.error} onRetry={q.reload} />;
  }
  if (!q.data) {
    return null;
  }
  return (
    <UsageCreditsCard
      view={q.data}
      onSetCap={async (cents) => {
        await setCreditsCap(cents);
        invalidatePortal("credits");
      }}
      onAutoTopUpOn={async () => {
        await turnAutoTopUpOn();
        invalidatePortal("credits");
      }}
      onSession={startCreditsSession}
      onOpenCheckout={openCheckout}
    />
  );
}
