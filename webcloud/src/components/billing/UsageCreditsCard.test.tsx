// Render tests of the Billing page's Usage credits panel: the money is
// shown in dollars from integer cents, the card line says what happens past
// the credit, and a simulated service says nothing is charged.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { UsageCreditsCard } from "./UsageCreditsCard";
import type { CreditsView } from "../../api";

function view(over: Partial<CreditsView> = {}): CreditsView {
  return {
    wallet: "acc_01jcwallet000000000000000",
    balanceCents: 8000,
    creditLeftCents: 7850,
    openUsageCents: 150,
    monthPaygCents: 0,
    capCents: 5000,
    maxCapCents: 500000,
    mayCreate: true,
    grants: [
      { kind: "starter", cents: 1000, at: "2026-12-01T00:00:00Z", note: "" },
      { kind: "verified", cents: 7000, at: "2026-12-02T00:00:00Z", note: "" },
    ],
    usage: [{ period: "2026-12", product: "sandhold.compute", label: "Sandboxes", cents: 150, open: true }],
    card: { status: "on_file", brand: "visa", last4: "4242", chargeable: true },
    invoices: [],
    provider: { provider: "paddle", label: "Paddle", testMode: false, simulated: false },
    grantRules: [
      { kind: "starter", when: "with no card", cents: 1000 },
      { kind: "verified", when: "in all once a card is on file", cents: 8000 },
    ],
    ...over,
  };
}

test("the panel shows the credit, the grants, the usage and the card", () => {
  const out = renderToStaticMarkup(<UsageCreditsCard view={view()} />);
  assert.match(out, /Usage credits/);
  // The stat values count up on the client; the static render shows the
  // detail line.
  assert.match(out, /balance \$80\.00, usage not yet billed \$1\.50/);
  assert.match(out, /Starter credit/);
  assert.match(out, /Card on file credit/);
  assert.match(out, /December 2026 \(so far\)/);
  assert.match(out, /Sandboxes/);
  assert.match(out, /Visa ending 4242 is on file/);
  assert.match(out, /Replace card/);
  assert.match(out, /of a \$50\.00 cap/);
  assert.doesNotMatch(out, /Simulated/);
});

test("no card: the panel offers one and says usage stops", () => {
  const out = renderToStaticMarkup(
    <UsageCreditsCard
      view={view({ card: { status: "none", chargeable: false }, mayCreate: false, reason: "Your free credit is used up. Add a card to continue.", capCents: 0 })}
    />,
  );
  assert.match(out, /Add a card/);
  assert.match(out, /No card on file/);
  assert.match(out, /Usage stopped/);
  assert.match(out, /free credit is used up/);
  assert.match(out, /cap \$0: credit only, no further usage past it is billed/);
  assert.match(out, /never takes back usage already billable this month/);
});

test("a declined auto top-up shows auto top-up off with a way to turn it on", () => {
  const out = renderToStaticMarkup(
    <UsageCreditsCard view={view({ autoTopUpOff: "the card on file declined an auto top-up" })} onAutoTopUpOn={async () => {}} />,
  );
  assert.match(out, /Auto top-up is off/);
  assert.match(out, /The card on file declined an auto top-up/);
  assert.match(out, /Turn auto top-up on/);
  const on = renderToStaticMarkup(<UsageCreditsCard view={view({})} />);
  assert.doesNotMatch(on, /Auto top-up is off/);
});

test("a simulated service says nothing is charged", () => {
  const out = renderToStaticMarkup(
    <UsageCreditsCard view={view({ provider: { provider: "simulated", label: "Simulated", testMode: true, simulated: true } })} />,
  );
  assert.match(out, /Simulated: nothing is charged/);
});
