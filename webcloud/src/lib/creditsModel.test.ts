import assert from "node:assert/strict";
import test from "node:test";

import {
  autoTopUpOffLine,
  capHelp,
  capLine,
  cardLine,
  checkoutFailure,
  creditLeftLine,
  grantLabel,
  monthLabel,
  parseCapDollars,
  showUsageCredits,
  usageByMonth,
  usd,
} from "./creditsModel.ts";

test("usd renders integer cents", () => {
  const cases: [number, string][] = [
    [0, "$0.00"],
    [5, "$0.05"],
    [1000, "$10.00"],
    [8000, "$80.00"],
    [123456, "$1,234.56"],
    [-100, "-$1.00"],
  ];
  for (const [cents, want] of cases) {
    assert.equal(usd(cents), want, `usd(${cents})`);
  }
});

test("parseCapDollars takes whole dollars up to the maximum", () => {
  const max = 500000;
  const cases: { input: string; cents?: number; error?: RegExp }[] = [
    { input: "0", cents: 0 },
    { input: "50", cents: 5000 },
    { input: " $1,000 ", cents: 100000 },
    { input: "5000", cents: 500000 },
    { input: "5001", error: /at most \$5,000\.00/ },
    { input: "12.50", error: /whole dollars/ },
    { input: "-5", error: /whole dollars/ },
    { input: "", error: /whole dollars/ },
  ];
  for (const c of cases) {
    const got = parseCapDollars(c.input, max);
    if (c.error) {
      assert.match(got.error ?? "", c.error, c.input);
    } else {
      assert.equal(got.cents, c.cents, c.input);
    }
  }
});

test("cardLine says what happens past the credit", () => {
  assert.match(cardLine({ status: "none", chargeable: false }), /No card on file/);
  assert.match(
    cardLine({ status: "on_file", brand: "visa", last4: "4242", chargeable: true }),
    /^Visa ending 4242 is on file\. Usage past your credit is charged/,
  );
  assert.match(cardLine({ status: "on_file", last4: "3184", chargeable: true, testCard: true }), /test card: nothing is charged/);
  assert.match(cardLine({ status: "on_file", chargeable: false }), /cannot be charged/);
  assert.match(cardLine({ status: "removed", chargeable: false }), /removed/);
  // Saved without Paddle's card details (check S2): saved and being
  // checked, never "cannot be charged".
  for (const chargeable of [true, false]) {
    const line = cardLine({ status: "on_file", chargeable, checking: true });
    assert.match(line, /^Your card is saved\. The card credit is being checked/);
    assert.doesNotMatch(line, /cannot be charged|failed|declined/);
  }
});

test("usageByMonth groups, totals and orders newest first", () => {
  const months = usageByMonth([
    { period: "2026-11", product: "sandhold.compute", label: "Sandboxes", cents: 120, open: false },
    { period: "2026-12", product: "sandhold.compute", label: "Sandboxes", cents: 30, open: true },
    { period: "2026-11", product: "sandhold.commands", label: "Commands", cents: 15, open: false },
    { period: "2026-11", product: "sandhold.vault_cpu", label: "Vault busy CPU", cents: 0, open: false },
  ]);
  assert.deepEqual(
    months.map((m) => [m.period, m.open, m.totalCents, m.rows.length]),
    [
      ["2026-12", true, 30, 1],
      ["2026-11", false, 135, 2],
    ],
  );
});

test("monthLabel and grantLabel never show a raw token", () => {
  assert.equal(monthLabel("2026-11"), "November 2026");
  assert.equal(monthLabel("nope"), "nope");
  assert.equal(grantLabel("starter"), "Starter credit");
  assert.equal(grantLabel("verified"), "Card on file credit");
  assert.equal(grantLabel("something_new"), "Free credit");
});

test("capLine: a $0 cap is a cap, not a missing one", () => {
  assert.equal(capLine(0), "cap $0: credit only, no further usage past it is billed");
  assert.doesNotMatch(capLine(0), /no cap/);
  assert.equal(capLine(5000), "of a $50.00 cap");
});

test("autoTopUpOffLine says why and how to turn it on", () => {
  assert.equal(
    autoTopUpOffLine("the card on file declined an auto top-up"),
    "The card on file declined an auto top-up. Turn it on again here, or replace the card.",
  );
  assert.match(autoTopUpOffLine(""), /^The card on file declined/);
});

test("capHelp states the cap ruling: at once, never un-billing", () => {
  const help = capHelp(500000);
  assert.match(help, /At most \$5,000\.00 a month/);
  assert.match(help, /applies at once/);
  assert.match(help, /never takes back usage already billable this month/);
  assert.doesNotMatch(help, /highest/);
});

test("creditLeftLine never calls several open months 'this month'", () => {
  const line = creditLeftLine(8000, 150);
  assert.equal(line, "balance $80.00, usage not yet billed $1.50");
  assert.doesNotMatch(line, /this month/);
});

test("cardLine says why a card earned no card credit", () => {
  const line = cardLine({ status: "on_file", brand: "visa", last4: "4242", chargeable: true, creditUsedElsewhere: true });
  assert.match(line, /already earned its card credit on another account/);
  assert.doesNotMatch(cardLine({ status: "on_file", brand: "visa", last4: "4242", chargeable: true }), /another account/);
});

test("checkoutFailure says the payment window did not open and why", () => {
  assert.match(checkoutFailure(new Error("could not load Paddle.js")), /did not open \(could not load Paddle\.js\)/);
  assert.match(checkoutFailure("x"), /did not open \(it did not load\)/);
});

test("showUsageCredits only when the billing view says so", () => {
  assert.equal(showUsageCredits({ usage_credits: true }), true);
  assert.equal(showUsageCredits({ usage_credits: false }), false);
  assert.equal(showUsageCredits({}), false);
});
