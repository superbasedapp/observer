// Component test of the Settings > Pricing "Prices in use" card (lane L-495):
// the one source line in plain words, the stale warning with its next step,
// Check now only where a check is possible, the Source column words, what a
// developer's own price replaces, and "no price" never shown as a zero rate.
// Rendered with react-dom/server from fixed answers of GET /api/config/pricing.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { PricesInUseView } from "@/pages/settings/PricesInUseCard";
import type { PricingInUseResponse, PricingPosture } from "@/lib/pricesInUse";

const rate = (input: number, output: number) => ({ input, output, cache_read: input / 10, cache_creation: input * 1.25 });

const standalone: PricingPosture = {
  kind: "price_list",
  label: "Public price list",
  line: "Public price list v15 (379 models), updated 2026-12-15, last checked 2026-12-15 11:59 UTC",
  summary: "the public price list v15 (379 models)",
  version: 15,
  stale: false,
  checks: "price_list",
  can_check_now: true,
  your_prices: "Your own prices always win over the price list and the built-in prices.",
};

const withOverride: PricingInUseResponse = {
  available: true,
  posture: standalone,
  in_use: [
    {
      model: "claude-opus-4-8",
      pricing: rate(4, 20),
      origin: "yours",
      label: "Yours",
      replaces: { model: "claude-opus-4-8", pricing: rate(5, 25), origin: "price_list", label: "Price list" },
    },
    { model: "gpt-5.5", pricing: { ...rate(1.25, 10), long_context_threshold: 272000, long_context_input: 2.5, long_context_output: 15 }, origin: "price_list", label: "Price list" },
    { model: "qwen2.5-coder-32b", pricing: rate(0.78, 3.9), origin: "similar_model", label: "Similar model", priced_as: "qwen" },
    { model: "qwen2.5:1.5b-instruct", pricing: rate(0, 0), origin: "none", label: "No price" },
  ],
};

function render(data: PricingInUseResponse | null) {
  return renderToStaticMarkup(
    <PricesInUseView data={data} error={null} loading={false} check={{ busy: false }} onCheck={() => {}} />,
  );
}

test("standalone with one price of your own: source line, Check now, replaces, estimate and no price", () => {
  const html = render(withOverride);
  assert.match(html, /Prices from: <\/span>Public price list v15 \(379 models\), updated 2026-12-15/);
  assert.match(html, /Check now/);
  assert.match(html, /Your own prices always win over the price list/);
  assert.match(html, /Replaces: Price list/);
  assert.match(html, /Similar model: estimate from qwen/);
  assert.match(html, /No price for this model\./);
  assert.match(html, /Above 272,000 tokens/);
  assert.match(html, /href="#reprice-stored-costs"/);
  assert.match(html, /A price change applies to new activity/);
  // The words the page no longer uses for the user.
  for (const word of ["baked-in", "cost engine", "feed"]) assert.ok(!html.toLowerCase().includes(word), word);
});

test("enrolled: the organization's list, no Check now, and the managed precedence sentence", () => {
  const html = render({
    available: true,
    posture: {
      kind: "organization",
      label: "Your organization",
      line: "Your organization's list v4 (168 models), from price list v15, updated 2026-12-14, last checked 2026-12-15 11:40 UTC",
      summary: "your organization's list v4 (168 models), from price list v15",
      version: 4,
      from_price_list_version: 15,
      stale: false,
      checks: "organization",
      can_check_now: false,
      your_prices: "Your own prices win over the price list; on this managed machine your organization's own prices win over yours.",
    },
    in_use: [
      { model: "acme-negotiated", pricing: rate(1, 5), origin: "organization", label: "Your organization", yours_set_aside: true },
    ],
  });
  assert.match(html, /from price list v15/);
  assert.ok(!html.includes("Check now"), "the organization's list has no Check now on the machine");
  assert.match(html, /on this managed machine your organization(&#x27;|')s own prices win over yours/);
  assert.match(html, /price wins over yours on this machine/);
});

test("stale: a plain warning with the next step", () => {
  const html = render({
    available: true,
    posture: {
      ...standalone,
      stale: true,
      warning: "The public price list has not been checked since 2026-12-10.",
      next_step: "Check now, or run observer pricing sync.",
    },
    in_use: withOverride.in_use,
  });
  assert.match(html, /has not been checked since 2026-12-10/);
  assert.match(html, /Check now, or run observer pricing sync\./);
});

test("a dashboard without the table says so instead of showing an empty list", () => {
  const html = render({ available: false, reason: "this dashboard was assembled without a cost engine" });
  assert.match(html, /assembled without a cost engine/);
});
