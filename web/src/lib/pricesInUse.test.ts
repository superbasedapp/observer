import assert from "node:assert/strict";
import test from "node:test";

import {
  ORIGIN_FILTERS,
  filterInUse,
  orderInUse,
  originCounts,
  postureDate,
  rateText,
  sourceText,
  type PriceInUseRow,
} from "./pricesInUse.ts";

const rate = { input: 1, output: 2, cache_read: 0.1, cache_creation: 1.25 };
const rows: PriceInUseRow[] = [
  { model: "claude-opus-4-8", pricing: rate, origin: "yours", label: "Yours" },
  { model: "gpt-5.5", pricing: rate, origin: "price_list", label: "Price list" },
  { model: "acme-negotiated", pricing: rate, origin: "organization", label: "Your organization" },
  { model: "qwen2.5-coder", pricing: rate, origin: "similar_model", label: "Similar model", priced_as: "qwen" },
  { model: "zz-local", pricing: { input: 0, output: 0, cache_read: 0, cache_creation: 0 }, origin: "none", label: "No price" },
  { model: "claude-haiku-4-5", pricing: rate, origin: "built_in", label: "Built in" },
];

test("filterInUse: search is a case-blind substring of the model id", () => {
  assert.deepEqual(filterInUse(rows, "CLAUDE", "all").map((r) => r.model), ["claude-opus-4-8", "claude-haiku-4-5"]);
  assert.deepEqual(filterInUse(rows, "  ", "all").length, rows.length);
});

test("filterInUse: one source filter per origin, and All", () => {
  for (const f of ORIGIN_FILTERS) {
    const got = filterInUse(rows, "", f.value);
    if (f.value === "all") assert.equal(got.length, rows.length);
    else assert.deepEqual(got.map((r) => r.origin), [f.value], `filter ${f.value}`);
  }
  assert.deepEqual(filterInUse(rows, "claude", "yours").map((r) => r.model), ["claude-opus-4-8"]);
});

test("originCounts counts each origin and the total", () => {
  const c = originCounts(rows);
  assert.equal(c.all, 6);
  assert.equal(c.yours, 1);
  assert.equal(c.none, 1);
  assert.equal(c.similar_model, 1);
});

test("sourceText names the row an estimate came from", () => {
  assert.equal(sourceText(rows[3]), "Similar model: estimate from qwen");
  assert.equal(sourceText(rows[0]), "Yours");
});

test("rateText: no currency sign, short, and a dash for an absent rate", () => {
  assert.equal(rateText(3.9), "3.9");
  assert.equal(rateText(15), "15");
  assert.equal(rateText(0.075), "0.075");
  assert.equal(rateText(0), "0");
  assert.equal(rateText(undefined), "-");
  assert.ok(!rateText(1.25).includes("$"));
});

test("postureDate renders the UTC date or nothing", () => {
  assert.equal(postureDate("2026-12-15T11:59:00Z"), "2026-12-15");
  assert.equal(postureDate(""), "");
  assert.equal(postureDate("not a time"), "");
});

test("orderInUse: your own prices, then no price, then estimates, then the rest by model", () => {
  assert.deepEqual(orderInUse(rows).map((r) => r.model), [
    "claude-opus-4-8",
    "zz-local",
    "qwen2.5-coder",
    "acme-negotiated",
    "claude-haiku-4-5",
    "gpt-5.5",
  ]);
});
