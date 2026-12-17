import assert from "node:assert/strict";
import test from "node:test";

import { costReliabilityNote, modelCostLabel } from "./costReliability.ts";

// Demo bug #7: the Total spend tile printed a bare "unreliable".
test("costReliabilityNote explains each reliability, one row per tag", () => {
  const rows = [
    { cost_usd: 75, reliability: "unreliable" },
    { cost_usd: 25, reliability: "accurate" },
  ];
  const cases: Array<[string | undefined, number, string]> = [
    ["unreliable", 0, "estimate: 75% from transcript tokens"],
    ["unknown", 2, "2 models with no price, not counted"],
    ["unknown", 1, "1 model with no price, not counted"],
    ["approximate", 0, "from transcripts, close to billed"],
    ["accurate", 0, "provider-reported usage"],
    ["", 0, "-"],
    [undefined, 0, "-"],
  ];
  for (const [overall, unknown, sub] of cases) {
    const n = costReliabilityNote(overall, rows, unknown);
    assert.equal(n.sub, sub, String(overall));
    assert.doesNotMatch(n.sub, /^unreliable$/);
  }
  const why = costReliabilityNote("unreliable", rows).tooltip;
  assert.match(why, /undercount output/);
  assert.match(why, /proxy/);
  // No cost at all: the tag is still explained, without a made-up share.
  assert.equal(costReliabilityNote("unreliable", []).sub, "includes transcript estimates");
});

// Lane L-495: a model with no price never reads as $0.00 of spend, and a
// similar-model estimate says so. One case per row of modelCostLabel.
test("modelCostLabel: no price, estimate, own price", () => {
  const none = modelCostLabel({ key: "qwen2.5:1.5b-instruct", cost_usd: 0, unknown_models: ["qwen2.5:1.5b-instruct"] });
  assert.equal(none.kind, "no_price");
  if (none.kind === "no_price") assert.match(none.tooltip, /No price for this model.*Settings, Pricing/);
  const est = modelCostLabel({ key: "grok-9.9", cost_usd: 1.2, estimated_from: { "grok-9.9": "grok" } });
  assert.equal(est.kind, "estimate");
  if (est.kind === "estimate") {
    assert.equal(est.from, "grok");
    assert.match(est.tooltip, /estimate from a similar model's price \(grok\)/);
  }
  assert.equal(modelCostLabel({ key: "claude-sonnet-4", cost_usd: 2 }).kind, "none");
  // A row that mixes a priced and an unpriced turn of the same model keeps its figure.
  assert.equal(modelCostLabel({ key: "m", cost_usd: 1, unknown_models: ["m"] }).kind, "none");
});
