// Unit tests of the setup assistant row's model (lib/envelope.ts, wave 4
// lane W4-ASSIST-B): the editor builds exactly the value the composer
// accepts, one case per rule.

import assert from "node:assert/strict";
import test from "node:test";

import {
  ASSISTANT_NUMBER_RULES,
  SECTIONS,
  assistantDraftFrom,
  buildAssistant,
  describeAssistant,
  emptyAssistantDraft,
  worstCaseUSD,
} from "./envelope.ts";

test("the assistant is an envelope section", () => {
  assert.ok(SECTIONS.includes("assistant"));
});

test("the kill switch alone is a valid row", () => {
  const { value, errors } = buildAssistant({ ...emptyAssistantDraft(), state: "off" });
  assert.deepEqual(errors, []);
  assert.deepEqual(value, { enabled: false });
  assert.deepEqual(describeAssistant(value), ["Switched off on every host"]);
});

test("blank fields keep the host's config and an empty row is refused", () => {
  const { value, errors } = buildAssistant(emptyAssistantDraft());
  assert.deepEqual(value, {});
  assert.equal(errors.length, 1);
});

test("caps, effort and agent build the stored value; the model is never a field", () => {
  const d = { ...emptyAssistantDraft(), effort: "high", default_agent: "pi", questions_per_month: "10", org_daily_usd: "0.25" };
  const { value, errors } = buildAssistant(d);
  assert.deepEqual(errors, []);
  assert.deepEqual(value, { effort: "high", default_agent: "pi", questions_per_month: 10, org_daily_usd: 0.25 });
  assert.ok(!("model" in emptyAssistantDraft()));
  assert.deepEqual(assistantDraftFrom(value), d);
});

test("a value the composer would refuse is blocked", () => {
  const cases: Array<Partial<ReturnType<typeof emptyAssistantDraft>>> = [
    { max_rounds: "64", max_output_tokens: "128000" }, // one question's worst case over the org daily cap
    { effort: "extreme" },
    { default_agent: "codex" },
    { org_daily_usd: "50" }, // above the default global cap
    { org_daily_usd: "5", global_daily_usd: "1" },
    { questions_per_month: "-1" },
    { questions_per_month: "2.5" },
    { turns_in_flight: "0" },
    { max_output_tokens: "200000" },
    { max_rounds: "65" },
  ];
  for (const c of cases) {
    const { errors } = buildAssistant({ ...emptyAssistantDraft(), ...c });
    assert.ok(errors.length > 0, `accepted ${JSON.stringify(c)}`);
  }
});

test("every numeric rule has a field in the draft", () => {
  const d = emptyAssistantDraft();
  for (const r of ASSISTANT_NUMBER_RULES) {
    assert.equal(typeof d[r.field], "string", r.field);
  }
});

test("worstCaseUSD mirrors the meter's worst case", () => {
  // 9 calls at the 100K bound (cache write 0.125) plus 4096 output (0.50).
  assert.ok(Math.abs(worstCaseUSD(8, 4096) - (9 * (100000 * 0.125 + 4096 * 0.5)) / 1e6) < 1e-12);
});
