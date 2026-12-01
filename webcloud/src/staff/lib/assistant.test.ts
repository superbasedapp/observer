// Unit tests of the setup assistant row's model (lib/envelope.ts, wave 4
// lane W4-ASSIST-B): the editor builds exactly the value the composer
// accepts, one case per rule.

import assert from "node:assert/strict";
import test from "node:test";

import {
  ASSISTANT_NUMBER_RULES,
  assistantWorstCase,
  hostCount,
  hostReasons,
  type AssistantCatalog,
  type AssistantDraft,
  type AssistantModelView,
  SECTIONS,
  assistantDraftFrom,
  buildAssistant,
  describeAssistant,
  emptyAssistantDraft,
  harnessWarning,
  providerWarning,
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

test("caps, effort and harness build the stored value", () => {
  const d = { ...emptyAssistantDraft(), effort: "high", harness: "pi", questions_per_month: "10", org_daily_usd: "0.25" };
  const { value, errors } = buildAssistant(d);
  assert.deepEqual(errors, []);
  assert.deepEqual(value, { effort: "high", harness: "pi", questions_per_month: 10, org_daily_usd: 0.25 });
  assert.deepEqual(assistantDraftFrom(value), d);
});

test("an older row's default_agent loads as the harness and is written back as harness", () => {
  const d = assistantDraftFrom({ default_agent: "pi" });
  assert.equal(d.harness, "pi");
  assert.deepEqual(buildAssistant(d).value, { harness: "pi" });
  assert.deepEqual(describeAssistant({ default_agent: "pi" }), ["Harness pi"]);
});

test("a value the composer would refuse is blocked", () => {
  const cases: Array<Partial<ReturnType<typeof emptyAssistantDraft>>> = [
    { max_rounds: "64", max_output_tokens: "128000" }, // one question's worst case over the org daily cap
    { effort: "extreme" },
    { harness: "Not An Id" },
    { provider: "groq" }, // a provider without a model
    { provider: "Groq", model: "m" },
    { model: "bad model id" },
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

// A catalog of one fresh host: anthropic usable, groq keyless; pi speaks
// anthropic and openai_compatible with three efforts; codex not served.
function catalog(): AssistantCatalog {
  const model = (id: string, inP: number, outP: number, usable = true): AssistantModelView => ({
    id,
    in_per_mtok: inP,
    out_per_mtok: outP,
    cache_write_per_mtok: inP * 1.25,
    prompt_bound: 100000,
    worst_case_usd: 0,
    usable,
  });
  return {
    providers: [
      { id: "anthropic", kind: "anthropic", label: "Anthropic", base_url: "https://api.anthropic.com", usable_hosts: 1, reasons: {} },
      { id: "groq", kind: "openai_compatible", label: "Groq", base_url: "https://api.groq.com/openai/v1", usable_hosts: 0, reasons: { "host-1": "this host holds no key for the provider" } },
      {
        id: "gemini", kind: "gemini", label: "Gemini", base_url: "https://generativelanguage.googleapis.com", usable_hosts: 1, reasons: {},
        warning: "The member-facing disclosure names Google LLC (the Gemini API), based in United States. Check these details are right.",
      },
    ],
    harnesses: [
      { id: "pi", label: "pi", usable_hosts: 1, provider_kinds: ["anthropic", "openai_compatible"], efforts: ["low", "medium", "high"], reasons: {} },
      { id: "codex", label: "Codex", usable_hosts: 0, provider_kinds: [], efforts: [], reasons: { "host-1": "this host's gateway does not serve the harness" } },
      {
        id: "claude-code", label: "Claude Code", usable_hosts: 1, provider_kinds: ["anthropic"], efforts: ["low", "medium", "high"], reasons: {},
        warning: "Claude Code runs under the same user that can read the provider key file. Pi is recommended for production.",
      },
    ],
    efforts: ["low", "medium", "high", "xhigh", "max"],
    models: [model("claude-haiku-5-5", 0.1, 0.5), model("claude-opus-5-5", 5, 25, false)],
    hosts: [],
    fresh_hosts: 1,
    fresh_window_seconds: 10800,
    pricing_feed_version: 10,
    staged: null,
    staged_problems: [],
  };
}

test("a choice every fresh host can serve is accepted", () => {
  const d = { ...emptyAssistantDraft(), provider: "anthropic", model: "claude-haiku-5-5", harness: "pi", effort: "medium" };
  const { value, errors } = buildAssistant(d, catalog());
  assert.deepEqual(errors, []);
  assert.deepEqual(value, { provider: "anthropic", model: "claude-haiku-5-5", harness: "pi", effort: "medium" });
  assert.deepEqual(describeAssistant(value), ["Provider anthropic", "Model claude-haiku-5-5", "Harness pi", "Effort medium"]);
});

test("a choice some fresh host cannot serve is refused in words naming the host", () => {
  const cases: Array<[Partial<AssistantDraft>, string]> = [
    [{ provider: "groq", model: "claude-haiku-5-5" }, "host-1: this host holds no key"],
    [{ harness: "codex" }, "host-1: this host's gateway does not serve the harness"],
    [{ provider: "gemini", model: "claude-haiku-5-5", harness: "pi" }, "does not speak Gemini's API"],
    [{ harness: "pi", effort: "max" }, "does not take the effort max"],
    [{ model: "no-such-model" }, "not in the price list"],
    [{ provider: "xai", model: "claude-haiku-5-5" }, "not one the platform can call"],
  ];
  for (const [patch, words] of cases) {
    const { errors } = buildAssistant({ ...emptyAssistantDraft(), ...patch }, catalog());
    assert.ok(errors.some((e) => e.includes(words)), `${JSON.stringify(patch)}: ${JSON.stringify(errors)}`);
  }
});

test("the kill switch is never refused by the hosts", () => {
  const { errors } = buildAssistant({ ...emptyAssistantDraft(), state: "off", harness: "codex" }, catalog());
  assert.deepEqual(errors, []);
});

test("the worst case uses the chosen model's prices", () => {
  const c = catalog();
  const { errors } = buildAssistant({ ...emptyAssistantDraft(), model: "claude-opus-5-5" }, c);
  assert.ok(errors.some((e) => e.includes("worst case on claude-opus-5-5")), JSON.stringify(errors));
  const raised = buildAssistant({ ...emptyAssistantDraft(), model: "claude-opus-5-5", org_daily_usd: "7" }, c);
  assert.ok(!raised.errors.some((e) => e.includes("worst case")), JSON.stringify(raised.errors));
  assert.match(assistantWorstCase({ ...emptyAssistantDraft(), model: "claude-opus-5-5" }, c), /claude-opus-5-5 costs at most \$/);
});

test("hostCount and hostReasons word the per-host marks", () => {
  assert.equal(hostCount(1, 2), "usable on 1 of 2 hosts");
  assert.equal(hostCount(0, 0), "no host has reported");
  assert.equal(hostReasons({ b: "y", a: "x" }), "a: x; b: y");
});

// Operator ruling 2026-11-30: claude-code stays a choice; choosing it shows
// the server's warning, and saving still works.
test("choosing claude-code shows its warning and does not block the save", () => {
  const c = catalog();
  const d = { ...emptyAssistantDraft(), provider: "anthropic", model: "claude-haiku-5-5", harness: "claude-code", effort: "medium" };
  assert.match(harnessWarning(d, c), /same user that can read the provider key file/);
  const { value, errors } = buildAssistant(d, c);
  assert.deepEqual(errors, [], "the warning never blocks a save");
  assert.equal(value.harness, "claude-code");
  assert.equal(harnessWarning({ ...d, harness: "pi" }, c), "", "pi carries no warning");
  assert.equal(harnessWarning({ ...d, harness: "" }, c), "", "keeping the host's harness shows none");
  assert.equal(harnessWarning(d, null), "", "no catalog, no warning");
});

// Operator ruling 2026-12-01: a provider other than Anthropic shows the
// server's disclosure warning; it never blocks a save.
test("choosing a provider other than Anthropic shows its disclosure warning and does not block the save", () => {
  const c = catalog();
  const d = { ...emptyAssistantDraft(), provider: "gemini", model: "claude-haiku-5-5" };
  assert.match(providerWarning(d, c), /disclosure names Google LLC/);
  assert.ok(!buildAssistant(d, c).errors.some((e) => e.includes("disclosure")), "the warning is not an error");
  assert.equal(providerWarning({ ...d, provider: "anthropic" }, c), "", "Anthropic carries none");
  assert.equal(providerWarning({ ...d, provider: "" }, c), "", "keeping the host's provider shows none");
  assert.equal(providerWarning(d, null), "");
});
