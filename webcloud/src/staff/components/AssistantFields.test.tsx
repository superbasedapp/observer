// Render test of the setup assistant editor (staff console Availability >
// Setup assistant): choosing the claude-code harness shows the server's
// warning that its CLI is not isolated from the provider key (operator
// ruling 2026-11-30); pi shows none.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AssistantFields } from "./InputEditor";
import { emptyAssistantDraft, type AssistantCatalog } from "../lib/envelope";

const WARNING = "Claude Code runs under the same user that can read the provider key file.";
const DISCLOSURE = "The member-facing disclosure names Groq, Inc. (the GroqCloud API), based in United States. Check these details are right.";

function catalog(): AssistantCatalog {
  return {
    providers: [
      { id: "anthropic", kind: "anthropic", label: "Anthropic", base_url: "https://api.anthropic.com", usable_hosts: 1, reasons: {} },
      { id: "groq", kind: "openai_compatible", label: "Groq", base_url: "https://api.groq.com/openai/v1", usable_hosts: 1, reasons: {}, warning: DISCLOSURE },
    ],
    harnesses: [
      { id: "pi", label: "pi", usable_hosts: 1, provider_kinds: ["anthropic"], efforts: ["low"], reasons: {} },
      { id: "claude-code", label: "Claude Code", usable_hosts: 1, provider_kinds: ["anthropic"], efforts: ["low"], reasons: {}, warning: WARNING },
    ],
    efforts: ["low"],
    models: [],
    hosts: [],
    fresh_hosts: 1,
    fresh_window_seconds: 10800,
    pricing_feed_version: 10,
    staged: null,
    staged_problems: [],
  } as AssistantCatalog;
}

const noop = () => {};

test("choosing claude-code shows the key warning; pi does not", () => {
  const cc = renderToStaticMarkup(<AssistantFields draft={{ ...emptyAssistantDraft(), harness: "claude-code" }} onChange={noop} catalog={catalog()} />);
  assert.ok(cc.includes(WARNING), "the warning is shown");
  const pi = renderToStaticMarkup(<AssistantFields draft={{ ...emptyAssistantDraft(), harness: "pi" }} onChange={noop} catalog={catalog()} />);
  assert.ok(!pi.includes(WARNING), "pi shows no warning");
});

test("choosing a provider other than Anthropic shows its disclosure warning; Anthropic does not", () => {
  const groq = renderToStaticMarkup(<AssistantFields draft={{ ...emptyAssistantDraft(), provider: "groq" }} onChange={noop} catalog={catalog()} />);
  assert.ok(groq.includes(DISCLOSURE), "the warning is shown");
  const anthropic = renderToStaticMarkup(<AssistantFields draft={{ ...emptyAssistantDraft(), provider: "anthropic" }} onChange={noop} catalog={catalog()} />);
  assert.ok(!anthropic.includes(DISCLOSURE), "Anthropic shows none");
});
