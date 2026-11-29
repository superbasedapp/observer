// Guardrails.test.tsx - the node Guardrails editor (lane W2-GUARD-WIRE,
// L-209 ruling 5): a criterion row shows the wave-1 fields the node TOML now
// carries (the detector categories and action, the criterion's own fail mode
// and check deadline), applies_to is editable, and the node output policy
// editor shows its criteria (incl. dangerous_actions and tool_names), the
// hold-back mode with its guarantee, the check deadline and the order.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { CriterionRow, OutputPolicyEditor, SelectorFields } from "@/pages/policies/Guardrails";
import { outputPolicyNotes, OUTPUT_CRITERION_TYPES, OUTPUT_TYPE_NEEDS } from "@/pages/policies/types";

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/\s+/g, " ");
const noop = () => {};

test("a criterion row carries the detector fields and its own fail mode and deadline", () => {
  const html = renderToStaticMarkup(
    <CriterionRow
      c={{ id: "c1", type: "pii", name: "cards", definition: "", topics: [], decision: "flag", severity: "warn", categories: ["card"], action: "mask", fail_mode: "closed", timeout_ms: 500 }}
      issues={[]}
      onChange={noop}
      onRemove={noop}
    />,
  );
  const t = text(html);
  for (const words of ["Personal data", "Categories", "Payment card", "Mask each match", "When the check cannot decide", "Block it", "Check deadline in ms"]) {
    assert.ok(t.includes(words), `criterion row lacks ${JSON.stringify(words)}`);
  }
  assert.ok(html.includes('value="500"'), "the deadline is shown");
});

test("applies_to lists are editable, an app lane is a key", () => {
  const html = renderToStaticMarkup(<SelectorFields value={{ services: ["support-bot"], keys: ["chat"] }} onChange={noop} />);
  assert.ok(text(html).includes("App lanes"));
  assert.ok(html.includes('value="support-bot"') && html.includes('value="chat"'));
});

test("the node output policy editor shows criteria, hold-back, deadline and order", () => {
  const html = renderToStaticMarkup(
    <OutputPolicyEditor
      value={{
        mode: "enforce",
        hold: "hold_chars",
        hold_chars: 16,
        check_timeout_ms: 1500,
        order: ["d"],
        chain: true,
        criteria: [
          { id: "d", type: "dangerous_actions", decision: "deny", severity: "critical" },
          { id: "n", type: "tool_names", tools: ["shell"], decision: "deny" },
          { id: "s", type: "secrets", categories: ["jwt"], action: "redact", target: "both", decision: "flag", fail_mode: "open", timeout_ms: 300 },
        ],
      }}
      issues={[{ policy: "output", criterion_id: "n", message: "tool_names criterion lists no tools", fatal: true }]}
      onChange={noop}
    />,
  );
  const t = text(html);
  for (const words of [
    "Output policy (app lanes)",
    "Hold N characters",
    "A match of N characters or fewer never leaks",
    "Dangerous actions",
    "R-101 to R-307",
    "Tool names (deny list)",
    "Secrets",
    "jwt",
    "Redact each match",
    "Text and tool calls",
    "Let it through and flag it",
    "Chain redactions",
    "tool_names criterion lists no tools",
  ]) {
    assert.ok(t.includes(words), `output editor lacks ${JSON.stringify(words)}`);
  }
  assert.ok(html.includes('value="1500"') && html.includes('value="16"') && html.includes('value="d"'));
});

test("output notes and the type table", () => {
  assert.deepStrictEqual(Object.keys(OUTPUT_TYPE_NEEDS).sort(), [...OUTPUT_CRITERION_TYPES].sort());
  const notes = outputPolicyNotes({ mode: "enforce", hold: "hold_chars", order: ["x", "x"], criteria: [], check_timeout_ms: 31000 });
  assert.ok(notes.some((n) => n.includes("at least 1")));
  assert.ok(notes.some((n) => n.includes("not a criterion")));
  assert.ok(notes.some((n) => n.includes("twice")));
  assert.ok(notes.some((n) => n.includes("30000")));
  assert.deepStrictEqual(outputPolicyNotes({ mode: "observe" }), []);
});
