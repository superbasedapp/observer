// DegradedPill.test.tsx - the node Activity and Test pages label a judge
// failure by what the verdict did (v1.45.0 e2e, Major 2 follow-up): an
// enforced refusal reads "blocked (...)", never "not enforced".

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AdmissionDegradedPill, nodeVerdictBlocked } from "@/pages/policies/DegradedPill";

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

test("an enforced no-judge refusal reads blocked, a let-through call not enforced", () => {
  assert.match(text(renderToStaticMarkup(<AdmissionDegradedPill code="no-judge" blocked />)), /blocked \(no judge configured\)/);
  assert.match(text(renderToStaticMarkup(<AdmissionDegradedPill code="no-judge" blocked={false} />)), /not enforced \(no judge\)/);
  const blocked = text(renderToStaticMarkup(<AdmissionDegradedPill code="timeout-failopen" blocked />));
  assert.match(blocked, /blocked \(judge unavailable\)/);
  assert.doesNotMatch(blocked, /not enforced/);
});

test("a node verdict blocked only under enforce, on a deny or an ask", () => {
  const rows: [string, string, boolean][] = [
    ["enforce", "deny", true],
    ["enforce", "ask", true],
    ["Enforce", "DENY", true],
    ["enforce", "flag", false],
    ["enforce", "allow", false],
    ["observe", "deny", false],
    ["observe", "would_block", false],
    ["", "deny", false],
  ];
  for (const [mode, decision, want] of rows) assert.equal(nodeVerdictBlocked(mode, decision), want, `${mode}/${decision}`);
});
