// AdmissionMarkPill speaks the org dashboard's verdict words (e2e finding
// n3): the node Traces list said deny / allow where the org Explorer says
// blocked for the same verdict.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AdmissionMarkPill } from "@/components/apps/AdmissionMarkPill";

const html = (decision: string, mode?: string) =>
  renderToStaticMarkup(<AdmissionMarkPill mark={{ decision, mode, count: 1 }} />);

test("a verdict reads in the org's words, never its raw code", () => {
  const cases: [string, string | undefined, string][] = [
    ["deny", "enforce", "Blocked"],
    ["deny", "observe", "Would be blocked"],
    ["ask", "enforce", "Held for review"],
    ["ask", "observe", "Would be blocked"],
    ["allow", "enforce", "Allowed"],
    ["flag", "enforce", "Flagged"],
  ];
  for (const [decision, mode, want] of cases) {
    const out = html(decision, mode);
    assert.match(out, new RegExp(`>${want}<`), `${decision}/${mode}: ${out}`);
    assert.doesNotMatch(out, new RegExp(`>${decision}<`), `${decision}/${mode} shows its raw code`);
  }
});

test("an unknown decision keeps its own label, and no mark renders nothing", () => {
  assert.match(html("held_other", "enforce"), />held_other</);
  assert.equal(renderToStaticMarkup(<AdmissionMarkPill mark={null} />), "");
});
