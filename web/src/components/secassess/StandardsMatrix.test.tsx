// Component test of the technique view of a run (lane A4), rendered with
// react-dom/server under node's test runner (scripts/test-components.mjs, no
// DOM): the family's name with its mark, the statuses in words, the line that
// says "of the techniques this view lists", and none of the words the module
// never uses.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { StandardsMatrix } from "@/components/secassess/StandardsMatrix";
import { findingTechniquesLine, findingsWithNoTechnique, type StandardsView } from "@/lib/secAssessModel";

const view: StandardsView = {
  family: "attack",
  family_name: "MITRE ATT&CK®",
  release: "Enterprise ATT&CK v20.1",
  notice: "MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Observer is not endorsed by MITRE.",
  line: "Of the techniques this view lists (16 from MITRE ATT&CK®): 1 claimed, 1 tried, 14 not tried.",
  statuses: [
    { id: "worked", words: "Worked", meaning: "Observer saw it work itself." },
    { id: "claimed", words: "Claimed", meaning: "An agent reported a finding for this technique. Observer has not replayed it yet." },
    { id: "tried", words: "Tried", meaning: "The run tested this area and reported nothing for it." },
    { id: "not_tried", words: "Not tried", meaning: "The run did not test this area." },
  ],
  rows: [
    { id: "T1110", name: "Password guessing", status: "claimed", strength: "direct", via: ["authentication"], findings: ["F-1"] },
    { id: "T1190", name: "Exploit a public-facing application", status: "tried", via: ["input validation"], logged: true },
    { id: "T1552", name: "Unsecured credentials", status: "not_tried" },
  ],
  counts: { claimed: 1, tried: 1, not_tried: 1 },
  findings: [
    { finding: "F-1", ids: ["T1110"] },
    { finding: "F-2", none: true },
  ],
  notes: ["The agent's own coverage rows are claims."],
};

test("the view names its family with the mark, says what each word means and keeps the module's wording", () => {
  const html = renderToStaticMarkup(<StandardsMatrix view={view} />);
  assert.match(html, /Techniques this run tried \(MITRE ATT&amp;CK®\)/);
  assert.match(html, /Of the techniques this view lists/);
  assert.match(html, /data-technique="T1110"[^>]*data-status="claimed"/);
  assert.match(html, />Claimed</);
  assert.match(html, />Not tried</);
  assert.match(html, /Observer has not replayed it yet/);
  assert.match(html, /The list has no technique for F-2/);
  assert.match(html, /not endorsed by MITRE/);
  const text = html.replace(/<[^>]+>/g, " ");
  assert.doesNotMatch(text, /verified|confirmed|covers ATT&amp;CK|ATT&amp;CK coverage/i);
  assert.doesNotMatch(text, /—/);
});

test("a run with no technique view shows nothing", () => {
  assert.equal(renderToStaticMarkup(<StandardsMatrix view={undefined} />), "");
});

test("a finding's row names its ids under the family, and a finding the list has no technique for names none", () => {
  assert.equal(findingTechniquesLine(view.findings?.[0], view), "MITRE ATT&CK®: T1110");
  assert.equal(findingTechniquesLine({ finding: "F-3", ids: ["AML.T0051"], llm: "LLM01:2026" }, { ...view, family_name: "MITRE ATLAS™" }), "OWASP LLM01:2026 · MITRE ATLAS™: AML.T0051");
  assert.equal(findingTechniquesLine(view.findings?.[1], view), "");
  assert.equal(findingTechniquesLine(undefined, view), "");
  assert.deepEqual(findingsWithNoTechnique(view), ["F-2"]);
});
