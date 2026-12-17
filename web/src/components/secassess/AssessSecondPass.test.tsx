// Component tests of the pen test's second pass on screen: the confirmation's
// line (on, off, not available, its cost and its setting) and the run row's line
// and button. Rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM). The click and the typing are the
// server's and are tested there (internal/intelligence/dashboard).

import { before, test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessSecondPassPlanBlock, AssessSecondPassRow } from "@/components/secassess/AssessSecondPass";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";
import { ASSESS_SECOND_PASS_SETTING, assessSecondPassCanStart, assessSecondPassLine, type AssessRun, type AssessSecondPassPlan, type AssessSecondPassRun } from "@/lib/secAssess";
import { CODE_SECURITY_SETTINGS } from "@/lib/codeSecuritySettings";

const lists = { hidden_sections: [], read_only_sections: [], hidden_settings: [], read_only_settings: [] };
const SOLO = { active: false, state: "no_grant", version: 0, notice: {}, ...lists };

function render(el: React.ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

before(() => apiCache.fetch(buildUrl("/api/governance"), async () => SOLO));

const plan = (p: Partial<AssessSecondPassPlan>): AssessSecondPassPlan => ({
  mode: "on",
  available: true,
  cost_times: 2,
  cost_times_high: 3,
  bar: 9,
  setting: ASSESS_SECOND_PASS_SETTING,
  words: "Second pass: on. If the agent stops early, a second pass runs in the same terminal.",
  ...p,
});

const sp = (p: Partial<AssessSecondPassRun>): AssessSecondPassRun => ({ mode: "on", words: "", can_start: false, requests_left: 0, minutes_left: 0, ...p });

const run = (second_pass?: AssessSecondPassRun): AssessRun =>
  ({ id: "r1", kind: "pentest_local", kind_title: "Penetration test", second_pass }) as unknown as AssessRun;

test("the settings table holds the second pass row the plan links to", () => {
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === ASSESS_SECOND_PASS_SETTING);
  assert.ok(row, "a row for the key");
  assert.match(row!.label, /second pass/i);
});

test("the plan says on, with the server's words and a link to the setting", () => {
  const html = render(<AssessSecondPassPlanBlock plan={plan({})} />);
  assert.match(html, /data-testid="assess-second-pass-plan"/);
  assert.match(html, /data-second-pass-mode="on"/);
  assert.match(html, /Second pass: on\. If the agent stops early/);
  assert.match(html, /href="\/settings\?section=guard#security\.assessments\.pentest_second_pass"/);
  assert.match(html, />On</);
});

// The keys the server names in spend_settings (internal/intelligence/dashboard, securityAssessSpendSettings) for a pen test.
const SPEND_SETTINGS = ["security.assessments.pentest_request_budget", "security.assessments.time_box_pentest_local_minutes"];

test("the settings table holds the rows the plan links to for spending less", () => {
  for (const key of SPEND_SETTINGS) {
    assert.ok(CODE_SECURITY_SETTINGS.find((r) => r.key === key), key + " has a row in the settings table");
  }
});

test("the words that say lower the request budget or the time box carry a link to each setting, on and off", () => {
  for (const mode of ["on", "off"]) {
    const html = render(<AssessSecondPassPlanBlock plan={plan({ mode, spend_settings: SPEND_SETTINGS, words: "To spend less, lower the request budget or the time box in Settings." })} />);
    assert.match(html, /data-testid="assess-second-pass-links"/);
    for (const key of SPEND_SETTINGS) {
      const href = key.replace(/\./g, "\\.");
      assert.match(html, new RegExp(`href="/settings\\?section=guard#${href}"`), mode + " links " + key);
      assert.match(html, new RegExp(`data-setting="${href}"`), mode + " marks " + key);
    }
    assert.match(html, /Open the setting &quot;Most requests a penetration test sends&quot;/);
    assert.match(html, /Open the setting &quot;Time box of a penetration test run&quot;/);
  }
});

test("a plan that does not say the words (no request helper) links nothing for them", () => {
  const html = render(<AssessSecondPassPlanBlock plan={plan({ available: false, words: "A second pass is not available for this run: it needs the request helper." })} />);
  assert.doesNotMatch(html, /assess-setting-link/);
});

test("the plan says off, and still links to the switch", () => {
  const html = render(<AssessSecondPassPlanBlock plan={plan({ mode: "off", words: "Second pass: off." })} />);
  assert.match(html, /data-second-pass-mode="off"/);
  assert.match(html, />Off</);
  assert.match(html, /assess-setting-link/);
});

test("a run that cannot have one says why and offers no switch that would do nothing", () => {
  const html = render(<AssessSecondPassPlanBlock plan={plan({ available: false, words: "A second pass is not available for this run: it needs the request helper." })} />);
  assert.match(html, />Not available</);
  assert.match(html, /needs the request helper/);
  assert.doesNotMatch(html, /assess-setting-link/);
});

test("a run row says what the second pass did, in the server's words", () => {
  const words = "A second pass ran by itself after the first pass stopped early with 572 requests left. It covered Session management (SESS).";
  const html = render(<AssessSecondPassRow run={run(sp({ words }))} />);
  assert.match(html, /data-testid="assess-run-second-pass-words"/);
  assert.match(html, /stopped early with 572 requests left/);
  assert.doesNotMatch(html, /Run a second pass/);
});

test("with the setting off and the terminal open the row offers Run a second pass", () => {
  const r = run(sp({ mode: "off", words: "The second pass is off for this run.", can_start: true, thin: ["SESS"], requests_left: 500, minutes_left: 30 }));
  assert.equal(assessSecondPassCanStart(r), true);
  const html = render(<AssessSecondPassRow run={r} />);
  assert.match(html, /Run a second pass/);
  assert.match(html, /The second pass is off for this run\./);
});

test("a missing button is always explained", () => {
  const r = run(sp({ words: "The second pass is off for this run.", can_start: false, why_not: "The terminal is closed, so a second pass cannot be started." }));
  assert.equal(assessSecondPassCanStart(r), false);
  const html = render(<AssessSecondPassRow run={r} />);
  assert.doesNotMatch(html, /Run a second pass/);
  assert.match(html, /The terminal is closed/);
  assert.equal(assessSecondPassLine(r), "The second pass is off for this run. The terminal is closed, so a second pass cannot be started.");
});

test("a run with no second pass has no row", () => {
  assert.equal(render(<AssessSecondPassRow run={run(undefined)} />), "");
  assert.equal(assessSecondPassLine(run(undefined)), "");
  assert.equal(assessSecondPassLine(null), "");
  assert.equal(assessSecondPassCanStart(undefined), false);
});

test("no dash in the second pass words of the page", () => {
  const html = render(<AssessSecondPassPlanBlock plan={plan({})} />) + render(<AssessSecondPassRow run={run(sp({ words: "x", can_start: true }))} />);
  assert.doesNotMatch(html, /[\u2013\u2014]/);
});
