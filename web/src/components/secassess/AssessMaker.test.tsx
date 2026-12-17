// Component tests of who made the run (secAssessMaker): a pen test result an
// agent wrote speaks as the agent's claim, and the same result view of a run
// Observer made itself (the API access test) never says an agent did the work.
// Rendered with react-dom/server under node's test runner, the way
// AssessModelView.test.tsx does.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessModelView } from "@/components/secassess/AssessModelView";
import { MakerProvider } from "@/components/secassess/modelParts";
import { RefList } from "@/components/secassess/RefList";
import { apiCache } from "@/lib/useApi";
import type { AssessRun } from "@/lib/secAssess";
import { assessModelPath, type AssessModelResponse } from "@/lib/secAssessModel";
import { MAKER_WORDS, makerOf, makerWords } from "@/lib/secAssessMaker";
import { FIXTURE_PT } from "@/lib/secAssessModelFixture";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function run(over: Partial<AssessRun> = {}): AssessRun {
  return {
    id: "20261114-pt0001",
    created_at: "2026-11-14T00:00:00Z",
    kind: "pentest_local",
    kind_title: "Penetration test (your own app, local)",
    tool: "claude-code",
    project_root_hash: "h1",
    project_name: "ledger",
    seeded: true,
    sandboxed: false,
    state: "validated",
    files: { report: true, sarif: false, commands: false, model: true },
    contract: "pentest.v1",
    validation: { state: "ok", at: "2026-11-14T08:45:00Z", refs: { found: 0, exists: 0, claimed_not_found: 0, missing: 0, invalid: 0, unchecked: 0 } },
    has_model: true,
    report_bytes: 10,
    ...over,
  };
}

async function seed(id: string, data: AssessModelResponse): Promise<void> {
  await apiCache.fetch(assessModelPath(id), async () => data);
}

function text(html: string): string {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

function view(r: AssessRun, extra: { onRunAgain?: (r: AssessRun) => void; onRetest?: () => void; initialTab?: "coverage" | "findings" | "checked" } = {}): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <AssessModelView run={r} runs={[r]} onClose={() => {}} initialTab={extra.initialTab} onRunAgain={extra.onRunAgain} onRetest={extra.onRetest as never} />
    </MemoryRouter>,
  );
}

test("makerOf: the closed value wins, an unknown value reads as the agent, and an absent one follows the contract", () => {
  assert.equal(makerOf("observer", "pentest.v1"), "observer");
  assert.equal(makerOf("agent", "pentest.v1"), "agent");
  assert.equal(makerOf("somebody else", "pentest.v1"), "agent");
  assert.equal(makerOf(undefined, "pentest.v1"), "agent");
});

test("the observer's words claim nothing, name no agent and carry no tag", () => {
  const o = makerWords("observer");
  assert.equal(o.claims, false);
  assert.equal(o.tag, "");
  for (const [k, v] of Object.entries(o)) {
    if (k === "coverage") {
      for (const w of Object.values(o.coverage)) assert.doesNotMatch(`${w.label} ${w.detail}`.replace(/no agent/gi, ""), /agent/i, w.label);
    } else if (typeof v === "function") {
      const said = String((v as unknown as (...a: unknown[]) => unknown)("when", "x", "y"));
      assert.doesNotMatch(said.replace(/no agent/gi, ""), /agent/i, `${k}: ${said}`);
    } else if (typeof v === "string") {
      assert.doesNotMatch(v.replace(/no agent/gi, ""), /agent/i, `${k}: ${v}`);
    }
  }
  assert.equal(makerWords("agent").claims, true);
  assert.deepEqual(Object.keys(MAKER_WORDS).sort(), ["agent", "observer"]);
});

test("an agent's pen test still reads as the agent's claim, with the retest block", async () => {
  const r = run({ id: "maker-agent" });
  await seed(r.id, { ...FIXTURE_PT, maker: "agent" } as AssessModelResponse);
  const cov = text(view(r, { initialTab: "coverage" }));
  assert.match(cov, /The agent marked it/);
  const find = view(r, { initialTab: "findings", onRetest: () => {} });
  assert.match(text(find), /The agent's basis/);
  assert.doesNotMatch(find, /data-testid="assess-run-again"/);
});

test("a run Observer made itself: no agent in the coverage tab, no basis column, no agent's own limits", async () => {
  const r = run({ id: "maker-observer-cov", kind: "api_access_test", kind_title: "API access test" });
  // The server sends the reading and the coverage line in the maker's words (secassess.CleanReadingFor / CoverageLineFor).
  await seed(r.id, { ...FIXTURE_PT, maker: "observer", coverage_line: "Covered by this run: 5 of 8 categories tested, 0 with a logged request." } as AssessModelResponse);
  const html = view(r, { initialTab: "coverage" });
  const t = text(html);
  assert.doesNotMatch(t, /The agent marked it/);
  assert.doesNotMatch(t, /agent gave no/i);
  assert.doesNotMatch(t, /the agent says/i);
  // What Observer wrote about the run: the legend, the start line, the lead and the not-claimed column header.
  const legend = text(html.slice(html.indexOf('data-testid="assess-coverage-legend"')));
  assert.doesNotMatch(legend.slice(0, legend.indexOf("Category")), /agent/i);
  assert.match(t, /Observer sent these requests itself/);
});

test("a run Observer made itself: the findings tab offers Run the test again, not Retest findings", async () => {
  const r = run({ id: "maker-observer-find", kind: "api_access_test", kind_title: "API access test" });
  await seed(r.id, { ...FIXTURE_PT, maker: "observer" } as AssessModelResponse);
  const html = view(r, { initialTab: "findings", onRetest: () => {}, onRunAgain: () => {} });
  assert.match(html, /data-testid="assess-run-again"/);
  assert.match(text(html), /Run the test again/);
  assert.doesNotMatch(text(html), /Retest findings/);
  assert.doesNotMatch(text(html), /stored request to replay/);
  assert.doesNotMatch(text(html), /The agent's basis/);
  // Without a handler the view offers neither.
  const none = view(r, { initialTab: "findings", onRetest: () => {} });
  assert.doesNotMatch(none, /data-testid="assess-run-again"/);
  assert.doesNotMatch(text(none), /Retest findings/);
});

test("a run Observer made itself: the findings tab says Observer where it said the agent, and the Evidence filter reads like the rows", async () => {
  const r = run({ id: "maker-observer-words", kind: "api_access_test", kind_title: "API access test" });
  const findings = (FIXTURE_PT.record.result.pt?.findings ?? []).map((f) => ({ ...f, status: "open", evidence_state: "logged" }));
  const data = { ...FIXTURE_PT, maker: "observer", record: { ...FIXTURE_PT.record, result: { ...FIXTURE_PT.record.result, pt: { ...FIXTURE_PT.record.result.pt, findings } } } };
  await seed(r.id, data as unknown as AssessModelResponse);
  const html = view(r, { initialTab: "findings" });
  const t = text(html);
  assert.ok(findings.length > 0, "the fixture has findings");
  assert.match(t, /Observer states every finding as "Open"\./);
  assert.doesNotMatch(t, /status is the agent's own claim/);
  assert.match(t, /Observer wrote the text and the rating from the requests it sent\./);
  assert.doesNotMatch(t, /are what the agent wrote/);
  const filter = text(html.slice(html.indexOf('aria-label="Filter findings by evidence"')));
  assert.match(filter.slice(0, filter.indexOf("Search")), /Request log matches \(\d+\)/);
  assert.doesNotMatch(filter.slice(0, filter.indexOf("Search")), /Helper log matches/);
  // The same run read as an agent's keeps the agent's words.
  const a = run({ id: "maker-agent-words" });
  await seed(a.id, { ...data, maker: "agent" } as unknown as AssessModelResponse);
  const at = text(view(a, { initialTab: "findings" }));
  assert.match(at, /The agent states every finding as "Open"\. The status is the agent's own claim\./);
  assert.match(at, /The text, the basis and the rating are what the agent wrote\./);
  assert.match(at, /Helper log matches \(\d+\)/);
});

test("the quoted text beside a cited place names who quoted it", () => {
  const refs = [{ path: "src/orders.ts", line: 12, needle: "db.query($1, [id])", state: "found", match_line: 12 }] as never;
  const agent = text(renderToStaticMarkup(<RefList refs={refs} />));
  assert.match(agent, /The agent quoted db\.query/);
  const observer = text(renderToStaticMarkup(<MakerProvider value="observer"><RefList refs={refs} /></MakerProvider>));
  assert.match(observer, /Observer quoted db\.query/);
  assert.doesNotMatch(observer, /agent/i);
});
