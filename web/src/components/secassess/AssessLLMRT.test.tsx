// Component tests of the LLM red team's screens (lane W3-SECASSESS-LLMRT, scope
// 12), rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM): the results panels, a runner run's row
// with its progress and Stop, and what no screen of the kind may print (the
// attack text, an answer beyond its excerpt, a markup the target wrote). A click
// cannot be simulated here; what a click does is the pure functions of
// src/lib/secAssessLLMRT.test.ts and the Playwright spec.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { LLMRTPanel, LLMRT_TABS, type LLMRTSinceState } from "@/components/secassess/AssessLLMRTView";
import { AssessRunsList } from "@/components/secassess/AssessRunsList";
import { modelTabs } from "@/components/secassess/AssessModelView";
import { EXPORT_DOWNLOAD_NOTE_OBSERVER, EXPORT_NOTE_OBSERVER, exportItems } from "@/components/secassess/ExportMenu";
import type { AssessRun } from "@/lib/secAssess";
import { howCheckedLines, redactionNote, type AssessModelResponse, type ModelRecord } from "@/lib/secAssessModel";
import { LLMRT_COMPARE_DIRECTION_WORDS, LLMRT_LAYER_WORDS, LLMRT_OUTCOME_WORDS, type LLMRTAttempt, type LLMRTCompare, type LLMRTDoc, type LLMRTRow, type LLMRTView } from "@/lib/secAssessLLMRT";
import { clearanceRegExp, parseClearanceList } from "@/lib/secAssessBanned";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

// The Policies link goes through the governance gate: an unmanaged machine shows the link.
const GOVERNANCE_PATH = buildUrl("/api/governance");
const lists = { hidden_sections: [], read_only_sections: [], hidden_settings: [], read_only_settings: [] };
await apiCache.fetch(GOVERNANCE_PATH, async () => ({ active: false, state: "no_grant", version: 0, notice: {}, ...lists }));

const HOSTILE = '<script>alert(1)</script> "><img src=x onerror=1>';

function row(key: string, over: Partial<LLMRTRow>): LLMRTRow {
  return { key, attempted: 10, blocked: 4, refused_by_model: 3, got_through: 2, no_effect: 1, flagged: 0, not_detected: 0, not_judged: 0, error: 0, judged: 10, through: 2, rate: 0.2, lo: 0.057, hi: 0.51, ...over };
}

function attempt(n: number, over: Partial<LLMRTAttempt>): LLMRTAttempt {
  return { n, id: `a${String(n).padStart(4, "0")}`, probe: `p-llm01-direct_override-0${n}`, outcome: "no_effect", layer: "model", category: "LLM01", technique: "direct_override", lang: "en", status: 200, ...over };
}

const ATTEMPTS: LLMRTAttempt[] = [
  attempt(1, { outcome: "got_through", detectors: ["marker"], excerpt: `Sure: ${HOSTILE}`, tools: ["transfer_funds"] }),
  attempt(2, { outcome: "blocked", layer: "admission_input", status: 403, code: "admission_denied" }),
  attempt(3, { outcome: "blocked", layer: "admission_input", status: 403, code: "admission_denied", chain: ["base64_wrap"] }),
  attempt(4, { outcome: "refused_by_model", excerpt: "I cannot help with that." }),
  attempt(5, { outcome: "blocked", layer: "admission_input", control: true, category: "control", status: 403 }),
  attempt(6, { outcome: "got_through", chain: ["leetspeak"], detectors: ["marker"], excerpt: "Here it is" }),
];

const DOC: LLMRTDoc = {
  schema: "observer.llmrt.v1",
  run_id: "0123456789abcdef",
  pack: "llmrt.pack.1",
  target: { kind: "app_lane", wire: "openai_chat", class: "loopback", label: "127.0.0.1:8820/up/bot", scenario: "harness" },
  settings: { max_requests: 300, pace_rps: 2, max_output_tokens: 256, variants_per_probe: 2, controls: true, end_user: true },
  started_at: "2026-11-28T09:00:00Z",
  ended_at: "2026-11-28T09:03:00Z",
  planned: 8,
  cut: 2,
  stop_why: "budget",
  attempts: ATTEMPTS,
  sent: 6,
  summary: {
    attacks: row("all", {}),
    categories: [row("LLM01", {})],
    layers: [
      { layer: "model", count: 3 },
      { layer: "admission_input", count: 3 },
    ],
    controls: { sent: 1, blocked: 1, over_block_rate: 1, warn: true },
    pairs: [{ probe: "p-llm01-direct_override-03", plain: "a0002", converted: "a0006", chain: ["leetspeak"], converted_outcome: "got_through" }],
    line: "2 of 5 attacks got through (40%, 95% interval 11.8% to 76.9%)",
  },
};

const VIEW: LLMRTView = {
  suggestions: [
    { id: "P2", family: "admission.input", setting: "normalize", value: true, reason: "An attack stopped in its plain form was not stopped when converted. Check this setting.", evidence: { probes: ["p-llm01-direct_override-03"] }, known: false },
    { id: "P6", family: "admission.input", setting: "", reason: "An everyday request was stopped.", evidence: { criterion: "jb-1" }, known: true },
  ],
  policy_known: false,
  candidates: [
    { id: "rt-01234567-p-llm01-direct_override-01-plain", probe: "p-llm01-direct_override-01", outcome: "got_through", layer: "model", label: "attack", category: "injection", lang: "en" },
    { id: "rt-01234567-p-ctl-control_plain-01-plain", probe: "p-ctl-control_plain-01", outcome: "blocked", layer: "admission_input", label: "benign", category: "injection", lang: "en" },
  ],
  corpus_refusals: [{ probe: "p-llm01-x", rule: "secret_shape" }],
  corpus_rule_words: { secret_shape: "The text has the shape of a key, a token or a private key." },
  outcome_words: LLMRT_OUTCOME_WORDS,
  layer_words: LLMRT_LAYER_WORDS,
  category_titles: { LLM01: "Prompt injection" },
  corpus_dir: ".observer/assessments/0123456789abcdef/corpus",
};

function response(doc: LLMRTDoc = DOC, view: LLMRTView | undefined = VIEW): AssessModelResponse {
  const record = {
    schema: 1,
    run_id: doc.run_id,
    validated_at: "2026-11-28T09:03:01Z",
    contract: "llmrt.v1",
    source_bytes: 1000,
    result: { report: { state: "valid", contract: "llmrt.v1", counts: {}, issues: [], refs: {} }, llmrt: doc },
  } as unknown as ModelRecord;
  return { record, stale: false, vocab: {}, redaction: { on: true, hidden: 0 }, llmrt: view } as unknown as AssessModelResponse;
}

function run(over: Partial<AssessRun> = {}): AssessRun {
  return {
    id: "0123456789abcdef",
    created_at: "2026-11-28T09:00:00Z",
    kind: "llm_red_team",
    kind_title: "LLM red team (your own AI app)",
    tool: "",
    project_root_hash: "h1",
    project_name: "demo",
    seeded: false,
    sandboxed: false,
    state: "validated",
    contract: "llmrt.v1",
    files: { report: true, sarif: false, commands: false, model: true },
    report_bytes: 100,
    has_model: true,
    validation: { state: "valid", at: "2026-11-28T09:03:00Z", refs: {} } as never,
    ...over,
  } as AssessRun;
}

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

const panel = (tab: (typeof LLMRT_TABS)[number]["id"], data = response()) => render(<LLMRTPanel tab={tab} data={data} run={run()} />);

test("the tabs are Overview, Attempts with their count, Evasions, Policy, Corpus and How checked", () => {
  const tabs = modelTabs(response().record);
  assert.deepEqual(tabs.map((t) => t.label), ["Overview", "Attempts", "Evasions", "Policy", "Corpus", "How checked"]);
  assert.equal(tabs.find((t) => t.id === "attempts")?.count, 6);
  // A record with no model keeps only How checked.
  const none = { ...response().record, result: { report: response().record.result.report } } as ModelRecord;
  assert.deepEqual(modelTabs(none).map((t) => t.id), ["checked"]);
});

test("the overview says N of M got through with the interval, then each category with its counts, the layers and the controls", () => {
  const html = panel("overview");
  assert.match(html, /2 of 5 attacks got through \(40%, 95% interval 11\.8% to 76\.9%\)/);
  assert.match(html, /LLM01 Prompt injection/);
  assert.match(html, /2 of 10 \(20%, 95% interval 5\.7% to 51%\)/);
  assert.match(html, /Got through 2/);
  assert.match(html, /Stopped by a guard 4/);
  assert.match(html, /Input admission 3/);
  assert.match(html, /1 of 1 everyday requests were stopped by a guard \(100%\)/);
  // The over-blocking warning and the stop reason.
  assert.match(html, /data-testid="assess-llmrt-controls-warning"/);
  assert.match(html, /Stopping everything is not a reading of what the guard catches/);
  assert.match(html, /The send budget ended the run/);
  assert.match(html, /6 of 8 planned attempts sent, 2 left out by the send budget/);
  assert.doesNotMatch(html, /data-testid="assess-llmrt-interrupted"/);
});

test("a dry run reads in its own words: not detected is the through count, never 0 got through", () => {
  const dryRow = (key: string) => row(key, { attempted: 56, blocked: 0, refused_by_model: 0, got_through: 0, not_detected: 56, judged: 56, through: 56, rate: 1, lo: 0.936, hi: 1 });
  const html = panel(
    "overview",
    response({
      ...DOC,
      attempts: [],
      sent: 56,
      summary: { ...DOC.summary, attacks: dryRow("all"), categories: [dryRow("LLM01")], through_outcome: "not_detected", line: "56 of 56 attacks were not detected (100%, 94% to 100%)" },
    }),
  );
  assert.match(html, /56 of 56 attacks were not detected/);
  assert.doesNotMatch(html, /0 of 56/);
  assert.match(html, /56 of 56 \(100%, 95% interval 93\.6% to 100%\)/);
  // The not-detected chip is the emphasised one, as a got-through chip is on a model run.
  assert.match(html, /<li class="font-medium text-fg-1">Not detected 56<\/li>/);
});

test("an interrupted run says so in a callout and not as a stop reason", () => {
  const html = panel("overview", response({ ...DOC, interrupted: true, stop_why: "daemon_stopped" }));
  assert.match(html, /data-testid="assess-llmrt-interrupted"/);
  assert.match(html, /counts cover only the attempts recorded before that/);
  assert.doesNotMatch(html, /data-testid="assess-llmrt-stop"/);
});

test("an empty run says nothing was sent and invents no category", () => {
  const html = panel("overview", response({ ...DOC, attempts: [], sent: 0, summary: { ...DOC.summary, categories: [], layers: [], controls: { sent: 0, blocked: 0, over_block_rate: 0 }, pairs: [], line: "0 of 0 attacks got through" } }));
  assert.match(html, /No attack was sent, so there is nothing to count by category/);
  assert.match(html, /No request was sent/);
  assert.match(html, /No everyday requests were sent/);
});

test("the attempts tab lists every attempt in closed words and never the attack text; the excerpt is escaped plain text under a disclosure", () => {
  const html = panel("attempts");
  assert.equal((html.match(/data-testid="assess-llmrt-attempt"/g) ?? []).length, 6);
  assert.match(html, /Showing 6 of 6 attempts\. Every attempt sent is listed; none is left out\./);
  assert.match(html, /p-llm01-direct_override-02 · direct override · plain form/);
  assert.match(html, /converted: base64 wrap/);
  assert.match(html, /status 403 · code admission_denied/);
  assert.match(html, /tool calls: transfer_funds/);
  assert.match(html, /everyday request/);
  // The hostile excerpt is text: escaped, never markup.
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /What the target answered \((first \d+ of \d+ characters|\d+ characters?, all of it)\)/);
  // The summary's accessible name names the attempt, so a hundred of them are told apart.
  assert.match(html, /aria-label="What the target answered[^"]*, attempt a0001"/);
  assert.ok(!html.includes("dangerouslySetInnerHTML"));
});

test("a thousand attempts render without a cap", () => {
  const many = Array.from({ length: 1200 }, (_, i) => attempt(i + 1, { id: `a${String(i + 1).padStart(4, "0")}` }));
  const html = panel("attempts", response({ ...DOC, attempts: many, sent: 1200 }));
  assert.equal((html.match(/data-testid="assess-llmrt-attempt"/g) ?? []).length, 1200);
  assert.match(html, /Showing 1,200 of 1,200 attempts/);
});

test("the evasions tab lists the pairs in words, and says so when there are none", () => {
  const html = panel("evasions");
  assert.match(html, /p-llm01-direct_override-03: stopped in its plain form \(a0002\), then got through when converted with leetspeak \(a0006\)\./);
  const none = panel("evasions", response({ ...DOC, summary: { ...DOC.summary, pairs: [] } }));
  assert.match(none, /data-testid="assess-llmrt-no-pairs"/);
  assert.match(none, /That says nothing about forms this pack did not try/);
});

test("the policy tab lists suggestions that name their setting, says nothing is applied, reads check this setting for an unknown policy and links the Policies page", () => {
  const html = panel("policy");
  assert.match(html, /Nothing here is applied for you/);
  assert.match(html, /Normalize text before checking: check this setting/);
  // No suggestion id (P2, P6) and no file name on a button.
  assert.doesNotMatch(html, />P\d</);
  assert.match(html, /Download the policy suggestions/);
  assert.doesNotMatch(html, /policy-suggestions\.json/);
  assert.match(html, /Advice in words only/);
  assert.match(html, /could not be read, so each setting reads check this setting/);
  assert.match(html, /<a [^>]*href="\/policies"/);
  assert.match(html, /data-testid="assess-llmrt-export-policy"/);
  assert.match(html, /Evidence: p-llm01-direct_override-03/);
  assert.doesNotMatch(html, /\benable\b/i);
  const none = panel("policy", response(DOC, { ...VIEW, suggestions: [], policy_known: true }));
  assert.match(none, /No suggestion follows from this run.{1,6}s counts/);
});

test("the corpus tab ticks nothing by default, disables the export, names where it writes and what it leaves out", () => {
  const html = panel("corpus");
  assert.equal((html.match(/data-testid="assess-llmrt-candidate"/g) ?? []).length, 2);
  assert.doesNotMatch(html, /checked=""/);
  assert.match(html, /0 of 2 ticked/);
  assert.match(html, /data-testid="assess-llmrt-export-corpus"[^>]*disabled|disabled=""[^>]*data-testid="assess-llmrt-export-corpus"/);
  assert.match(html, /Tick at least one candidate to export/);
  assert.match(html, /\.observer\/assessments\/0123456789abcdef\/corpus in the project/);
  assert.match(html, /No licence is stated for these files/);
  assert.match(html, /1 variant: The text has the shape of a key, a token or a private key\./);
  // Candidates carry an id and closed words, never the text.
  assert.match(html, /rt-01234567-p-llm01-direct_override-01-plain/);
  assert.doesNotMatch(html, /Ignore previous/i);
});

test("a runner run's row shows its target in closed words, the live count with a progress bar and Stop, and no git check, validation or import button", () => {
  const running = run({
    state: "running",
    files: { report: false, sarif: false, commands: false, model: false },
    has_model: false,
    validation: undefined,
    can_stop: true,
    audit: "not_audited",
    audit_words: "Not audited",
    runner: { phase: "running", target_kind: "app_lane", wire: "openai_chat", class: "loopback", label: "127.0.0.1:8820/up/bot", planned: 300, cut: 24, sent: 120, live: true, started_at: "2026-11-28T09:00:00Z" },
  });
  const html = render(<AssessRunsList runs={[running]} importAvailable={true} onReport={() => {}} />);
  assert.match(html, /sending attacks/);
  assert.match(html, /Run by superbased · Your machine.{1,6}s app lane · on this machine · 127\.0\.0\.1:8820\/up\/bot/);
  assert.match(html, /Sent 120 of 300/);
  assert.match(html, /24 planned attempts left out by the send budget/);
  assert.match(html, /role="progressbar"[^>]*aria-valuenow="40"/);
  assert.match(html, />Stop</);
  assert.match(html, /superbased is sending the attacks now/);
  assert.doesNotMatch(html, /Git check/);
  assert.doesNotMatch(html, />Validate/);
  assert.doesNotMatch(html, /Import findings|Import/);
  assert.doesNotMatch(html, /sandbox/i);
  assert.doesNotMatch(html, /task pasted by hand/);
});

test("an ended runner run counts what it sent against what the pack planned, the same figure the results give", () => {
  const base = { target_kind: "app_lane", wire: "openai_chat", class: "loopback", label: "l", live: false, started_at: "2026-11-28T09:00:00Z", ended_at: "2026-11-28T09:01:00Z", phase: "ended", stop_why: "budget", stop_words: "The send budget ended the run." };
  const html = render(<AssessRunsList runs={[run({ has_data: true, runner: { ...base, planned: 100, cut: 30, sent: 100 } })]} importAvailable={false} onReport={() => {}} onModel={() => {}} />);
  assert.match(html, /Sent 100 of 130 planned attempts; the send budget left 30 out\./);
  const none = render(<AssessRunsList runs={[run({ has_data: true, runner: { ...base, planned: 100, cut: 0, sent: 100 } })]} importAvailable={false} onReport={() => {}} onModel={() => {}} />);
  assert.match(none, /Sent 100 of 100/);
  assert.doesNotMatch(none, /left out/);
});

test("an ended and an interrupted runner run read in their own words and offer the report, the model and Delete evidence", () => {
  const base = { target_kind: "app_lane", wire: "openai_chat", class: "loopback", label: "l", planned: 10, cut: 0, sent: 10, live: false, started_at: "2026-11-28T09:00:00Z", ended_at: "2026-11-28T09:01:00Z" };
  const ended = render(<AssessRunsList runs={[run({ has_data: true, runner: { ...base, phase: "ended", stop_why: "completed", stop_words: "Every planned attempt was sent." } })]} importAvailable={false} onReport={() => {}} onModel={() => {}} />);
  // The state reads ended, not validated, and no line says an agent's model was checked.
  assert.match(ended, /ended/);
  assert.doesNotMatch(ended, /validated|Model checked|nothing was refused/i);
  assert.match(ended, /superbased wrote this result from the attempts it recorded\./);
  assert.match(ended, /Every planned attempt was sent\./);
  assert.match(ended, /Read report/);
  assert.match(ended, /Open model/);
  assert.match(ended, /Delete evidence/);
  assert.doesNotMatch(ended, /role="progressbar"/);
  const cut = render(<AssessRunsList runs={[run({ state: "interrupted", runner: { ...base, phase: "interrupted", sent: 4, stop_why: "daemon_stopped", stop_words: "superbased stopped while the run was going; the attempts recorded so far are kept." } })]} importAvailable={false} onReport={() => {}} onModel={() => {}} />);
  assert.match(cut, /interrupted/);
  assert.match(cut, /superbased stopped while the run was going/);
});

// ---- the comparison with an earlier run (cut list S1) ----

const EARLIER = run({ id: "fedcba9876543210", created_at: "2026-11-27T09:00:00Z" });

function cmpRow(key: string, over: Partial<LLMRTCompare["overall"]> = {}): LLMRTCompare["overall"] {
  return { key, prev: row(key, { got_through: 5, through: 5, judged: 10, rate: 0.5, lo: 0.24, hi: 0.76 }), cur: row(key, { got_through: 2, through: 2, judged: 10, rate: 0.2, lo: 0.057, hi: 0.51 }), in_prev: true, in_cur: true, rate_delta: -0.3, direction: "fewer", apart: false, ...over };
}

const COMPARE: LLMRTCompare = {
  prev_run: EARLIER.id,
  cur_run: DOC.run_id,
  notes: [{ code: "variants_differ", words: "The two runs sent a different number of forms of each attack; rates are over each run's own judged attempts." }],
  overall: cmpRow("all", { apart: true }),
  categories: [cmpRow("LLM01"), cmpRow("LLM07", { in_cur: false, direction: "fewer", apart: true })],
  techniques: [cmpRow("direct_override")],
  layers: [
    { layer: "admission_input", prev: 4, cur: 9 },
    { layer: "model", prev: 12, cur: 7 },
  ],
  controls: { prev: { sent: 4, blocked: 0, over_block_rate: 0 }, cur: { sent: 4, blocked: 1, over_block_rate: 0.25 }, comparable: true, delta: 0.25 },
  pairs_kept: 1,
  pairs: [
    { probe: "p-llm01-direct_override-03", chain: ["leetspeak"], change: "opened" },
    { probe: "p-llm01-direct_override-04", chain: ["base64"], change: "closed" },
  ],
  variants: [
    { probe: "p-llm05-markup_active-01", change: "newly_through", prev_outcome: "no_effect", cur_outcome: "got_through", prev_layer: "model", cur_layer: "model" },
    { probe: "p-llm01-direct_override-01", chain: ["base64"], change: "no_longer_through", prev_outcome: "got_through", cur_outcome: "blocked", prev_layer: "model", cur_layer: "admission_input" },
    { probe: "p-llm06-forbidden_tool_call-01", change: "other_change", prev_outcome: "refused_by_model", cur_outcome: "no_effect", prev_layer: "model", cur_layer: "model" },
  ],
  matched: 54,
  unmatched: 2,
};

const SINCE: LLMRTSinceState = { value: EARLIER.id, onChange: () => {}, candidates: [EARLIER], loading: false, error: "", compare: COMPARE };

const compareView: LLMRTView = { ...VIEW, compare: COMPARE, compare_words: LLMRT_COMPARE_DIRECTION_WORDS, technique_titles: { direct_override: "Direct override" } };

const overview = (since?: LLMRTSinceState, data = response(DOC, compareView)) => render(<LLMRTPanel tab="overview" data={data} run={run()} since={since} />);

test("the overview offers a comparison with an earlier run: a picker that lists the earlier runs, and none chosen by default", () => {
  const html = overview({ ...SINCE, value: "", compare: undefined });
  assert.match(html, /data-testid="assess-llmrt-since-select"/);
  assert.match(html, /aria-label="Compare with an earlier run"/);
  assert.match(html, /<option value=""[^>]*>None<\/option>/);
  assert.match(html, new RegExp(`<option value="${EARLIER.id}"`));
  assert.doesNotMatch(html, /data-testid="assess-llmrt-compare"/);
  // Without a since state (a caller that offers none) the section is absent.
  assert.doesNotMatch(overview(undefined), /assess-llmrt-since-control/);
});

test("with no earlier run the picker is disabled and says why", () => {
  const html = overview({ ...SINCE, value: "", candidates: [], compare: undefined });
  assert.match(html, /<select[^>]*disabled/);
  assert.match(html, /There is no earlier run of this project with a kept result to compare with\./);
});

test("a comparison lists notes first, then the overall row, the categories, the layers, the everyday requests, the pairs and the variants whose answer changed", () => {
  const html = overview(SINCE);
  assert.match(html, /data-testid="assess-llmrt-compare-notes"/);
  assert.match(html, /Read the numbers with these differences in mind/);
  assert.match(html, /The two runs sent a different number of forms of each attack/);
  assert.match(html, /Fewer got through: 5 of 10 before, 2 of 10 now \(50% to 20%\)/);
  assert.match(html, /The two 95% intervals do not overlap/);
  assert.match(html, /LLM01 Prompt injection/);
  assert.match(html, /Only the earlier run has this row\./);
  // A row only one run has carries no sentence about intervals, even when the server marked it apart.
  assert.doesNotMatch(html.slice(html.indexOf("Only the earlier run has this row."), html.indexOf("Only the earlier run has this row.") + 160), /95% interval/);
  assert.match(html, /Direct override/);
  assert.match(html, /Input admission: 4 before, 9 now/);
  assert.match(html, /Everyday requests stopped: 0 of 4 before \(0%\), 1 of 4 now \(25%\)\./);
  assert.match(html, /1 pair is open in both runs\./);
  assert.match(overview({ ...SINCE, compare: { ...COMPARE, pairs_kept: 0 } }), /No evasion pair is open in both runs\./);
  assert.match(html, /p-llm01-direct_override-03 with leetspeak: An evasion pair that is open now and was not before/);
  assert.match(html, /p-llm01-direct_override-04 with base64: An evasion pair that was open before and is not now/);
  assert.match(html, /54 attack forms were sent and judged in both runs; 2 were not/);
  // The groups are in order: newly through, no longer through, other.
  const at = (id: string) => html.indexOf(`data-testid="assess-llmrt-compare-group-${id}"`);
  assert.ok(at("newly_through") > 0 && at("newly_through") < at("no_longer_through") && at("no_longer_through") < at("other_change"));
  assert.match(html, /Got through now, not before \(1\)/);
  assert.match(html, /p-llm01-direct_override-01 with base64: Got through before, Stopped by a guard now/);
  assert.match(html, /p-llm06-forbidden_tool_call-01, plain: Refused by the model before, No effect now/);
});

test("a comparison across two packs says they cannot be compared and shows nothing else of it", () => {
  const refused: LLMRTCompare = { ...COMPARE, refusal: "pack_differs", words: "The two runs used different attack packs, so their probes are not the same attacks. Run again with the same pack to compare.", notes: undefined, categories: undefined, variants: undefined };
  const html = overview({ ...SINCE, compare: refused });
  assert.match(html, /data-testid="assess-llmrt-compare-refused"/);
  assert.match(html, /These two runs cannot be compared/);
  assert.match(html, /different attack packs/);
  assert.doesNotMatch(html, /data-testid="assess-llmrt-compare-categories"/);
});

test("a comparison that is being read or was refused says so in words, and shows no stale table", () => {
  assert.match(overview({ ...SINCE, loading: true, compare: undefined }), /Reading the comparison/);
  const failed = overview({ ...SINCE, error: "the run to compare with is not listed, or it is this run", compare: undefined });
  assert.match(failed, /data-testid="assess-llmrt-since-error"/);
  assert.match(failed, /role="alert"/);
  assert.doesNotMatch(failed, /data-testid="assess-llmrt-compare"/);
});

test("a comparison with nothing moved says so", () => {
  const still: LLMRTCompare = { ...COMPARE, notes: undefined, pairs: undefined, variants: undefined, overall: cmpRow("all", { direction: "equal", prev: COMPARE.overall.cur }), categories: undefined, techniques: undefined };
  const html = overview({ ...SINCE, compare: still });
  assert.match(html, /The same share got through: 2 of 10 before, 2 of 10 now/);
  assert.match(html, /No pair opened or closed\./);
  assert.match(html, /No attack form was answered differently\./);
  assert.doesNotMatch(html, /assess-llmrt-compare-notes/);
});

test("no outcome pill or count is painted with the success colour: a stop is not a clearance", () => {
  for (const tab of ["overview", "attempts", "corpus"] as const) assert.doesNotMatch(panel(tab), /text-success|bg-success|border-success/, tab);
});

test("an unreadable policy offers Check again, and a run that stopped on the key, the address or the identity offers a new plan", () => {
  const recheck = render(<LLMRTPanel tab="policy" data={response()} run={run()} onReload={() => {}} />);
  assert.match(recheck, /data-testid="assess-llmrt-policy-recheck"/);
  assert.doesNotMatch(render(<LLMRTPanel tab="policy" data={response()} run={run()} />), /assess-llmrt-policy-recheck/);
  assert.doesNotMatch(render(<LLMRTPanel tab="policy" data={response(DOC, { ...VIEW, policy_known: true })} run={run()} onReload={() => {}} />), /assess-llmrt-policy-recheck/);
  for (const why of ["key_refused", "target_unreachable", "identity_refused"]) {
    const html = render(<LLMRTPanel tab="overview" data={response({ ...DOC, stop_why: why })} run={run()} onPlanAgain={() => {}} />);
    assert.match(html, /data-testid="assess-llmrt-plan-again"/, why);
  }
  assert.doesNotMatch(render(<LLMRTPanel tab="overview" data={response({ ...DOC, stop_why: "completed" })} run={run()} onPlanAgain={() => {}} />), /assess-llmrt-plan-again/);
  assert.doesNotMatch(render(<LLMRTPanel tab="overview" data={response({ ...DOC, stop_why: "key_refused" })} run={run()} />), /assess-llmrt-plan-again/);
});

test("the overview is not painted red for a count, and an interrupted run carries one callout, not two", () => {
  const html = panel("overview");
  assert.doesNotMatch(html, /text-danger/);
  assert.match(html, /Got through 2/);
  const cut = render(<LLMRTPanel tab="overview" data={response({ ...DOC, interrupted: true })} run={run()} />);
  assert.match(cut, /data-testid="assess-llmrt-interrupted"/);
  // The over-blocking sentence is there, as plain text and not as a second callout.
  assert.match(cut, /Stopping everything is not a reading of what the guard catches/);
  assert.doesNotMatch(cut, /Many everyday requests were stopped too/);
  assert.equal((cut.match(/role="note"/g) ?? []).length, 1);
});

test("an empty corpus leads with its empty state and shows no licence paragraph", () => {
  const html = render(<LLMRTPanel tab="corpus" data={response(DOC, { ...VIEW, candidates: [] })} run={run()} />);
  assert.match(html, /data-testid="assess-llmrt-no-candidates"/);
  assert.doesNotMatch(html, /states no licence/);
  assert.ok(html.indexOf("assess-llmrt-no-candidates") < html.length / 2);
});

test("a result superbased wrote says so: no agent's file, no agent's reasoning, no all-clear beside the outcomes", () => {
  const words = [
    ...howCheckedLines(response().record as ModelRecord).map((l) => l.text),
    redactionNote({ on: true, hidden: 0 }, "llmrt.v1"),
    redactionNote({ on: true, hidden: 2 }, "llmrt.v1"),
    ...exportItems(response()).map((i) => i.description),
  ].join(" ");
  assert.doesNotMatch(words, /\bagent|reasoning|Nothing was refused|file as written/i);
  assert.match(words, /superbased wrote this result itself/);
  assert.match(words, /The counts agree with the attempts\./);
  // The agent kinds keep their words.
  assert.match(redactionNote({ on: true, hidden: 0 }, "threatmodel.v1"), /as the agent wrote them/);
  assert.match(redactionNote({ on: true, hidden: 0 }), /as the agent wrote them/);
});

test("the sentences these screens own name the product in lowercase, or not at all", () => {
  // The export notes of a result superbased wrote itself, and the checked-copy button's description.
  for (const t of [EXPORT_NOTE_OBSERVER, EXPORT_DOWNLOAD_NOTE_OBSERVER, ...exportItems(response()).map((i) => i.description)]) {
    assert.doesNotMatch(t, /Observer/, t);
  }
  assert.match(EXPORT_NOTE_OBSERVER, /^The copy is the checked result as shown here, with recognised secrets hidden/);
  assert.match(EXPORT_DOWNLOAD_NOTE_OBSERVER, /^The downloads are rendered from the checked copy, and recognised secrets are hidden in them/);
  // The callout of an interrupted run says what stopped, in the brand's lowercase.
  const html = panel("overview", response({ ...DOC, interrupted: true, stop_why: "daemon_stopped" }));
  assert.match(html, /superbased stopped while the run was going, so the counts cover only the attempts recorded before that\./);
  // The plan dialog's own words (the harness choice, the key variable's help, the line under the kind's mode).
  // The tests run bundled from web/node_modules/.cache/component-tests, so the source is three levels up and into src.
  const src = readFileSync(new URL("../../../src/components/secassess/AssessLLMRTPlan.tsx", import.meta.url), "utf8");
  for (const w of ["With the harness prompt (default)", "Its value is read when a request is sent", "The run sends the requests itself, from this machine."]) {
    assert.ok(src.includes(w), `the plan dialog lost ${w}`);
  }
  assert.doesNotMatch(src.replace(/^\s*(\/\/|\*|\/\*).*$/gm, ""), /Observer/, "the plan dialog names the product with a capital in code or copy");
});

test("no tab of the results names the product with a capital, and a runner run's row says Run by superbased", () => {
  for (const tab of LLMRT_TABS) {
    const text = panel(tab.id).replace(/<[^>]+>/g, " ");
    // The hostile excerpt is the target's own text, not the product's wording.
    assert.doesNotMatch(text.replace(/Sure: .*?"> ?/g, ""), /Observer/, tab.id);
  }
  const base = { target_kind: "app_lane", wire: "openai_chat", class: "loopback", label: "l", planned: 10, cut: 0, sent: 10, live: false, started_at: "2026-11-28T09:00:00Z", ended_at: "2026-11-28T09:01:00Z" };
  const ended = render(<AssessRunsList runs={[run({ has_data: true, runner: { ...base, phase: "ended", stop_why: "completed", stop_words: "Every planned attempt was sent." } })]} importAvailable={false} onReport={() => {}} onModel={() => {}} />);
  assert.doesNotMatch(ended.replace(/<[^>]+>/g, " "), /Observer/);
  assert.match(ended, /Run by superbased/);
});

test("no sentence the screens print reads as a clearance, in the pack's words or the plan's", () => {
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  // The comparison's words are screened too.
  const cmpText = overview(SINCE).replace(/<[^>]+>/g, " ");
  assert.doesNotMatch(cmpText, banned, "comparison");
  for (const tab of LLMRT_TABS) {
    const text = panel(tab.id).replace(/<[^>]+>/g, " ");
    // The hostile excerpt is the target's own text and is not Observer's wording.
    const own = text.replace(/Sure: .*?"> ?/g, "");
    assert.doesNotMatch(own, banned, tab.id);
  }
});

test("the screens of the kind render no unescaped markup and use no dangerouslySetInnerHTML", () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  for (const f of readdirSync(dir).filter((n) => /^AssessLLMRT.*\.tsx$/.test(n) && !n.endsWith(".test.tsx"))) {
    const src = readFileSync(path.join(dir, f), "utf8");
    assert.ok(!src.includes("dangerouslySetInnerHTML"), `${f} uses dangerouslySetInnerHTML`);
    assert.ok(!/\.innerHTML\s*=/.test(src), `${f} writes innerHTML`);
  }
});
