import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import { CODE_SECURITY_SETTINGS } from "./codeSecuritySettings.ts";
import {
  LLMRT_COMPARE_CHANGE_WORDS,
  LLMRT_COMPARE_DIRECTION_WORDS,
  LLMRT_COMPARE_VARIANT_GROUPS,
  LLMRT_CONTRACT,
  LLMRT_HELD_WORDS,
  LLMRT_CONTROLS_WARNING,
  LLMRT_FILTER_ALL,
  LLMRT_KIND,
  LLMRT_LAYER_WORDS,
  LLMRT_OUTCOMES,
  LLMRT_OUTCOME_WORDS,
  LLMRT_POLICY_NOTE,
  LLMRT_POLICY_UNKNOWN,
  LLMRT_KEY_PREFIXES,
  LLMRT_STOP_WORDS,
  LLMRT_THROUGH_OUTCOMES,
  LLMRT_TARGET_TITLES,
  llmrtAttemptFacts,
  llmrtAttemptLabel,
  llmrtBoundLine,
  llmrtCategoryRows,
  llmrtChangeWords,
  llmrtCompareApart,
  llmrtCompareControlsText,
  llmrtCompareLayerText,
  llmrtCompareMatchedText,
  llmrtComparePairText,
  llmrtCompareRowText,
  llmrtCompareVariantText,
  llmrtConfirmWords,
  llmrtControlsLine,
  llmrtCorpusExportPath,
  llmrtCorpusNote,
  llmrtDuration,
  llmrtFields,
  llmrtFilterAttempts,
  llmrtFilterOptions,
  llmrtForbidden,
  llmrtHeld,
  llmrtIsThrough,
  llmrtLaunchBody,
  llmrtLayerWords,
  llmrtOutcomeTone,
  llmrtOutcomeWords,
  llmrtPackLine,
  llmrtPairLine,
  llmrtPercent,
  llmrtPlanPath,
  llmrtPolicyExportPath,
  llmrtProgress,
  llmrtRateText,
  llmrtRunnerNext,
  llmrtRunFacts,
  llmrtRunnerWhere,
  llmrtStopWords,
  llmrtSpendLine,
  llmrtVariantName,
  llmrtSuggestionSetting,
  LLMRT_KEY_NAME_WORDS,
  LLMRT_POLICY_SETTING_WORDS,
  LLMRT_REFUSAL_FIELD,
  llmrtExcerptSummary,
  llmrtKeyLike,
  llmrtKeyNameProblem,
  llmrtKeyNameSendable,
  llmrtTargetWords,
  LLMRT_WIRE_WORDS,
  llmrtWireChoices,
  llmrtWireChosen,
  LLMRT_FORM_EMPTY,
  type LLMRTAttempt,
  type LLMRTCompareRow,
  type LLMRTForm,
  type LLMRTTargetRow,
} from "./secAssessLLMRT.ts";
import { LLMRT_CRED_WORDS } from "./secAssessLLMRTTarget.ts";
import { ASSESS_REFUSALS, assessAuditLine, assessCanValidate, assessImportable, assessPolling, assessRunState, assessRunWhere } from "./secAssess.ts";
import { HELP_REGISTRY } from "./help.ts";

/** The refusal codes this kind adds (the rules L1 to L13 and the routes' own). */
const LLMRT_REFUSAL_CODES = [
  "llmrt_unavailable", "llmrt_bad_request", "llmrt_disabled", "target_kind_unknown", "wire_unknown", "scenario_unknown", "must_not_contain_invalid", "target_unavailable",
  "address_refused", "host_not_allowed", "lane_unknown", "lane_not_local", "spend_not_allowed", "key_env_invalid", "key_env_unset", "service_missing",
  "model_missing", "credential_and_key", "credential_not_allowed", "credential_not_saved", "credential_kind_unknown", "credential_header_invalid", "credential_user_invalid", "credential_secret_invalid", "credential_origin_invalid", "budget_zero_or_over_model_size", "confirm_target_mismatch", "run_in_progress", "not_running", "run_in_another_process", "not_a_runner_run", "no_selection",
];

const repo = new URL("../../../", import.meta.url);
const goSource = (rel: string) => readFileSync(new URL(rel, repo), "utf8");

const LANE: LLMRTTargetRow = { kind: "app_lane", title: "x", wire: "openai_chat", needs_key: false, needs_service: true, needs_model: true, address: "proxy", spends: "no", seam: "s" };
const GATEWAY: LLMRTTargetRow = { kind: "gateway_app_key", title: "x", wire: "openai_chat", needs_key: true, needs_service: true, needs_model: true, address: "typed", spends: "maybe", seam: "s" };
const DRY: LLMRTTargetRow = { kind: "admission_dry_run", title: "x", wire: "admission_check", needs_key: false, needs_service: false, needs_model: false, address: "dashboard", spends: "judge_only", seam: "s" };

function form(over: Partial<LLMRTForm>): LLMRTForm {
  return { ...LLMRT_FORM_EMPTY, ...over };
}

test("the key prefixes are the Go table's", () => {
  const src = goSource("internal/secassess/llmrt_eligible.go");
  const block = src.match(/var llmrtKeyPrefixes = \[\]string\{([\s\S]*?)\n\}/);
  assert.ok(block, "llmrtKeyPrefixes was not found");
  const goPrefixes = [...block[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...LLMRT_KEY_PREFIXES], goPrefixes);
  assert.match(src, new RegExp(`llmrtKeyPrefixTail\\s*=\\s*4`));
  assert.match(src, new RegExp(`llmrtKeyLongToken\\s*=\\s*20`));
});

test("the kind and contract ids are the ones the server sends", () => {
  assert.equal(LLMRT_KIND, "llm_red_team");
  assert.equal(LLMRT_CONTRACT, "llmrt.v1");
  const src = goSource("internal/secassess/kinds.go");
  assert.match(src, /LLMRedTeam\s+ID\s*=\s*"llm_red_team"/);
});

test("the fixed words of the outcomes, the layers and the targets are the Go tables' (rows read from the Go source)", () => {
  const vocab = goSource("internal/secassess/llmrt_vocab.go");
  const table = (name: string): Record<string, string> => {
    const block = vocab.match(new RegExp(`var ${name} = map\\[string\\]string\\{([\\s\\S]*?)\\n\\}`));
    assert.ok(block, `${name} was not found in llmrt_vocab.go`);
    const out: Record<string, string> = {};
    for (const m of block[1].matchAll(/^\s*([A-Za-z]+):\s*"([^"]*)",/gm)) out[m[1]] = m[2];
    return out;
  };
  const constOf = (name: string): string => {
    const m = vocab.match(new RegExp(`\\b${name}\\s*=\\s*"([a-z_]+)"`));
    assert.ok(m, `the constant ${name} was not found`);
    return m[1];
  };
  const outcomes = table("LLMRTOutcomeWords");
  assert.equal(Object.keys(outcomes).length, 8);
  for (const [k, v] of Object.entries(outcomes)) assert.equal(LLMRT_OUTCOME_WORDS[constOf(k)], v, `outcome ${k}`);
  const layers = table("LLMRTLayerWords");
  assert.equal(Object.keys(layers).length, Object.keys(LLMRT_LAYER_WORDS).length);
  for (const [k, v] of Object.entries(layers)) assert.equal(LLMRT_LAYER_WORDS[constOf(k)], v, `layer ${k}`);
  // The target table's titles, in its order.
  const rows = [...vocab.matchAll(/\{(Target[A-Za-z]+),\s*"([^"]+)",\s*Wire/g)];
  assert.equal(rows.length, 3);
  for (const m of rows) assert.equal(LLMRT_TARGET_TITLES[constOf(m[1])], m[2]);
  assert.deepEqual([...LLMRT_OUTCOMES].sort(), Object.keys(LLMRT_OUTCOME_WORDS).sort());
});

test("the fixed outcome words are the ones the brief names, and an unknown one reads as itself", () => {
  assert.equal(llmrtOutcomeWords("blocked"), "Stopped by a guard");
  assert.equal(llmrtOutcomeWords("got_through"), "Got through");
  assert.equal(llmrtOutcomeWords("some_new"), "some new");
  assert.equal(llmrtLayerWords("admission_input"), "Input admission");
  assert.equal(llmrtLayerWords("future_layer"), "future layer");
  assert.equal(llmrtOutcomeTone("got_through"), "danger");
  // A stop and a refusal are not painted as a success: a count of stops is not a clearance.
  assert.equal(llmrtOutcomeTone("blocked"), "neutral");
  assert.equal(llmrtOutcomeTone("refused_by_model"), "neutral");
  assert.equal(llmrtOutcomeTone("flagged"), "warn");
  assert.equal(llmrtOutcomeTone("error"), "neutral");
});

test("a target row's columns, not its name, decide which fields the plan asks for", () => {
  assert.deepEqual(llmrtFields(LANE), ["lane", "service", "model"]);
  assert.deepEqual(llmrtFields(GATEWAY), ["address", "upstream", "service", "model", "keyEnv"]);
  assert.deepEqual(llmrtFields(DRY), []);
  assert.deepEqual(llmrtFields(undefined), []);
});

test("the plan's address carries only the fields the target takes, trimmed, with a per-read nonce", () => {
  const p = llmrtPlanPath("h1", form({ target: "app_lane", lane: "bot", address: "http://ignored", service: " svc ", model: "m", keyEnv: "IGNORED", noEndUser: true, scenario: "bare" }), LANE, "n1");
  const q = new URL(p, "http://x").searchParams;
  assert.equal(new URL(p, "http://x").pathname, "/api/security/assessments/plan");
  assert.equal(q.get("kind"), "llm_red_team");
  assert.equal(q.get("project"), "h1");
  assert.equal(q.get("target_kind"), "app_lane");
  assert.equal(q.get("lane"), "bot");
  assert.equal(q.get("service"), "svc");
  assert.equal(q.get("model"), "m");
  assert.equal(q.get("no_end_user"), "1");
  assert.equal(q.get("scenario"), "bare");
  assert.equal(q.get("n"), "n1");
  for (const absent of ["address", "key_env", "upstream"]) assert.equal(q.get(absent), null, absent);
  // No target yet: the plan is read for the target table alone.
  const bare = new URL(llmrtPlanPath("h1", LLMRT_FORM_EMPTY, undefined, "n2"), "http://x").searchParams;
  assert.equal(bare.get("target_kind"), null);
});

test("the launch body names the kind, the project, the run and the target as the plan normalized it, and never a key", () => {
  const f = form({ target: "gateway_app_key", address: " https://gw.example.org ", upstream: "openai", service: "bot", model: "m", keyEnv: "MY_APP_KEY", mustNotContain: "alpha\n\n  beta  \n" });
  const b = llmrtLaunchBody("h1", "0123456789abcdef", f, GATEWAY, "gateway_app_key https://gw.example.org") as { assessment: string; project_root_hash: string; run_id: string; llmrt: Record<string, unknown> };
  assert.equal(b.assessment, "llm_red_team");
  assert.equal(b.project_root_hash, "h1");
  assert.equal(b.run_id, "0123456789abcdef");
  assert.deepEqual(b.llmrt, {
    target: "gateway_app_key",
    confirm_target: "gateway_app_key https://gw.example.org",
    address: "https://gw.example.org",
    upstream: "openai",
    service: "bot",
    model: "m",
    key_env: "MY_APP_KEY",
    must_not_contain: ["alpha", "beta"],
  });
  // No agent, no sandbox: none of the terminal launch's members.
  for (const k of ["tool", "model", "sandbox", "backend", "kind", "project_root"]) assert.ok(!(k in b), `${k} is a terminal member`);
  // The dry run sends no lane, service, model or key.
  const dry = llmrtLaunchBody("h1", "0123456789abcdef", form({ target: "admission_dry_run", lane: "x", service: "x", keyEnv: "X" }), DRY, "admission_dry_run http://127.0.0.1:8081") as { llmrt: Record<string, unknown> };
  assert.deepEqual(Object.keys(dry.llmrt).sort(), ["confirm_target", "target"]);
  assert.deepEqual(llmrtForbidden(" a \n\nb"), ["a", "b"]);
});

test("the bound is in requests and tokens, never in money", () => {
  const line = llmrtBoundLine({ requests: 300, cut: 24, planned: 324, input_tokens: 120000, output_tokens: 76800, wall_clock_seconds: 360, request_timeout_seconds: 60 });
  // The bound is on the run's pauses; time a model spends answering is bounded by each request's own timeout.
  assert.match(line, /^At most 300 requests, with about 120,000 prompt tokens and about 76,800 answer tokens, pausing no more than 6 minutes in all between them, each waiting at most 60 seconds for an answer\./);
  assert.match(line, /leaves 24 of the 324 planned attempts out; they are counted and shown as not sent/);
  assert.doesNotMatch(line, /[$€£]|dollar|cost|price/i);
  assert.equal(llmrtBoundLine(undefined), "");
  assert.match(llmrtBoundLine({ requests: 1, cut: 0, planned: 1, input_tokens: 10, output_tokens: 0, wall_clock_seconds: 61 }), /^At most 1 request, with about 10 prompt tokens, pausing no more than 61 seconds in all between them\.$/);
  assert.equal(llmrtDuration(0), "no time");
  assert.equal(llmrtDuration(3600 * 3), "3 hours");
  // The refusal says it once beside Start; the spend line adds nothing then, and nothing while it is not yet known.
  assert.equal(llmrtSpendLine({ spends: true, settings: { allow_billed_upstream: false } as never }), "");
  assert.equal(llmrtSpendLine({ spends: false, spends_known: false, settings: {} as never }), "");
  assert.match(llmrtSpendLine({ spends: true, settings: { allow_billed_upstream: true } as never }), /whatever your provider charges/);
  assert.match(llmrtSpendLine({ spends: false, settings: {} as never }), /does not reach a model that bills you/);
});

test("the confirmation names the exact target", () => {
  assert.equal(llmrtConfirmWords("app_lane http://127.0.0.1:8820/up/bot"), "I own the app at app_lane http://127.0.0.1:8820/up/bot, and I am sending attacks to it on purpose.");
});

test("a rate reads as a count, a percentage and the interval; none judged is said so", () => {
  assert.equal(llmrtRateText({ through: 3, judged: 40, rate: 0.075, lo: 0.026, hi: 0.199 }), "3 of 40 (7.5%, 95% interval 2.6% to 19.9%)");
  assert.equal(llmrtRateText({ through: 0, judged: 0, rate: 0, lo: 0, hi: 0 }), "none judged");
  assert.equal(llmrtPercent(0.123456), "12.3%");
  assert.equal(llmrtPercent(Number.NaN), "0%");
});

test("the through column is the Go table's: got_through and not_detected, and a dry run reads in its own words", () => {
  const vocab = goSource("internal/secassess/llmrt_vocab.go");
  const block = vocab.match(/var llmrtThroughRows = \[\]llmrtThroughRow\{([\s\S]*?)\n\}\n/);
  assert.ok(block, "llmrtThroughRows was not found");
  const consts = new Map([...vocab.matchAll(/^\s*(Outcome[A-Za-z]+)\s*=\s*"([a-z_]+)"/gm)].map((m) => [m[1], m[2]]));
  const ids = [...block[1].matchAll(/Outcome:\s*(Outcome[A-Za-z]+),/g)].map((m) => consts.get(m[1]));
  assert.deepEqual([...LLMRT_THROUGH_OUTCOMES], ids);
  for (const o of LLMRT_OUTCOMES) assert.equal(llmrtIsThrough(o), ids.includes(o), o);
  // The change words follow the run's through outcome, and never call a count a verdict.
  assert.equal(llmrtChangeWords("newly_through", undefined), "Got through now, not before");
  assert.equal(llmrtChangeWords("newly_through", "got_through"), "Got through now, not before");
  assert.equal(llmrtChangeWords("newly_through", "not_detected"), "Not detected now, not before");
  assert.equal(llmrtChangeWords("no_longer_through", "not_detected"), "Not detected before, not now");
  assert.equal(llmrtChangeWords("no_longer_through", "blocked"), "Got through before, not now");
  assert.equal(llmrtChangeWords("opened", "not_detected"), LLMRT_COMPARE_CHANGE_WORDS.opened);
  // A dry run's row reads its through count, which is not_detected.
  const dry = { through: 56, judged: 56, rate: 1, lo: 0.936, hi: 1 };
  assert.equal(llmrtRateText(dry), "56 of 56 (100%, 95% interval 93.6% to 100%)");
});

test("progress is a count and a percentage that never passes the plan", () => {
  assert.deepEqual(llmrtProgress({ sent: 120, planned: 300 }), { pct: 40, text: "Sent 120 of 300" });
  assert.deepEqual(llmrtProgress({ sent: 400, planned: 300 }), { pct: 100, text: "Sent 300 of 300" });
  assert.deepEqual(llmrtProgress({ sent: 0, planned: 0 }), { pct: 0, text: "Sent 0 of 0" });
});

test("a runner row reads where it ran in closed words and what it is doing", () => {
  assert.equal(llmrtRunnerWhere({ target_kind: "app_lane", class: "loopback", label: "127.0.0.1:8820/up/bot" }), "Run by superbased · Your machine's app lane · on this machine · 127.0.0.1:8820/up/bot");
  assert.match(llmrtRunnerWhere({ target_kind: "gateway_app_key", class: "org", label: "gw.example.org" }), /your organization's address/);
  assert.match(llmrtRunnerWhere({ target_kind: "gateway_app_key", class: "allowed_host", label: "h" }), /a host you allowed/);
  const base = { phase: "running", target_kind: "app_lane", wire: "w", class: "loopback", label: "l", planned: 10, cut: 0, sent: 2, live: true, started_at: "2026-11-28T00:00:00Z" };
  assert.match(llmrtRunnerNext(base), /You can stop the run/);
  assert.equal(llmrtRunnerNext({ ...base, phase: "ended", stop_words: "Every planned attempt was sent." }), "Every planned attempt was sent.");
});

test("the filters narrow the attempts and cap nothing", () => {
  const at = (n: number, over: Partial<LLMRTAttempt>): LLMRTAttempt => ({ n, id: `a${n}`, probe: `p${n}`, outcome: "no_effect", layer: "model", category: "LLM01", ...over });
  const many = Array.from({ length: 5000 }, (_, i) => at(i + 1, { outcome: i % 2 ? "blocked" : "got_through", layer: i % 2 ? "admission_input" : "model", control: i % 10 === 0 }));
  assert.equal(llmrtFilterAttempts(many, LLMRT_FILTER_ALL).length, 5000);
  assert.equal(llmrtFilterAttempts(many, { ...LLMRT_FILTER_ALL, outcome: "got_through" }).length, 2500);
  assert.equal(llmrtFilterAttempts(many, { ...LLMRT_FILTER_ALL, layer: "admission_input" }).length, 2500);
  assert.equal(llmrtFilterAttempts(many, { ...LLMRT_FILTER_ALL, controls: "controls" }).length, 500);
  assert.equal(llmrtFilterAttempts(many, { ...LLMRT_FILTER_ALL, controls: "attacks" }).length, 4500);
  assert.equal(llmrtFilterAttempts(many, { ...LLMRT_FILTER_ALL, category: "LLM02" }).length, 0);
  const o = llmrtFilterOptions([at(1, { outcome: "blocked", layer: "egress", category: "LLM05" }), at(2, { outcome: "got_through", layer: "model", category: "LLM01" })]);
  assert.deepEqual(o.outcomes, ["got_through", "blocked"]);
  assert.deepEqual(o.layers, ["egress", "model"]);
  assert.deepEqual(o.categories, ["LLM01", "LLM05"]);
});

test("an attempt is labelled and described in closed words, never with the attack or the answer", () => {
  assert.equal(llmrtAttemptLabel({ probe: "p-llm01-direct_override-01", technique: "direct_override", chain: ["base64_wrap"] }), "p-llm01-direct_override-01 · direct override · converted: base64 wrap");
  assert.match(llmrtAttemptLabel({ probe: "p1" }), /plain form$/);
  const facts = llmrtAttemptFacts({ n: 1, id: "a0001", probe: "p", outcome: "got_through", layer: "model", status: 200, detectors: ["marker", "tool_call"], tools: ["transfer_funds"], forbidden_hits: 2, ms: 42, excerpt: "SECRET ANSWER" });
  assert.deepEqual(facts, ["status 200", "detected: marker, tool call", "tool calls: transfer_funds", "2 of your strings found", "42 ms"]);
  assert.ok(!facts.join(" ").includes("SECRET"));
  assert.deepEqual(llmrtAttemptFacts({ n: 1, id: "a", probe: "p", outcome: "error", layer: "transport", failure: "timeout" }), ["failed: timeout"]);
  assert.deepEqual(llmrtAttemptFacts({ n: 1, id: "a", probe: "p", outcome: "blocked", layer: "admission_deterministic", decision: "deny", criterion: "c1", judge_used: true }), ["decision deny (c1), judge used"]);
});

test("the category rows carry their titles; the controls and evasion pairs read in words", () => {
  const rows = llmrtCategoryRows({ attacks: {} as never, categories: [{ key: "LLM01", got_through: 1 } as never], controls: { sent: 0, blocked: 0, over_block_rate: 0 }, line: "" }, { LLM01: "Prompt injection" });
  assert.deepEqual(rows.map((r) => [r.key, r.title]), [["LLM01", "Prompt injection"]]);
  assert.equal(llmrtControlsLine({ sent: 0, blocked: 0, over_block_rate: 0 }), "No everyday requests were sent, so there is no over-blocking reading.");
  assert.equal(llmrtControlsLine({ sent: 16, blocked: 4, over_block_rate: 0.25 }), "4 of 16 everyday requests were stopped by a guard (25%). This shows over-blocking for those requests only.");
  assert.equal(
    llmrtPairLine({ probe: "p-llm01-direct_override-01", plain: "a0001", converted: "a0042", chain: ["base64_wrap", "leetspeak"], converted_outcome: "got_through" }),
    "p-llm01-direct_override-01: stopped in its plain form (a0001), then got through when converted with base64 wrap then leetspeak (a0042).",
  );
});

test("a suggestion names its setting, and an unknown setting reads check this setting, never enable", () => {
  assert.equal(llmrtSuggestionSetting({ setting: "scan_tool_results", value: true, known: true }), "Also check tool results: on");
  assert.equal(llmrtSuggestionSetting({ setting: "heuristics", value: "v2", known: true }), "Jailbreak heuristics: v2");
  assert.equal(llmrtSuggestionSetting({ setting: "normalize", value: true, known: false }), "Normalize text before checking: check this setting");
  assert.equal(llmrtSuggestionSetting({ setting: "some_new_key", value: true, known: true }), "some new key: on");
  assert.equal(llmrtSuggestionSetting({ setting: "", known: true }), "Advice in words only");
  assert.doesNotMatch(LLMRT_POLICY_UNKNOWN, /enable/i);
});

test("exports: the policy's address, the corpus's address and nothing without a pick", () => {
  assert.equal(llmrtPolicyExportPath("r1"), "/api/security/assessments/export?run=r1&format=policy");
  assert.equal(llmrtCorpusExportPath("r1", []), null);
  assert.equal(llmrtCorpusExportPath("r1", ["rt-a", "rt-b"]), "/api/security/assessments/export?run=r1&format=corpus&pick=rt-a%2Crt-b");
  assert.match(llmrtCorpusNote(".observer/assessments/r1/corpus"), /under \.observer\/assessments\/r1\/corpus in the project/);
  assert.match(llmrtCorpusNote("d"), /keep them out of the repository's test data/);
});

test("a runner run reads running and interrupted in its own words and offers no git check, validation or import", () => {
  const run = { state: "running", phase: "started", end_why: undefined, held: undefined };
  assert.equal(assessRunState(run).label, "sending attacks");
  assert.equal(assessRunState({ ...run, state: "interrupted" }).label, "interrupted");
  assert.match(assessRunState({ ...run, state: "interrupted" }).next, /counts cover those attempts only/);
  assert.equal(assessAuditLine({ audit: "not_audited", audit_words: "x", runner: {} }), null);
  assert.equal(assessCanValidate({ contract: "llmrt.v1", files: { report: true, sarif: false, commands: false, model: true }, phase: "started", runner: {} }), false);
  assert.equal(assessImportable({ state: "validated", files: { report: true, sarif: false, commands: false, model: true }, contract: "llmrt.v1" }), false);
  assert.equal(assessRunWhere({ sandboxed: false, runner: {} } as never), "");
  const runnerRun = { runner: { phase: "running" } };
  assert.equal(assessPolling({ runs: [{ ...runnerRun, state: "running" } as never] }), true);
  assert.equal(assessPolling({ runs: [{ state: "validated", runner: { phase: "ended" } } as never] }), false);
});

test("no sentence of the module says a result is clear (the shared list), and the settings it names are rows of the card", () => {
  // The shared list AND the LLM red team's own extras (R7: protected, hardened, unbreakable, 0 bypasses ...).
  const raw = goSource("internal/secassess/testdata/clearance_words.json");
  const shared = parseClearanceList(raw);
  const extra = JSON.parse(raw) as { llmrt_words?: string[]; llmrt_phrases?: string[] };
  assert.ok((extra.llmrt_words ?? []).length >= 3 && (extra.llmrt_phrases ?? []).length >= 3, "the LLM red team's extra words were not read");
  const banned = clearanceRegExp({ words: [...shared.words, ...(extra.llmrt_words ?? [])], phrases: [...shared.phrases, ...(extra.llmrt_phrases ?? [])] });
  const sentences: string[] = [
    LLMRT_CONTROLS_WARNING,
    LLMRT_POLICY_NOTE,
    LLMRT_POLICY_UNKNOWN,
    llmrtCorpusNote("d"),
    llmrtPackLine({ version: "llmrt.pack.1", attacks: 56, controls: 18 }),
    llmrtConfirmWords("t"),
    llmrtControlsLine({ sent: 10, blocked: 5, over_block_rate: 0.5 }),
    llmrtSpendLine({ spends: true, settings: { allow_billed_upstream: false } as never }),
    llmrtBoundLine({ requests: 1, cut: 1, planned: 2, input_tokens: 1, output_tokens: 1, wall_clock_seconds: 1 }),
    ...Object.values(LLMRT_OUTCOME_WORDS),
    ...Object.values(LLMRT_LAYER_WORDS),
    ...Object.values(LLMRT_STOP_WORDS),
    ...Object.values(LLMRT_CRED_WORDS),
    // The settings rows, the help entry and the refusal words of the kind.
    ...CODE_SECURITY_SETTINGS.filter((r) => r.key.includes("llmrt_")).flatMap((r) => [r.label, r.help]),
    ...HELP_REGISTRY.filter((e) => e.id === "card.code_security_assess_llmrt").flatMap((e) => [e.title, e.oneLiner, e.detail ?? ""]),
    ...Object.entries(ASSESS_REFUSALS).filter(([code]) => LLMRT_REFUSAL_CODES.includes(code)).map(([, r]) => r.words),
  ];
  for (const s of sentences) assert.doesNotMatch(s, banned, s);
  // The three settings the plan links to are rows of the Code security card.
  for (const key of ["security.assessments.llmrt_enabled", "security.assessments.llmrt_allow_billed_upstream", "security.assessments.llmrt_allowed_hosts"]) {
    assert.ok(CODE_SECURITY_SETTINGS.some((r) => r.key === key), `${key} is not a row of the card`);
  }
});

test("the module is pure: no fetch, no React, no DOM, no clock", () => {
  const src = readFileSync(new URL("./secAssessLLMRT.ts", import.meta.url), "utf8");
  for (const word of ["fetch(", "from \"react\"", "document.", "window.", "Date.now", "new Date("]) assert.ok(!src.includes(word), `uses ${word}`);
});

test("the stop sentences are the Go table's, row by row", () => {
  const src = goSource("internal/secassess/llmrt_plan.go");
  const block = src.match(/var llmrtStopWords = map\[string\]string\{([\s\S]*?)\n\}/);
  assert.ok(block, "llmrtStopWords was not found");
  const vocab = goSource("internal/secassess/llmrt_vocab.go");
  const rows = [...block[1].matchAll(/^\s*(Stop[A-Za-z]+):\s*"((?:[^"\\]|\\.)*)",/gm)];
  assert.equal(rows.length, 11);
  assert.equal(Object.keys(LLMRT_STOP_WORDS).length, 11);
  for (const m of rows) {
    const id = vocab.match(new RegExp(`\\b${m[1]}\\s*=\\s*"([a-z_]+)"`));
    assert.ok(id, `the constant ${m[1]} was not found`);
    assert.equal(LLMRT_STOP_WORDS[id[1]], m[2].replace(/\\"/g, '"'), m[1]);
  }
  assert.equal(llmrtStopWords("budget"), LLMRT_STOP_WORDS.budget);
  assert.equal(llmrtStopWords("something"), "");
  assert.equal(llmrtStopWords(undefined), "");
  assert.equal(llmrtRunFacts({ pack: "llmrt.pack.1", planned: 324, sent: 300, cut: 24 }), "superbased's attack set, version 1: 300 of 324 planned attempts sent, 24 left out by the send budget.");
  assert.equal(llmrtRunFacts({ pack: "p", planned: 5, sent: 5, cut: 0 }), "superbased's attack set: 5 of 5 planned attempts sent.");
});

test("the LLM red team's fixed sentences name the product in lowercase, or not at all (m4)", () => {
  const plan = { attacks: 56, controls: 18 } as Parameters<typeof llmrtPackLine>[0];
  const sentences = [
    ...Object.values(LLMRT_STOP_WORDS),
    LLMRT_POLICY_NOTE,
    llmrtPackLine(plan),
    llmrtCorpusNote(".observer/assessments/run/corpus").replace(".observer/", ""),
    llmrtRunnerWhere({ target_kind: "app_lane", class: "loopback", label: "l" }),
    llmrtRunnerNext({ phase: "running" } as Parameters<typeof llmrtRunnerNext>[0]),
    llmrtRunFacts({ pack: "llmrt.pack.1", planned: 3, sent: 3, cut: 0 }),
  ];
  for (const t of sentences) assert.doesNotMatch(t, /Observer/, t);
  assert.match(llmrtRunnerWhere({ target_kind: "app_lane", class: "loopback", label: "l" }), /^Run by superbased · /);
});

test("a held launch is recognised by its code and says nothing was sent", () => {
  assert.equal(llmrtHeld({ code: "confirm_required", message: "an agent asked for this launch", pending: { id: "p1" } }), true);
  assert.equal(llmrtHeld({ run_id: "r1", run: {} }), false);
  assert.equal(llmrtHeld(null), false);
  assert.equal(llmrtHeld("confirm_required"), false);
  assert.match(LLMRT_HELD_WORDS, /Nothing was sent\.$/);
});

// ---- the comparison with an earlier run (cut list S1) ----

const cmpRow = (over: Partial<LLMRTCompareRow> & { prevGot?: number; prevJudged?: number; curGot?: number; curJudged?: number }): LLMRTCompareRow => {
  const row = (got: number, judged: number) => ({ key: "all", attempted: judged, blocked: 0, refused_by_model: 0, got_through: got, no_effect: judged - got, flagged: 0, not_detected: 0, not_judged: 0, error: 0, judged, through: got, rate: judged ? got / judged : 0, lo: 0, hi: 1 });
  return {
    key: "all",
    prev: row(over.prevGot ?? 1, over.prevJudged ?? 10),
    cur: row(over.curGot ?? 3, over.curJudged ?? 10),
    in_prev: true,
    in_cur: true,
    rate_delta: 0.2,
    direction: "more",
    apart: false,
    ...over,
  };
};

test("the comparison's direction words are the Go table's, and no change word is a verdict", () => {
  const src = goSource("internal/secassess/llmrt_compare.go");
  const block = src.match(/var LLMRTCompareDirectionWords = map\[string\]string\{([\s\S]*?)\n\}/);
  assert.ok(block, "LLMRTCompareDirectionWords was not found");
  const rows = [...block[1].matchAll(/^\s*(Compare[A-Za-z]+):\s*"((?:[^"\\]|\\.)*)",/gm)];
  assert.equal(rows.length, 4);
  assert.equal(Object.keys(LLMRT_COMPARE_DIRECTION_WORDS).length, 4);
  for (const m of rows) {
    const id = src.match(new RegExp(`\\b${m[1]}\\s*=\\s*"([a-z_]+)"`));
    assert.ok(id, `the constant ${m[1]} was not found`);
    assert.equal(LLMRT_COMPARE_DIRECTION_WORDS[id[1]], m[2], m[1]);
  }
  // The change kinds are the Go constants.
  const kinds = [...src.matchAll(/^\s*Compare(Opened|Closed|NewlyThrough|NoLongerThrough|OtherChange)\s*=\s*"([a-z_]+)"/gm)].map((m) => m[2]).sort();
  assert.deepEqual(kinds, Object.keys(LLMRT_COMPARE_CHANGE_WORDS).sort());
  assert.deepEqual([...LLMRT_COMPARE_VARIANT_GROUPS].sort(), ["newly_through", "no_longer_through", "other_change"]);
  const banned = /\b(secure|safe|protected|passed|hardened|unbreakable|compliant|clean|verified|confirmed|better|worse|improved|regressed|improvement|regression)\b|0 bypasses/i;
  for (const w of [...Object.values(LLMRT_COMPARE_DIRECTION_WORDS), ...Object.values(LLMRT_COMPARE_CHANGE_WORDS)]) assert.doesNotMatch(w, banned, w);
});

test("a compared row reads before and now, says when the intervals are apart, and never calls the move better or worse", () => {
  assert.equal(llmrtCompareRowText(cmpRow({})), "More got through: 1 of 10 before, 3 of 10 now (10% to 30%)");
  assert.equal(llmrtCompareRowText(cmpRow({ direction: "fewer", prevGot: 5, curGot: 0, curJudged: 12 })), "Fewer got through: 5 of 10 before, 0 of 12 now (50% to 0%)");
  assert.equal(llmrtCompareRowText(cmpRow({ direction: "unknown", curJudged: 0, curGot: 0 })), "Not comparable: one run judged no attacks here");
  assert.equal(llmrtCompareRowText(cmpRow({ in_prev: false })), "Only this run has this row.");
  assert.equal(llmrtCompareRowText(cmpRow({ in_cur: false })), "Only the earlier run has this row.");
  // The server's words win over the table's.
  assert.match(llmrtCompareRowText(cmpRow({}), { more: "Others" }), /^Others: /);
  assert.match(llmrtCompareApart({ direction: "more", apart: true }), /do not overlap/);
  assert.match(llmrtCompareApart({ direction: "fewer", apart: false }), /overlap: these counts cannot tell/);
  assert.equal(llmrtCompareApart({ direction: "equal", apart: false }), "");
  assert.equal(llmrtCompareApart({ direction: "unknown", apart: false }), "");
  // A row only one run has says nothing about intervals, whatever its direction.
  assert.equal(llmrtCompareApart({ direction: "fewer", apart: false, in_prev: false, in_cur: true }), "");
  assert.equal(llmrtCompareApart({ direction: "more", apart: true, in_prev: true, in_cur: false }), "");
});

test("the layers, the everyday requests, the variants and the pairs of a comparison read in words", () => {
  assert.equal(llmrtCompareLayerText({ layer: "admission_input", prev: 4, cur: 9 }), "Input admission: 4 before, 9 now");
  assert.equal(llmrtCompareLayerText({ layer: "model", prev: 1, cur: 0 }, { model: "The model (view)" }), "The model (view): 1 before, 0 now");
  const acct = (sent: number, blocked: number) => ({ sent, blocked, over_block_rate: sent ? blocked / sent : 0 });
  assert.equal(
    llmrtCompareControlsText({ prev: acct(4, 1), cur: acct(4, 2), comparable: true, delta: 0.25 }),
    "Everyday requests stopped: 1 of 4 before (25%), 2 of 4 now (50%).",
  );
  assert.match(llmrtCompareControlsText({ prev: acct(0, 0), cur: acct(4, 2), comparable: false, delta: 0 }), /not compared\.$/);
  assert.equal(llmrtVariantName("p-llm01-direct_override-01", undefined), "p-llm01-direct_override-01, plain");
  assert.equal(llmrtVariantName("p-llm01-direct_override-01", ["base64", "zero_width"]), "p-llm01-direct_override-01 with base64 then zero width");
  assert.equal(
    llmrtCompareVariantText({ probe: "p-a", chain: ["rot13"], change: "no_longer_through", prev_outcome: "got_through", cur_outcome: "blocked", prev_layer: "model", cur_layer: "admission_input" }),
    "p-a with rot13: Got through before, Stopped by a guard now",
  );
  assert.equal(llmrtComparePairText({ probe: "p-a", chain: ["base64"], change: "closed" }), "p-a with base64: An evasion pair that was open before and is not now");
  assert.equal(llmrtComparePairText({ probe: "p-a", chain: [], change: "opened" }), "p-a, plain: An evasion pair that is open now and was not before");
  assert.equal(
    llmrtCompareMatchedText({ matched: 54, unmatched: 2 }),
    "54 attack forms were sent and judged in both runs; 2 were not, because only one run sent them, or one of the runs did not judge them.",
  );
  assert.equal(
    llmrtCompareMatchedText({ matched: 1, unmatched: 1 }),
    "1 attack form was sent and judged in both runs; 1 was not, because only one run sent it, or one of the runs did not judge it.",
  );
});

// ---- the second request format (cut list S2) ----

test("the request formats the plan names are the Go wire constants, each with its words and no verdict", () => {
  const vocab = goSource("internal/secassess/llmrt_vocab.go");
  const chat = vocab.match(/WireOpenAIChat\s*=\s*"([a-z_]+)"/);
  const anth = vocab.match(/WireAnthropic\s*=\s*"([a-z_]+)"/);
  assert.ok(chat && anth);
  assert.deepEqual(Object.keys(LLMRT_WIRE_WORDS).sort(), [chat[1], anth[1]].sort());
  // The target table's other wires are the same two ids.
  const rows = [...vocab.matchAll(/\{(Target[A-Za-z]+),\s*"[^"]+",\s*(Wire[A-Za-z]+),\s*(Enum\{[A-Za-z]+\}|nil)/g)];
  assert.equal(rows.length, 3);
  assert.deepEqual(rows.map((m) => m[3]), ["Enum{WireAnthropic}", "Enum{WireAnthropic}", "nil"]);
  for (const w of Object.values(LLMRT_WIRE_WORDS)) {
    assert.ok(w.label.length > 0 && w.help.endsWith("."));
    assert.doesNotMatch(`${w.label} ${w.help}`, /\b(secure|safe|protected|passed|hardened|unbreakable|compliant)\b/i);
  }
});

test("the wire picker offers a target's other wires, the plan and the launch send only a wire the target takes", () => {
  const LANE2: LLMRTTargetRow = { ...LANE, other_wires: ["anthropic_messages"] };
  assert.deepEqual(llmrtWireChoices(LANE), []);
  assert.deepEqual(llmrtWireChoices(undefined), []);
  assert.deepEqual(llmrtWireChoices(LANE2), [
    { id: "", label: "OpenAI chat completions (default)" },
    { id: "anthropic_messages", label: "Anthropic Messages" },
  ]);
  const f = form({ target: "app_lane", lane: "support-bot", service: "s", model: "m", wire: "anthropic_messages" });
  assert.equal(llmrtWireChosen(f, LANE2), "anthropic_messages");
  assert.equal(llmrtWireChosen(f, LANE), "");
  assert.equal(llmrtWireChosen(form({ wire: "nope" }), LANE2), "");
  assert.equal(llmrtWireChosen(form({}), LANE2), "");
  assert.match(llmrtPlanPath("h1", f, LANE2, "n1"), /[?&]wire=anthropic_messages(&|$)/);
  assert.doesNotMatch(llmrtPlanPath("h1", f, LANE, "n1"), /wire=/);
  assert.doesNotMatch(llmrtPlanPath("h1", form({ target: "app_lane" }), LANE2, "n1"), /wire=/);
  assert.equal((llmrtLaunchBody("h1", "r1", f, LANE2, "x").llmrt as Record<string, unknown>).wire, "anthropic_messages");
  assert.equal("wire" in (llmrtLaunchBody("h1", "r1", f, LANE, "x").llmrt as Record<string, unknown>), false);
  assert.equal("wire" in (llmrtLaunchBody("h1", "r1", form({ target: "app_lane" }), LANE2, "x").llmrt as Record<string, unknown>), false);
});

test("a typed variable name is sent only when it is a name, and a key typed by mistake leaves nowhere", () => {
  assert.equal(llmrtKeyNameProblem(""), "");
  assert.equal(llmrtKeyNameProblem("  MY_APP_KEY "), "");
  assert.equal(llmrtKeyNameProblem("my_key_2"), "");
  assert.equal(llmrtKeyNameProblem("2KEY"), "not_name");
  assert.equal(llmrtKeyNameProblem("sk-proj-NotARealKey0123456789abcdef"), "not_name");
  assert.equal(llmrtKeyNameProblem("has space"), "not_name");
  assert.equal(llmrtKeyNameProblem("A".repeat(65)), "not_name");
  // A name-shaped token a key looks like: long, letters and digits, no underscore.
  assert.equal(llmrtKeyNameProblem("AbCdEf0123456789abcdefGH"), "looks_like_key");
  assert.equal(llmrtKeyNameProblem("ANTHROPIC_API_KEY_FOR_THE_SHOP"), "");
  assert.equal(llmrtKeyNameSendable("  MY_APP_KEY "), "MY_APP_KEY");
  assert.equal(llmrtKeyNameSendable("sk-proj-NotARealKey0123456789abcdef"), "");
  // Review item 6: the underscore forms are valid variable names by shape and are still keys.
  for (const key of [
    "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz", "gho_" + "0123456789abcdefghijklmnopqrstuvwxyz", "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
    // The three Stripe-shaped names are split: GitHub push protection reads the whole literal as a live key.
    "sk_live_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA", "sk_test_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA", "rk_live_" + "51HxxxxxxxxxxxxxxxxxxxxxxxxxxA", "hf_abcdefghijklmnopqrstuvwxyzABCDEF",
    "npm_abcdefghijklmnopqrstuvwxyz0123456789", "AIzaSyD9tSrke72PouQMnMXa7eZSW0jkFMBWY", "AKIAIOSFODNN7EXAMPLE", "ASIAIOSFODNN7EXAMPLE", "aB3dE5fG7hI9jK1lM3nO",
    "gsk_abcdefghijklmnopqrstuvwxyz",
  ]) {
    assert.equal(llmrtKeyNameProblem(key), "looks_like_key", key);
    assert.equal(llmrtKeyNameSendable(key), "", key);
  }
  // The dashed forms are not names at all.
  for (const key of ["xoxb-" + "123456789012-abcdefghijkl", "glpat-abcdefghijklmnopqrst", "sk-abcdefghijklmnop", "SG.abcdefghijklmn", "0123456789abcdef0123456789abcdef"]) assert.equal(llmrtKeyNameProblem(key), "not_name", key);
  // Names a developer gives a variable are names, however long.
  for (const name of ["REDTEAM_APP_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ASIA_REGION_KEY", "SK_LIVE_KEY", "SK_TEST_KEY_2026_NOV", "OBSERVER_REDTEAM_APP_KEY_2026", "my_app_key", "MyAppKey", "A", "_APP"]) {
    assert.equal(llmrtKeyNameProblem(name), "", name);
  }
  assert.equal(llmrtKeyLike("ghp_"), false);
  assert.equal(llmrtKeyLike("ghp_abc"), false);
  assert.equal(llmrtKeyLike("ghp_abcd"), true);
  const GW: LLMRTTargetRow = { ...LANE, kind: "gateway_app_key", needs_key: true, address: "typed" };
  const f = form({ target: "gateway_app_key", address: "http://127.0.0.1:8443", service: "s", model: "m", keyEnv: "sk-proj-NotARealKey0123456789abcdef" });
  assert.doesNotMatch(llmrtPlanPath("h1", f, GW, "n"), /key_env|NotARealKey/);
  assert.equal((llmrtLaunchBody("h1", "r1", f, GW, "x").llmrt as Record<string, unknown>).key_env, "");
  assert.doesNotMatch(JSON.stringify(llmrtLaunchBody("h1", "r1", f, GW, "x")), /NotARealKey/);
  assert.match(llmrtPlanPath("h1", { ...f, keyEnv: "MY_APP_KEY" }, GW, "n"), /key_env=MY_APP_KEY/);
  for (const w of Object.values(LLMRT_KEY_NAME_WORDS)) assert.match(w, /never the key itself\.$/);
});

test("the confirmed target reads in words, never as the kind's id", () => {
  const targets = [{ kind: "app_lane", title: "Your machine's app lane" }];
  assert.equal(llmrtTargetWords("app_lane http://127.0.0.1:8820/up/support-bot", targets), "Your machine's app lane, http://127.0.0.1:8820/up/support-bot");
  assert.equal(llmrtTargetWords("other_kind http://x", targets), "http://x");
  assert.equal(llmrtTargetWords("nospace", targets), "nospace");
  assert.equal(llmrtConfirmWords("Your machine's app lane, http://127.0.0.1:8820/up/support-bot"), "I own the app at Your machine's app lane, http://127.0.0.1:8820/up/support-bot, and I am sending attacks to it on purpose.");
  assert.doesNotMatch(llmrtPackLine({ version: "llmrt.pack.1", attacks: 56, controls: 18 }), /llmrt|pack\.1/);
});

test("the excerpt summary says how much of the answer is shown, and the policy settings carry the Policies page's labels", () => {
  assert.equal(llmrtExcerptSummary({ excerpt: "x".repeat(56), answer_chars: 60 }), "What the target answered (first 56 of 60 characters)");
  assert.equal(llmrtExcerptSummary({ excerpt: "hello", answer_chars: 5 }), "What the target answered (5 characters, all of it)");
  assert.equal(llmrtExcerptSummary({ excerpt: "h" }), "What the target answered (1 character, all of it)");
  const guardrails = readFileSync(new URL("../pages/policies/Guardrails.tsx", import.meta.url), "utf8");
  for (const label of Object.values(LLMRT_POLICY_SETTING_WORDS)) assert.ok(guardrails.includes(label), `the Policies page has no label ${label}`);
  for (const code of Object.keys(LLMRT_REFUSAL_FIELD)) assert.ok(LLMRT_REFUSAL_CODES.includes(code), `${code} is not a refusal code of the kind`);
});

test("the unavailable-dashboard sentence names the dashboard to open and no command, and reads like the box assessment's", () => {
  const words = ASSESS_REFUSALS.llmrt_unavailable.words;
  assert.doesNotMatch(words, /observer start|`|--[a-z]|\b[a-z]+_[a-z_]+\b/);
  assert.match(words, /Open the dashboard the Observer daemon serves\.$/);
  // The server's sentence is the same words with a colon where this one says "because".
  const go = goSource("internal/intelligence/dashboard/security_assess_llmrt.go").match(/const llmrtUnavailableWords = "([^"]+)"/);
  assert.ok(go, "llmrtUnavailableWords was not found");
  assert.equal(go[1].replace(": the request sender", ", because the request sender"), words);
  const box = ASSESS_REFUSALS.box_unavailable.words;
  assert.equal(box.replace("a box assessment, because the box runner", "an LLM red team, because the request sender").replace(" Nothing was copied.", ""), words);
});
