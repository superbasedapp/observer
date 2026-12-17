import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import { HONEST_LIMITS } from "./secAssessModel.ts";
import type { AssessKind } from "./secAssess.ts";
import {
  ASSESS_BLOCKED_PREFIX,
  ASSESS_BRIEF_MAX,
  ASSESS_CARD_INTRO,
  ASSESS_KIND_BRIEF,
  ASSESS_NO_PROJECT,
  ASSESS_PROJECTS_LOADING,
  ASSESS_NO_TERMINAL,
  BOX_BOUNDARY,
  BOX_HOW,
  LLMRT_BOUNDARY,
  LLMRT_HOW,
  assessBlockLiftable,
  assessDisabledFix,
  assessFirstSentence,
  assessKindBrief,
  assessKindMore,
  assessStartReasons,
  type AssessStartInput,
} from "./secAssessCard.ts";

const kind = (over: Partial<AssessKind> = {}): AssessKind => ({
  id: "threat_model",
  title: "Threat model",
  summary: "A STRIDE-style threat model of this project: assets, trust boundaries, data flows, threats and mitigations, plus findings for concrete weaknesses.",
  mode: "Read-only",
  launchable: true,
  sandbox: "optional",
  target: "none",
  files: [],
  ...over,
});

const input = (over: Partial<AssessStartInput> = {}, k: Partial<AssessKind> = {}): AssessStartInput => ({ kind: kind(k), launch: true, hasProject: true, managed: false, ...over });

// ---- may Start be pressed ----

const START_ROWS: { name: string; i: AssessStartInput; codes: string[] }[] = [
  { name: "a kind nothing stops is on offer", i: input(), codes: [] },
  { name: "no terminal in this dashboard stops an agent kind", i: input({ launch: false }), codes: ["terminal"] },
  { name: "no terminal does not stop a kind Observer runs itself", i: input({ launch: false }, { runner: true }), codes: [] },
  { name: "no terminal does not stop the box assessment", i: input({ launch: false }, { box: true }), codes: [] },
  { name: "no project with a folder stops every kind", i: input({ hasProject: false }), codes: ["project"] },
  { name: "while the project list is still being read no project is claimed: the row says it is reading", i: input({ hasProject: false, projectsLoading: true }), codes: ["loading"] },
  { name: "while the project list is being read an agent kind says that and that it needs a terminal, in the order of the rules", i: input({ launch: false, hasProject: false, projectsLoading: true }), codes: ["terminal", "loading"] },
  { name: "a project already known is a fact whatever the read is doing", i: input({ hasProject: true, projectsLoading: true }), codes: [] },
  { name: "a list that came back empty is no project", i: input({ hasProject: false, projectsLoading: false }), codes: ["project"] },
  { name: "reading the list stops an Observer-run kind too", i: input({ hasProject: false, projectsLoading: true }, { runner: true }), codes: ["loading"] },
  { name: "no project and no terminal say both, in the order of the rules", i: input({ launch: false, hasProject: false }), codes: ["terminal", "project"] },
  {
    name: "a block on this machine stops the kind (the pen test with no confining sandbox)",
    i: input({}, { id: "pentest_local", blocked: "No sandbox that confines the network is available.", blocked_code: "sandbox_unavailable", relaxable: true }),
    codes: ["blocked"],
  },
  {
    name: "the network tier on a managed machine is final: its sandbox network is the organization's setting",
    i: input({ managed: true }, { blocked: "The sandbox network is set to internet, which is not confined enough.", blocked_code: "tier_not_confined", relaxable: true }),
    codes: ["blocked"],
  },
  {
    name: "the network tier on a machine that decides for itself is one the plan can lift: Start stays on",
    i: input({}, { blocked: "The sandbox network is set to internet, which is not confined enough.", blocked_code: "tier_not_confined", relaxable: true }),
    codes: [],
  },
  {
    name: "the network tier of a kind with nothing to lift is final",
    i: input({}, { blocked: "The sandbox network is set to internet, which is not confined enough.", blocked_code: "tier_not_confined" }),
    codes: ["blocked"],
  },
  { name: "an Observer-run kind that is off is stopped", i: input({}, { runner: true, disabled: 'The LLM red team is off. Turn on "X" in Settings to plan a run.' }), codes: ["disabled"] },
  { name: "the box assessment that is off is stopped", i: input({}, { box: true, disabled: "The box assessment is off.", disabled_code: "box_off" }), codes: ["disabled"] },
  { name: "off and no project say both, the switch first", i: input({ hasProject: false }, { box: true, disabled: "The box assessment is off.", disabled_code: "box_off" }), codes: ["disabled", "project"] },
  { name: "a kind with no launch has no Start and no reason", i: input({ launch: false, hasProject: false }, { launchable: false, mode: "Not agent-shaped" }), codes: [] },
];

for (const row of START_ROWS) {
  test(`Start gate: ${row.name}`, () => {
    assert.deepEqual(assessStartReasons(row.i).map((r) => r.code), row.codes);
  });
}

test("Start gate: each reason is in words, the server's sentence as the server wrote it", () => {
  const blocked = "No sandbox that confines the network is available.";
  const r = assessStartReasons(input({ launch: false, hasProject: false }, { blocked, blocked_code: "sandbox_unavailable", runner: false }));
  assert.deepEqual(
    r.map((x) => x.text),
    [`${ASSESS_BLOCKED_PREFIX}${blocked}`, ASSESS_NO_TERMINAL, ASSESS_NO_PROJECT],
  );
  assert.deepEqual(assessStartReasons(input({ hasProject: false, projectsLoading: true })).map((x) => x.text), [ASSESS_PROJECTS_LOADING]);
  assert.ok(!ASSESS_PROJECTS_LOADING.includes("No project"), "the loading line claims nothing about there being no project");
  const off = 'The LLM red team is off. Turn on "LLM red team of your own AI app" in Settings > Guard to plan a run.';
  assert.deepEqual(assessStartReasons(input({}, { runner: true, disabled: off })).map((x) => x.text), [off]);
  for (const x of r) assert.ok(x.text.trim() !== "", x.code);
});

test("a block is liftable only for the network tier, on a kind with rows to lift, on a machine that decides for itself", () => {
  const k = { blocked: "x", blocked_code: "tier_not_confined", relaxable: true };
  assert.equal(assessBlockLiftable(input({}, k)), true);
  assert.equal(assessBlockLiftable(input({ managed: true }, k)), false);
  assert.equal(assessBlockLiftable(input({}, { ...k, relaxable: false })), false);
  assert.equal(assessBlockLiftable(input({}, { ...k, blocked_code: "sandbox_unavailable" })), false);
  assert.equal(assessBlockLiftable(input({}, { relaxable: true })), false);
});

// ---- where an off reason is fixed ----

test("an off reason is linked to the place that fixes it", () => {
  assert.deepEqual(assessDisabledFix({ box: true, disabled: "off", disabled_code: "box_off" }), { kind: "setting", key: "security.assessments.box_enabled" });
  assert.deepEqual(assessDisabledFix({ box: true, disabled: "iso", disabled_code: "box_iso_below_min" }), { kind: "setting", key: "security.assessments.box_min_isolation" });
  assert.deepEqual(assessDisabledFix({ box: true, disabled: "x", disabled_code: "box_no_sandbox" }), { kind: "sandboxes" });
  // A code with no place of its own, and a daemon with no runner, get no link.
  assert.equal(assessDisabledFix({ box: true, disabled: "x", disabled_code: "box_unavailable" }), null);
  assert.equal(assessDisabledFix({ box: true, disabled: "x" }), null);
  assert.equal(assessDisabledFix({ box: true }), null);
  // The LLM red team has no code: its sentence names the switch by the label the Settings row shows.
  assert.deepEqual(
    assessDisabledFix({ runner: true, disabled: 'The LLM red team is off. Turn on "LLM red team of your own AI app" in Settings > Guard to plan a run.' }),
    { kind: "setting", key: "security.assessments.llmrt_enabled" },
  );
  assert.equal(assessDisabledFix({ runner: true, disabled: "This dashboard has no sender for the LLM red team." }), null);
  assert.equal(assessDisabledFix({ runner: false, disabled: 'Turn on "LLM red team of your own AI app"' }), null);
});

// ---- the short line and what is behind More ----

test("each kind has one short line, the server's long text is not its line, and an unknown kind falls back to its first sentence", () => {
  for (const [id, line] of Object.entries(ASSESS_KIND_BRIEF)) {
    assert.ok(line.length <= ASSESS_BRIEF_MAX, `${id}: ${line.length} characters`);
    assert.equal((line.match(/[.!?](\s|$)/g) ?? []).length, 1, `${id} is more than one sentence`);
    assert.doesNotMatch(line, /\n/, id);
  }
  assert.equal(assessKindBrief(kind()), ASSESS_KIND_BRIEF.threat_model);
  assert.equal(assessKindBrief({ id: "rasp", summary: "Protection inside the running, deployed application." }), "Protection inside the running, deployed application.");
  // A newer daemon's kind: the first sentence of its summary, kept to the limit.
  assert.equal(assessKindBrief({ id: "future", summary: "A new kind. It does more things than fit." }), "A new kind.");
  const long = assessKindBrief({ id: "future", summary: `${"word ".repeat(60)}end.` });
  assert.ok(long.length <= ASSESS_BRIEF_MAX && long.endsWith("…"), long);
  assert.equal(assessFirstSentence("No full stop here"), "No full stop here");
  assert.equal(assessFirstSentence("Version 1.2 is out. More."), "Version 1.2 is out.");
});

test("the card's own line is one or two sentences", () => {
  assert.ok((ASSESS_CARD_INTRO.match(/[.!?](\s|$)/g) ?? []).length <= 2, ASSESS_CARD_INTRO);
  assert.ok(ASSESS_CARD_INTRO.length <= 220, String(ASSESS_CARD_INTRO.length));
});

test("behind More: the full description, and for the two kinds Observer runs, how they run and what they send, in full", () => {
  const tm = assessKindMore(kind());
  assert.deepEqual(tm.map((l) => l.id), ["summary"]);
  assert.match(tm[0]!.text, /trust boundaries/);

  const llm = assessKindMore(kind({ id: "llm_red_team", runner: true, summary: "A fixed set of attacks is sent from this machine to one of your own AI apps." }));
  assert.deepEqual(llm.map((l) => l.id), ["summary", "how", "boundary"]);
  assert.equal(llm[1]!.text, LLMRT_HOW);
  assert.equal(llm[2]!.text, LLMRT_BOUNDARY);
  assert.ok(LLMRT_BOUNDARY.length > 0 && LLMRT_BOUNDARY === HONEST_LIMITS.find((l) => l.id === "l21")?.text);
  assert.match(LLMRT_HOW, /has no agent/);
  assert.match(LLMRT_HOW, /nothing to import/);

  const box = assessKindMore(kind({ id: "box_assessment", box: true, summary: "A copy of this project is examined in boxes on a remote sandbox you chose." }));
  assert.deepEqual(box.map((l) => l.id), ["summary", "how", "boundary"]);
  assert.equal(box[1]!.text, BOX_HOW);
  // The statement of what leaves the machine, in full and unshortened.
  assert.equal(box[2]!.text, BOX_BOUNDARY);
  assert.match(BOX_BOUNDARY, /^A copy of your project goes to the sandbox provider you choose, and only after you read the plan and confirm it\./);
  assert.match(BOX_BOUNDARY, /The scan box has no network and never runs the code\./);
  assert.match(BOX_BOUNDARY, /a model review sends files to the model provider you pick/);
  assert.match(BOX_BOUNDARY, /A scan that reports nothing does not show there is nothing\./);
  assert.match(BOX_HOW, /after you confirm/);
  assert.match(BOX_HOW, /findings can be imported/);

  // A summary that is already the short line is not said twice; a kind with nothing to add has no More.
  assert.deepEqual(assessKindMore({ id: "rasp", summary: "Protection inside the running, deployed application." }), []);
});

test("the short lines name the data that leaves the machine, and no sentence of the card reads as a clearance", () => {
  assert.match(ASSESS_KIND_BRIEF.box_assessment!, /copy of your project/);
  assert.match(ASSESS_KIND_BRIEF.box_assessment!, /remote sandbox you choose/);
  assert.match(ASSESS_KIND_BRIEF.box_assessment!, /after you confirm/);
  const raw = readFileSync(new URL("../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8");
  const list = parseClearanceList(raw);
  const extra = JSON.parse(raw) as { llmrt_words?: string[]; llmrt_phrases?: string[] };
  const banned = clearanceRegExp({ words: [...list.words, ...(extra.llmrt_words ?? [])], phrases: [...list.phrases, ...(extra.llmrt_phrases ?? [])] });
  const sentences = [ASSESS_CARD_INTRO, ...Object.values(ASSESS_KIND_BRIEF), LLMRT_HOW, BOX_HOW, BOX_BOUNDARY, ASSESS_NO_TERMINAL, ASSESS_NO_PROJECT, ASSESS_PROJECTS_LOADING];
  for (const s of sentences) assert.doesNotMatch(s, banned, s);
});
