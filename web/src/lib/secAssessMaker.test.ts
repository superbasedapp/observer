import { test } from "node:test";
import assert from "node:assert/strict";
import { MAKER_WORDS, makerOf, makerWords } from "./secAssessMaker.ts";
import { coverageCountsLine, coverageWords, CVSS_APART, EVIDENCE_REASON_WORDS, evidenceReasonLines, evidenceSummaryLine, evidenceWords, findingFacets, findingsLegend, findingStatusNote, howCheckedLines, limitsFor, limitsSummary, redactionNote, unlistedWords } from "./secAssessModel.ts";

const ROWS = [
  { effective: "tested_logged", agent: "tested" },
  { effective: "missing", agent: "" },
  { effective: "skipped", agent: "skipped" },
] as never;

test("makerWords: an unknown or absent maker is the agent, and the two rows carry the same fields", () => {
  assert.equal(makerWords(undefined), MAKER_WORDS.agent);
  assert.equal(makerWords("somebody" as never), MAKER_WORDS.agent);
  assert.deepEqual(Object.keys(MAKER_WORDS.agent).sort(), Object.keys(MAKER_WORDS.observer).sort());
  assert.equal(makerOf(undefined, "llmrt.v1"), "observer");
});

test("coverage words and the counts line follow the maker", () => {
  assert.match(coverageWords("tested_claimed", "agent").detail, /The agent says/);
  assert.doesNotMatch(coverageWords("tested_claimed", "observer").detail, /agent/i);
  assert.doesNotMatch(coverageWords("missing", "observer").label, /agent/i);
  assert.equal(coverageWords("missing").label, "No row from the agent");
  const pt = { rows: ROWS, counts: { tested_logged: 1, missing: 1, skipped: 1 } } as never;
  assert.match(coverageCountsLine(pt), /categories claimed/);
  assert.match(coverageCountsLine(pt, "observer"), /categories tested/);
});

test("the observer's limits are its own six, and the agent's list is not the observer's", () => {
  const own = limitsFor("pentest.v1", undefined, "observer").map((l) => l.id);
  const agents = limitsFor("pentest.v1", undefined, "agent").map((l) => l.id);
  assert.deepEqual(own.filter((id) => ["l25", "l26", "l27", "l28", "l29", "l30"].includes(id)), ["l25", "l26", "l27", "l28", "l29", "l30"]);
  assert.ok(!agents.includes("l25"));
  assert.ok(!own.includes("l12") && !own.includes("l13") && !own.includes("l14"), own.join());
  assert.ok(limitsSummary("pentest.v1", undefined, "observer").length > 0);
});

test("the words of an Observer-made run name no agent", () => {
  const f = { id: "F-1", title: "t", band: "high", rating: { likelihood: 4, impact: 4 } } as never;
  for (const w of [evidenceWords(f, undefined, "observer"), ...howCheckedLines(undefined as never, "observer").map((l) => ({ label: l.text, detail: l.text }))]) {
    assert.doesNotMatch(`${w.label} ${w.detail}`.replace(/no agent/gi, ""), /agent/i);
  }
  const note = redactionNote({ on: true, hidden: 2 } as never, "pentest.v1", "observer");
  assert.doesNotMatch(note.replace(/no agent/gi, ""), /agent/i);
});

test("the findings words follow the maker: the agent's claim, or Observer's own statement", () => {
  const open = [{ id: "F-1", status: "open" }, { id: "F-2", status: "open" }] as never;
  assert.equal(findingStatusNote(open), `The agent states every finding as "Open". The status is the agent's own claim.`);
  assert.equal(findingStatusNote(open, "agent"), findingStatusNote(open));
  assert.equal(findingStatusNote(open, "observer"), `Observer states every finding as "Open".`);
  assert.equal(findingStatusNote([{ id: "F-1", status: "open" }] as never, "observer"), `Observer states this finding as "Open".`);
  assert.equal(findingStatusNote([{ id: "F-1" }] as never, "observer"), "Observer stated no status for this finding.");
  assert.equal(findingStatusNote([{ id: "F-1" }] as never), "The agent stated no status for this finding.");
  assert.equal(findingsLegend([{ id: "F-1" }] as never), "The text, the basis and the rating are what the agent wrote. The band, the evidence and the words about each cited place are Observer's.");
  assert.equal(findingsLegend([{ id: "F-1" }] as never, "observer"), "Observer wrote the text and the rating from the requests it sent. The band, the evidence and the words about each cited place are Observer's too.");
  assert.equal(CVSS_APART, makerWords("agent").cvssApart);
  assert.match(makerWords("observer").cvssApart, /Neither changes the other\.$/);
  const gone = { read: 3, refused: 1, leftOut: 0, kept: 2 };
  assert.match(unlistedWords("findings", gone), /^The agent wrote 3 findings; /);
  assert.match(unlistedWords("findings", gone, "observer"), /^Observer wrote 3 findings; /);
});

test("the Evidence filter names a logged finding as its rows do, for each maker", () => {
  const f = [{ id: "F-1", evidence_state: "logged" }, { id: "F-2" }] as never;
  assert.deepEqual(findingFacets(f, undefined).evidence.map((e) => e.label), ["Helper log matches", "No log"]);
  assert.deepEqual(findingFacets(f, undefined, "observer").evidence.map((e) => e.label), ["Request log matches", "No log"]);
  assert.equal(findingFacets(f, undefined, "observer").evidence[0].label, evidenceWords({ id: "F-1", evidence_state: "logged" } as never, undefined, "observer").label);
});

test("the reasons a finding is not logged name the log as the maker does; the agent's words do not change", () => {
  const ev = { mode: "on", log: "absent", helper: "intact", by_reason: { log_absent: 2, probe_not_in_log: 1 } } as never;
  assert.deepEqual(evidenceReasonLines(ev).map((r) => r.text), [EVIDENCE_REASON_WORDS.log_absent, EVIDENCE_REASON_WORDS.probe_not_in_log]);
  assert.deepEqual(evidenceReasonLines(ev, "agent"), evidenceReasonLines(ev));
  const own = evidenceReasonLines(ev, "observer").map((r) => r.text);
  assert.deepEqual(own, ["The request log holds no request.", "A request the finding cites is not in the request log."]);
  assert.match(evidenceSummaryLine(ev), /the helper log holds no request/);
  assert.match(evidenceSummaryLine(ev, "observer"), /the request log holds no request/);
  const f = { id: "F-1", evidence_state: "unlogged", evidence_reason: "log_inconsistent" } as never;
  assert.match(evidenceWords(f, undefined, "agent").detail, /^The helper log does not read like one the helper wrote/);
  assert.match(evidenceWords(f, undefined, "observer").detail, /^The request log does not read like one the helper wrote/);
});
