// secAssessImportAsk.test.ts: the "no dead ends" rule for "Import this run's
// findings" in the close block of a finding. The import route answers 200 for
// every outcome it can reach and puts the outcome on the run it answers with,
// so a press that read only the status looked dead whenever nothing was
// imported. One case per outcome, one per reason the words know, and one per
// refusal, each with its sentence and its row of the table of fixes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { ASSESS_IMPORT_REASONS, assessImportLine } from "./secAssess.ts";
import { fixRowOf, FIX_SURFACES, type FixButton } from "./secAssessFixes.ts";
import { IMPORT_NEEDS_RESTART_WORDS, IMPORT_NO_ANSWER_WORDS, IMPORT_REQUEST_FAILED_WORDS, importAnswerOf, importFixShown, importReasonCodes, importRefusalOf } from "./secAssessImportAsk.ts";

/** The answer of the route: the run, with its import record. */
function answer(imp: Record<string, unknown> | null | undefined): unknown {
  return { run: { id: "r1", import: imp } };
}

/** The base of an import record. */
const REC = { at: "2026-12-16T10:00:00Z", prepared: 0, findings: 0, new: 0, with_lineage: 0 };

/** A refusal as fetchJSON throws it: a status and the body text. */
function refused(status: number, body: string): unknown {
  return { status, body };
}

function buttonsOf(key: string): FixButton[] {
  return (fixRowOf(key)?.actions ?? []).flatMap((a) => (a.kind === "button" ? [a.id] : []));
}

test("an import that took findings is done: the section reads the run again, and no row is shown when the finding is tracked", () => {
  const r = importAnswerOf(answer({ ...REC, outcome: "imported", findings: 3, new: 2 }));
  assert.equal(r.done, true);
  assert.equal(r.outcome, "imported");
  assert.equal(r.words, "3 findings imported (2 new)");
  assert.equal(r.fix, "");
  assert.equal(importFixShown(r, false), "");
});

test("an import that ran but left this finding out says why, in the row made for that", () => {
  const r = importAnswerOf(answer({ ...REC, outcome: "imported", findings: 1, new: 1 }));
  assert.equal(importFixShown(r, true), "ui_import_still_not_tracked");
  const row = fixRowOf("ui_import_still_not_tracked");
  assert.ok(row, "the row exists");
  assert.ok(buttonsOf("ui_import_still_not_tracked").includes("import"));
  assert.ok(row.actions.some((a) => a.kind === "setting" && a.key === "security.assessments.import_min_band"));
});

test("an import that derived nothing is not done and says how many candidates were left out and why", () => {
  const r = importAnswerOf(answer({ ...REC, outcome: "no_findings", derived: { considered: 4, kept: 0, no_location: 3, under_min_band: 1 } }));
  assert.equal(r.done, false);
  assert.equal(r.outcome, "no_findings");
  assert.match(r.words, /Nothing was derived to import from 4 candidates/);
  assert.match(r.words, /3 with no location in the code/);
  assert.equal(r.fix, "ui_import_no_findings");
  assert.deepEqual(buttonsOf(r.fix), ["import"]);
  // A model that listed nothing says that instead.
  assert.match(importAnswerOf(answer({ ...REC, outcome: "no_findings" })).words, /the model listed no missing mitigation or reported weakness/);
});

// The reasons of a failed import, one case each.
const FAILED = ["not_sarif", "too_large", "too_deep", "no_usable_result", "unreadable", "import_refused", "node_error"];
// The reasons of an import that was not available, one case each, with the button that moves each on.
const UNAVAILABLE: Array<[string, FixButton, boolean]> = [
  ["component_not_selected", "turn_on_import", true],
  ["import_not_in_build", "import", false],
  ["model_unavailable", "check_model", true],
  ["model_too_large_to_keep", "run_again", true],
];

test("every reason of a failed import reads as its own sentence with its own row", () => {
  for (const reason of FAILED) {
    const r = importAnswerOf(answer({ ...REC, outcome: "failed", reason }));
    assert.equal(r.done, false, reason);
    assert.equal(r.outcome, "failed", reason);
    assert.equal(r.words, ASSESS_IMPORT_REASONS[reason], reason);
    assert.equal(r.fix, `ui_import_${reason}`, reason);
    const row = fixRowOf(r.fix);
    assert.ok(row, `${reason} has a row`);
    assert.notEqual(row.who, "nobody", reason);
    assert.ok(buttonsOf(r.fix).length > 0, `${reason} has a button`);
  }
});

test("every reason of an unavailable import reads as its own sentence with the button that moves it on", () => {
  for (const [reason, button, offered] of UNAVAILABLE) {
    const r = importAnswerOf(answer({ ...REC, outcome: "unavailable", reason }));
    assert.equal(r.done, false, reason);
    assert.equal(r.outcome, "unavailable", reason);
    assert.equal(r.words, ASSESS_IMPORT_REASONS[reason], reason);
    assert.equal(r.fix, `ui_import_${reason}`, reason);
    const row = fixRowOf(r.fix);
    assert.ok(row, `${reason} has a row`);
    if (offered) assert.ok(buttonsOf(r.fix).includes(button), `${reason} offers ${button}`);
  }
  // A build with no import cannot be fixed from these screens: said plainly, with no button that leads nowhere.
  const none = fixRowOf("ui_import_import_not_in_build");
  assert.equal(none?.who, "nobody");
  assert.equal(none?.actions.length, 0);
});

test("the import that is off offers Turn on SARIF import, and after it was turned on and Observer still reads it as off the row says to restart", () => {
  const off = importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "component_not_selected" }));
  assert.match(off.words, /The SARIF import is not turned on/);
  assert.deepEqual(buttonsOf(off.fix), ["turn_on_import"]);
  const after = importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "component_not_selected" }), { afterTurnOn: true });
  assert.equal(after.words, IMPORT_NEEDS_RESTART_WORDS);
  assert.equal(after.fix, "ui_import_needs_restart");
  assert.deepEqual(buttonsOf(after.fix), ["import"]);
  // The restart reading belongs to that one reason only.
  assert.equal(importAnswerOf(answer({ ...REC, outcome: "unavailable", reason: "model_unavailable" }), { afterTurnOn: true }).fix, "ui_import_model_unavailable");
});

test("a failed or unavailable import with a reason the words do not know still says something and offers a button", () => {
  const failed = importAnswerOf(answer({ ...REC, outcome: "failed", reason: "some_new_reason" }));
  assert.equal(failed.words, "The import failed.");
  assert.equal(failed.fix, "ui_import_failed");
  assert.deepEqual(buttonsOf(failed.fix), ["import"]);
  const away = importAnswerOf(answer({ ...REC, outcome: "unavailable" }));
  assert.equal(away.words, "The import is not available.");
  assert.equal(away.fix, "ui_import_unavailable");
  assert.deepEqual(buttonsOf(away.fix), ["import"]);
});

test("an answer with no import record, or one the reader does not know, is said plainly and never read as done", () => {
  for (const a of [null, undefined, {}, { run: {} }, answer(null), answer(undefined), answer({ ...REC, outcome: "sideways" }), answer({ ...REC })]) {
    const r = importAnswerOf(a);
    assert.equal(r.done, false);
    assert.equal(r.outcome, "no_answer");
    assert.equal(r.words, IMPORT_NO_ANSWER_WORDS);
    assert.equal(r.fix, "ui_import_no_answer");
  }
  assert.deepEqual(buttonsOf("ui_import_no_answer"), ["recheck", "import"]);
});

test("a refusal of the route says what is missing and offers the way on", () => {
  // The model has not been checked since it last changed.
  const notChecked = importRefusalOf(refused(409, JSON.stringify({ error: "check the model first: it has not been validated since it changed", code: "not_validated" })), "ignored");
  assert.equal(notChecked.done, false);
  assert.equal(notChecked.outcome, "refused");
  assert.equal(notChecked.fix, "ui_import_not_validated");
  assert.ok(notChecked.words.length > 20);
  assert.deepEqual(buttonsOf(notChecked.fix), ["check_model"]);
  // The run record cannot be used.
  for (const code of ["run_record_unreadable", "run_record_full", "run_record_busy"]) {
    const r = importRefusalOf(refused(409, JSON.stringify({ error: "x", code })), "ignored");
    assert.equal(r.fix, "ui_import_run_record", code);
    assert.ok(r.words.length > 20, code);
  }
  // The older plain-text refusal: no findings file yet.
  const noFile = importRefusalOf(refused(409, "the run has no findings file to import yet"), "ignored");
  assert.equal(noFile.fix, "ui_import_no_file");
  assert.match(noFile.words, /no findings file to import yet/i);
  assert.deepEqual(buttonsOf(noFile.fix), ["recheck"]);
  // A 409 with no words at all reads the same way.
  assert.match(importRefusalOf(refused(409, ""), "").words, /The run has no findings file to import yet/);
  // A code the table does not know still offers a button.
  assert.equal(importRefusalOf(refused(409, JSON.stringify({ error: "something else", code: "brand_new" })), "").fix, "ui_import_request_failed");
});

test("a request that failed outright says so and offers to try again", () => {
  const down = importRefusalOf(refused(500, "boom"), "Observer answered 500.");
  assert.equal(down.words, "Observer answered 500.");
  assert.equal(down.fix, "ui_import_request_failed");
  assert.deepEqual(buttonsOf(down.fix), ["import"]);
  assert.equal(importRefusalOf(new Error("network down"), "").words, IMPORT_REQUEST_FAILED_WORDS);
  assert.equal(importRefusalOf(null, "   ").fix, "ui_import_request_failed");
});

test("every reason the import words know has its own row, and every row it can offer is in the buttons its screen supplies", () => {
  assert.deepEqual([...importReasonCodes()].sort(), [...FAILED, ...UNAVAILABLE.map((u) => u[0])].sort());
  for (const reason of importReasonCodes()) assert.ok(fixRowOf(`ui_import_${reason}`), `${reason} has no row`);
  const ui = FIX_SURFACES.ui as readonly FixButton[];
  for (const key of ["ui_import_needs_restart", "ui_import_no_findings", "ui_import_still_not_tracked", "ui_import_failed", "ui_import_unavailable", "ui_import_not_validated", "ui_import_no_file", "ui_import_run_record", "ui_import_request_failed", "ui_import_no_answer"]) {
    assert.ok(fixRowOf(key), key);
    for (const b of buttonsOf(key)) assert.ok(ui.includes(b), `${key}: ${b}`);
  }
});

test("the sentence of an import is the same one the run list shows", () => {
  const rec = { ...REC, outcome: "failed", reason: "unreadable" };
  assert.equal(importAnswerOf(answer(rec)).words, assessImportLine(rec));
});
