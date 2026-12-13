import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import { CODE_SECURITY_SETTINGS } from "./codeSecuritySettings.ts";
import { ASSESS_REFUSALS, assessModeTone, assessPolling, assessRunState, assessRunWhere } from "./secAssess.ts";
import type { AssessImport, AssessRun } from "./secAssess.ts";
import {
  BOX_ENABLED_SETTING,
  BOX_EXTRA_HOSTS,
  BOX_EXTRA_HOST_WHY,
  BOX_FIX,
  BOX_FORM_EMPTY,
  BOX_HELD_WORDS,
  BOX_ISOLATION_SETTING,
  BOX_ISOLATION_WORDS,
  BOX_KIND,
  BOX_LEFT_OUT_REASONS,
  BOX_MINUTES_SETTING,
  BOX_SKIP_WORDS,
  BOX_STATUS_LABELS,
  BOX_STEPS_SETTING,
  BOX_UNAVAILABLE_FALLBACK,
  boxAnswered,
  boxBytes,
  boxCanPlanAgain,
  boxChosenRow,
  boxCleanupLine,
  boxConfirmKey,
  boxCopyLine,
  boxEndLine,
  boxExtraHostsNote,
  boxExtraHostsRunLine,
  boxExtraHostsWords,
  boxFetchWords,
  boxFixFor,
  boxFoundLine,
  boxHeld,
  boxIsExtraHost,
  boxLeftOutLine,
  boxLaunchBody,
  boxMorePostureLines,
  boxPlanPath,
  boxPostureLine,
  boxProfileOfferWords,
  boxProfilesMissing,
  boxProgress,
  boxReachedHosts,
  boxReviewChoices,
  boxReviewModelParam,
  boxReviewProfileOffer,
  boxReviewProvider,
  boxReviews,
  boxRowLine,
  boxRowNote,
  boxRunReachWords,
  boxRunsCode,
  boxRunWhere,
  boxSentence,
  boxSourceLine,
  boxWaitingFor,
  boxStepTitle,
  boxStepTitles,
  BOX_STEP_TITLE,
  boxIsolationHint,
  boxSettingsLines,
  boxSkippedLine,
  boxStartBlocked,
  boxStatusLabel,
  boxStatusTone,
  boxStepChoices,
  boxStepLine,
  boxStepsAfterToggle,
  boxUnscannedOf,
  boxUploadLine,
  type BoxForm,
  type BoxPlan,
  type BoxProfile,
  type BoxRun,
} from "./secAssessBox.ts";

function plan(over: Partial<BoxPlan> = {}): BoxPlan {
  return {
    enabled: true,
    available: true,
    steps: [
      { id: "sast", title: "Code rules", engine: "opengrep", where: "scan_box", words: "Runs in the box.", selected: true, runs: true },
      { id: "secrets", title: "Secrets in files", where: "daemon", words: "Runs here.", selected: true, runs: true },
    ],
    rows: [
      { id: "a", label: "Alpha Sandbox", eligible: true, connected: true, minutes: 40, chosen: true },
      { id: "b", label: "Beta Sandbox", eligible: false, reason: "It cannot report the box's network back.", code: "box_sandbox_ineligible", connected: true, chosen: false },
    ],
    request: { steps: ["sast", "secrets"], subdir: "" },
    provider: "Alpha Sandbox",
    upload: { files: 412, bytes: 3_250_000, excluded: 17 },
    scope: "scope-key-1",
    minutes: 15,
    consent: ["A copy leaves this machine."],
    settings: { min_isolation: "hw_vm", steps: ["sast", "secrets"], scan_minutes: 15 },
    limits: ["A scan finds what its rules describe."],
    stop_words: [],
    ...over,
  };
}

function boxRun(over: Partial<BoxRun> = {}): BoxRun {
  return {
    phase: "ended",
    provider: "Alpha Sandbox",
    planned: ["sast", "secrets"],
    done: 2,
    live: false,
    files: 412,
    bytes: 3_250_000,
    excluded: 17,
    boxes_gone: true,
    box_leftover: false,
    findings: 1101,
    started_at: "2026-12-07T09:00:00Z",
    ended_at: "2026-12-07T09:04:00Z",
    ...over,
  };
}

test("the plan's address names the kind, the project and what the person changed, and a nonce", () => {
  assert.equal(BOX_KIND, "box_assessment");
  const plain = boxPlanPath("h1", BOX_FORM_EMPTY, "n1");
  assert.match(plain, /kind=box_assessment/);
  assert.match(plain, /project=h1/);
  assert.doesNotMatch(plain, /steps=|subdir=|sandbox=/);
  const set = boxPlanPath("h1", { steps: ["sast"], subdir: " services/api ", sandbox: "a" }, "n2");
  assert.match(set, /steps=sast/);
  assert.match(set, /subdir=services%2Fapi/);
  assert.match(set, /sandbox=a/);
  // An empty selection is never sent: the server reads an empty list as the setting's own steps and would answer both ticked, so the page
  // keeps the plan it last read and says "Choose at least one step." itself (BX-8).
  assert.doesNotMatch(boxPlanPath("h1", { steps: [], subdir: "", sandbox: "" }, "n"), /steps=/);
});

test("the launch body carries the consent, the plan's scope key and the row the rules chose, and nothing the plan did not show", () => {
  const body = boxLaunchBody("h1", "run1", plan());
  assert.deepEqual(body, { assessment: "box_assessment", project_root_hash: "h1", run_id: "run1", box: { consent: true, confirm: "scope-key-1", steps: ["sast", "secrets"], sandbox: "a" } });
  const sub = boxLaunchBody("h1", "run1", plan({ request: { steps: ["sast"], subdir: "services/api" } }));
  assert.deepEqual((sub.box as Record<string, unknown>).steps, ["sast"]);
  assert.equal((sub.box as Record<string, unknown>).subdir, "services/api");
  const noRow = boxLaunchBody("h1", "run1", plan({ rows: [] }));
  assert.equal("sandbox" in (noRow.box as Record<string, unknown>), false);
  assert.equal(boxChosenRow(plan())?.id, "a");
});

test("the confirmation is bound to the project, provider, scope, steps, folder and lifetime: a change to any clears it", () => {
  const k = boxConfirmKey("h1", plan());
  assert.notEqual(k, "");
  assert.notEqual(k, boxConfirmKey("h2", plan()));
  assert.notEqual(k, boxConfirmKey("h1", plan({ provider: "Gamma" })));
  assert.notEqual(k, boxConfirmKey("h1", plan({ scope: "scope-key-2" })));
  assert.notEqual(k, boxConfirmKey("h1", plan({ request: { steps: ["sast"] } })));
  assert.notEqual(k, boxConfirmKey("h1", plan({ request: { steps: ["sast", "secrets"], subdir: "x" } })));
  assert.notEqual(k, boxConfirmKey("h1", plan({ minutes: 5 })));
  assert.equal(boxConfirmKey("h1", plan({ scope: "" })), "");
  assert.equal(boxConfirmKey("h1", undefined), "");
});

test("an agent's held launch is recognised and says nothing was made or copied", () => {
  assert.equal(boxHeld({ code: "confirm_required" }), true);
  assert.equal(boxHeld({ run_id: "x" }), false);
  assert.equal(boxHeld(null), false);
  assert.match(BOX_HELD_WORDS, /held/);
  assert.match(BOX_HELD_WORDS, /No box was made and nothing was copied/);
});

test("Start waits for one reason at a time, in order, and the server's sentence is the reason for a refused plan", () => {
  const ok = { hasProject: true, plan: plan(), planOk: true, reading: false, confirmed: true, noSteps: false };
  assert.equal(boxStartBlocked(ok), "");
  assert.match(boxStartBlocked({ ...ok, hasProject: false }), /No project/);
  assert.match(boxStartBlocked({ ...ok, plan: undefined }), /Reading the plan/);
  assert.equal(boxStartBlocked({ ...ok, plan: plan({ available: false }), planReason: "No runner here." }), "No runner here.");
  assert.match(boxStartBlocked({ ...ok, plan: plan({ enabled: false }) }), /off/);
  assert.match(boxStartBlocked({ ...ok, noSteps: true }), /at least one step/);
  assert.match(boxStartBlocked({ ...ok, reading: true }), /Reading the plan/);
  assert.equal(boxStartBlocked({ ...ok, planOk: false, planReason: "The sandbox did not say which network." }), "The sandbox did not say which network.");
  assert.match(boxStartBlocked({ ...ok, confirmed: false }), /Tick the confirmation/);
});

test("the steps for the checkboxes come in the plan's order and a step that will not run says why", () => {
  const p = plan({ steps: [{ id: "sast", title: "Code rules", engine: "opengrep", where: "scan_box", words: "w", selected: true, runs: false, reason: "The program is not installed on this machine." }, { id: "secrets", title: "Secrets", where: "daemon", words: "w", selected: false, runs: false }] });
  const c = boxStepChoices(p);
  assert.deepEqual(c.map((s) => [s.id, s.checked, s.why]), [["sast", true, "The program is not installed on this machine."], ["secrets", false, ""]]);
  // Before the first choice the plan's own selection speaks.
  assert.deepEqual(boxStepsAfterToggle(p, null, "secrets", true), ["sast", "secrets"]);
  assert.deepEqual(boxStepsAfterToggle(p, null, "sast", false), []);
});

test("a step box follows the click at once: the ticked steps are the form's own, never the plan's until the person has chosen (BX-8)", () => {
  const p = plan();
  // The plan has both ticked; the person unticked Code rules and has not been answered yet.
  const afterOne = boxStepsAfterToggle(p, null, "sast", false);
  assert.deepEqual(afterOne, ["secrets"]);
  assert.deepEqual(boxStepChoices(p, afterOne).map((s) => [s.id, s.checked]), [["sast", false], ["secrets", true]]);
  // Unticking the second one too leaves none ticked, and the plan read afterwards (both selected) does not tick them again.
  const none = boxStepsAfterToggle(p, afterOne, "secrets", false);
  assert.deepEqual(none, []);
  assert.deepEqual(boxStepChoices(p, none).map((s) => s.checked), [false, false]);
  // Ticking one back keeps the plan's order.
  assert.deepEqual(boxStepsAfterToggle(p, none, "secrets", true), ["secrets"]);
  assert.deepEqual(boxStepsAfterToggle(p, ["secrets"], "sast", true), ["sast", "secrets"]);
  // A step the person unticked never says it will not run.
  const noRun = plan({ steps: [{ id: "sast", title: "Code rules", where: "scan_box", words: "w", selected: true, runs: false, reason: "The program is not installed on this machine." }] });
  assert.equal(boxStepChoices(noRun, ["sast"])[0].why, "The program is not installed on this machine.");
  assert.equal(boxStepChoices(noRun, [])[0].why, "");
});

test("sizes and counts are printed whole: nothing is rounded to a cap", () => {
  assert.equal(boxBytes(0), "0 B");
  assert.equal(boxBytes(1023), "1,023 B");
  assert.equal(boxBytes(3_250_000), "3.1 MiB");
  assert.equal(boxUploadLine({ files: 1, bytes: 10, excluded: 0 }), "1 file, 10 B");
  assert.equal(boxUploadLine({ files: 412, bytes: 3_250_000, excluded: 1 }), "412 files, 3.1 MiB; 1 file left out");
  assert.match(boxEndLine(boxRun()), /1,101 findings reported/);
});

test("the settings and sandbox lines say what is in force; a closed picker's option is short and the reason is the page's own line", () => {
  const lines = boxSettingsLines(plan().settings, plan().steps);
  assert.match(lines[0], /Hardware virtual machine/);
  // The default floor carries the one sentence about the plan or tier (below); the steps and minutes follow it.
  // A step reads as its title, never as its id (BX-7a).
  assert.equal(lines[2], "A run that names no steps does: Code rules and Secrets in files.");
  assert.doesNotMatch(lines[2], /sast/);
  assert.match(lines[3], /15 minutes/);
  // A step the plan does not list reads as its id rather than going missing.
  assert.match(boxSettingsLines({ ...plan().settings, steps: ["sast", "mystery"] }, plan().steps)[2], /Code rules and mystery/);
  assert.equal(boxRowLine(plan().rows[0]), "Alpha Sandbox, 40 box-minutes left today");
  assert.equal(boxRowLine(plan().rows[1]), "Beta Sandbox: cannot run this");
  assert.equal(boxRowLine({ id: "c", label: "Gamma", eligible: true, connected: false, chosen: false }), "Gamma (not connected)");
  // The reason is the server's own sentence (it names the row already); a row with none says so in its own words (BX-6).
  assert.equal(boxRowNote(plan().rows[1]), "It cannot report the box's network back.");
  assert.equal(boxRowNote({ id: "d", label: "Delta", eligible: false, connected: true, chosen: false }), "Delta cannot run this.");
  assert.equal(boxRowNote({ id: "c", label: "Gamma", eligible: true, connected: false, chosen: false }), "Gamma is not connected on this machine.");
  assert.equal(boxRowNote(plan().rows[0]), "");
});

test("a consent sentence the server worded in the middle of another starts with a capital, and the rest of it is left alone", () => {
  assert.equal(boxSentence("a copy of the project app leaves this machine."), "A copy of the project app leaves this machine.");
  assert.equal(boxSentence("The copy is held."), "The copy is held.");
  assert.equal(boxSentence(""), "");
});

test("the isolation line is followed by one sentence that says the floor may need a plan or tier, what then happens and where to lower it", () => {
  const hint = boxIsolationHint("hw_vm");
  assert.match(hint, /^Hardware virtual machine boxes may need a plan or tier on the sandbox that offers them, and if yours does not the run ends before any file is copied; /);
  // It names the floors in words and points at the setting link under the list: no config key, no command line (BX-7a).
  assert.ok(hint.endsWith("lower it to User-space kernel or Container."), hint);
  assert.doesNotMatch(hint, /security\.assessments|observer config|userspace_kernel|hw_vm|\|/);
  // One sentence: it ends once, at the end, and says "may need", never that a plan is required.
  assert.equal(hint.match(/\. /g), null, hint);
  assert.ok(hint.endsWith("."), hint);
  assert.doesNotMatch(hint, /requires|must have|paid/i);
  // It names only floors that exist, and each is weaker than the one in force.
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === BOX_ISOLATION_SETTING);
  assert.ok(row);
  for (const v of ["userspace_kernel", "container"]) assert.ok((row.values as unknown[]).includes(v), v);
  // The next floor down names the one below it, and the weakest floor has nothing to lower to, so no sentence.
  assert.match(boxIsolationHint("userspace_kernel"), /^User-space kernel boxes may need a plan or tier .* lower it to Container\.$/);
  assert.equal(boxIsolationHint("container"), "");
  assert.equal(boxIsolationHint("something_else"), "");
  // It sits straight after the isolation line, only while the floor has one.
  assert.deepEqual(boxSettingsLines(plan().settings).slice(0, 2), [boxSettingsLines(plan().settings)[0], hint]);
  assert.equal(boxSettingsLines({ ...plan().settings, min_isolation: "container" }).length, 3);
  assert.equal(boxSettingsLines(plan().settings).length, 4);
  // The Settings row says it too, without a command, a config key or a backend (the row's copy rules).
  assert.match(row.help, /Hardware virtual machine, may need a plan or tier on the sandbox that offers those boxes; if yours does not, a run ends before any file is copied, and you can lower this to User-space kernel or Container\./);
});

test("the isolation words are the Settings row's option labels, and the setting keys exist", () => {
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === BOX_ISOLATION_SETTING);
  assert.ok(row, "the isolation setting row");
  assert.deepEqual(BOX_ISOLATION_WORDS, row.optionLabels);
  for (const k of [BOX_ENABLED_SETTING, BOX_ISOLATION_SETTING, BOX_STEPS_SETTING, BOX_MINUTES_SETTING]) {
    assert.ok(CODE_SECURITY_SETTINGS.some((r) => r.key === k), k);
  }
});

test("a run's progress, place, copy and end read in closed words", () => {
  assert.deepEqual(boxProgress({ planned: ["sast", "secrets"], done: 1, current: "secrets", phase: "running" }), { pct: 50, text: "1 of 2 steps done; now Secrets in files" });
  assert.deepEqual(boxProgress({ planned: ["sast", "secrets"], done: 0, current: "sast", phase: "running" }), { pct: 0, text: "0 of 2 steps done; now Code rules" });
  assert.deepEqual(boxProgress({ planned: ["later"], done: 0, current: "later", phase: "running" }), { pct: 0, text: "0 of 1 step done; now later" }, "a step this build does not know reads as its id, never as nothing");
  assert.deepEqual(boxProgress({ planned: [], done: 0, phase: "running" }), { pct: 0, text: "0 of 0 steps done" });
  // Once the run ended the line counts the steps that gave an answer: a step that did not run is not "done" (BX-2).
  const ended = { planned: ["sast", "secrets"], done: 2, phase: "ended" };
  assert.deepEqual(boxProgress({ ...ended, results: [{ status: "none_reported" }, { status: "none_reported" }] }), { pct: 100, text: "2 of 2 steps answered" });
  assert.deepEqual(boxProgress({ ...ended, results: [{ status: "unknown" }, { status: "none_reported" }] }), { pct: 50, text: "1 of 2 steps answered" });
  assert.deepEqual(boxProgress({ ...ended, results: [{ status: "not_run" }, { status: "not_run" }] }), { pct: 0, text: "0 of 2 steps answered" });
  assert.deepEqual(boxProgress({ ...ended, results: [{ status: "found" }] }), { pct: 50, text: "1 of 2 steps answered" });
  // Without recorded steps the job's own count is all there is.
  assert.deepEqual(boxProgress(ended), { pct: 100, text: "2 of 2 steps done" });
  assert.equal(boxRunWhere({ provider: "Alpha Sandbox" }), "Run by superbased · in a box on Alpha Sandbox");
  assert.equal(boxRunWhere({ provider: "", subdir: "services/api" }), "Run by superbased · in a box on a sandbox · folder services/api");
  assert.equal(boxCopyLine({ files: 0, bytes: 0, excluded: 0 }), "No file was copied to the box.");
  assert.equal(boxCopyLine(boxRun()), "Copied 412 files, 3.1 MiB; 17 files left out.");
});

test("how the box was read back is shown, and a refused box says it was refused", () => {
  assert.deepEqual(boxPostureLine(undefined), null);
  assert.deepEqual(boxPostureLine({ network: "none", isolation: "hw_vm", accepted: true }), { text: "The sandbox reported the box as: network none, isolation Hardware virtual machine. The box was accepted.", tone: "neutral" });
  const refused = boxPostureLine({ network: "internet", accepted: false, reason: "The sandbox gave the box network internet, wider than the none asked for." });
  assert.equal(refused?.tone, "danger");
  assert.match(refused?.text ?? "", /The box was refused: The sandbox gave the box network internet/);
  assert.match(boxPostureLine({ accepted: false })?.text ?? "", /did not describe the box/);
});

test("where the box ended up: deleted, still going, or a leftover the person is pointed to", () => {
  assert.deepEqual(boxCleanupLine(boxRun()), { text: "The box was deleted.", tone: "neutral" });
  assert.equal(boxCleanupLine(boxRun({ phase: "running", boxes_gone: false })), null);
  const left = boxCleanupLine(boxRun({ boxes_gone: false, box_leftover: true }));
  assert.equal(left?.tone, "warn");
  assert.match(left?.text ?? "", /not reported deleted by the sandbox/);
  assert.match(left?.text ?? "", /leftovers/);
  // A run that ended with no box made and none leftover says nothing about deletion.
  assert.equal(boxCleanupLine(boxRun({ boxes_gone: false })), null);
});

test("how a run ended says why, counts what was reported and names a result the files could not take", () => {
  assert.match(boxEndLine(boxRun({ stop_words: "you stopped the run", findings: 1 })), /The run ended because you stopped the run\. 1 finding reported\./);
  assert.match(boxEndLine(boxRun({ unwritable: 3 })), /3 could not be written to the result files/);
  assert.match(boxEndLine(boxRun({ checkpoint_lost: true })), /checkpoint was too large/);
  assert.match(boxEndLine(boxRun({ phase: "running" })), /Stop ends the run, deletes the box/);
});

test("a run with files that were not unpacked says its assessment is incomplete; a run with none says nothing new", () => {
  const none = boxRun();
  assert.equal(boxUnscannedOf(none), null);
  assert.equal(boxUnscannedOf(boxRun({ unscanned: { total: 0, words: "", files: [] } })), null);
  assert.doesNotMatch(boxEndLine(none), /incomplete/);
  const u = { total: 2, words: "The assessment is incomplete: 2 files of the repository were not scanned.", files: [{ name: "a<U+005C>b.py", why: "its name holds a backslash" }] };
  assert.deepEqual(boxUnscannedOf(boxRun({ unscanned: u })), u);
  assert.match(boxEndLine(boxRun({ unscanned: u })), /The assessment is incomplete\.$/);
  // A run still going does not claim it.
  assert.doesNotMatch(boxEndLine(boxRun({ phase: "running", unscanned: u })), /incomplete/);
});

test("a count of findings is never printed as zero for a step that gave no answer (BX-2)", () => {
  const step = (status: string) => ({ step: "x", status, title: "T", words: "w" });
  const all = boxRun({ findings: 0, results: [step("none_reported"), step("none_reported")] });
  assert.match(boxEndLine(all), /0 findings reported\./);
  const some = boxRun({ findings: 0, results: [step("unknown"), step("none_reported")] });
  assert.match(boxEndLine(some), /None reported by the 1 step that answered; 1 step gave no answer\./);
  assert.doesNotMatch(boxEndLine(some), /0 findings reported/);
  const found = boxRun({ findings: 3, results: [step("not_run"), step("found")] });
  assert.match(boxEndLine(found), /3 findings reported by the 1 step that answered; 1 step gave no answer\./);
  const silent = boxRun({ findings: 0, results: [step("not_run"), step("not_run")] });
  assert.match(boxEndLine(silent), /No step gave an answer, so no count of findings is shown\./);
  assert.doesNotMatch(boxEndLine(silent), /0 findings/);
  const many = boxRun({ findings: 1500, planned: ["a", "b", "c"], results: [step("found"), step("unknown"), step("unknown")] });
  assert.match(boxEndLine(many), /1,500 findings reported by the 1 step that answered; 2 steps gave no answer\./);
  // No recorded steps: what was reported is still counted, and nothing recorded and nothing reported is not a zero.
  assert.match(boxEndLine(boxRun({ findings: 7 })), /7 findings reported\./);
  assert.match(boxEndLine(boxRun({ findings: 0 })), /No step gave an answer/);
});

test("a step the program could not finish says so, then what to do, as a sentence of its own with the server's words (BX-5)", () => {
  const r = { title: "Code rules", words: "unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied", engine: "Opengrep", seconds: 31, advice: "Plan a run on a smaller folder." };
  assert.equal(boxStepLine(r), "Code rules (Opengrep): unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied, 31 s. Plan a run on a smaller folder.");
  // No advice: the line ends where it did.
  assert.equal(boxStepLine({ ...r, advice: undefined }), "Code rules (Opengrep): unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied, 31 s");
  assert.equal(boxStepLine({ ...r, advice: "" }), boxStepLine({ ...r, advice: undefined }));
  // The row offers "Plan another run" for a run with such a step, and for none other.
  const answered = { step: "secrets", status: "none_reported", title: "Secrets in files", words: "no findings reported" };
  const capped = { step: "sast", status: "unknown", reason: "output_cap", title: "Code rules", words: "unknown: ...", advice: "Plan a run on a smaller folder." };
  assert.equal(boxCanPlanAgain(boxRun({ results: [answered, capped] })), true);
  assert.equal(boxCanPlanAgain(boxRun({ results: [answered] })), false);
  assert.equal(boxCanPlanAgain(boxRun({ results: [{ ...capped, advice: "" }] })), false);
  assert.equal(boxCanPlanAgain(boxRun()), false);
  assert.equal(boxCanPlanAgain(undefined), false);
});

test("each plan or card refusal that has a place to fix it names where, and one that has none names nothing (BX-6, BX-9)", () => {
  assert.equal(boxFixFor("box_off"), "setting");
  for (const c of ["box_no_sandbox", "box_not_connected", "box_sandbox_ineligible", "box_unknown_sandbox"]) assert.equal(boxFixFor(c), "sandboxes", c);
  for (const c of ["box_unavailable", "box_bad_subdir", "box_several_sandboxes", "", undefined, "something_new"]) assert.equal(boxFixFor(c), "", String(c));
  // Every code the table names is a refusal the Go rules can send (the table is not a wish list).
  const src = readFileSync(new URL("../../../internal/secassess/box.go", import.meta.url), "utf8");
  const codes = new Set([...src.matchAll(/^\s*BoxRefusal[A-Za-z]*\s*=\s*"([a-z0-9_]+)"/gm)].map((m) => m[1]));
  for (const c of Object.keys(BOX_FIX)) assert.ok(codes.has(c), c);
  assert.equal(boxAnswered(undefined), 0);
  assert.equal(boxAnswered([{ status: "found" }, { status: "none_reported" }, { status: "unknown" }, { status: "not_run" }]), 2);
  assert.equal(boxSentence("a b"), "A b");
});

test("a step reads by its title everywhere, and the title table is the Go step table, both ways (BX-7)", () => {
  assert.equal(boxStepTitles(["sast", "secrets"], plan().steps), "Code rules and Secrets in files");
  assert.equal(boxStepTitles([], plan().steps), "no steps");
  assert.equal(boxStepTitles(["sast", "secrets"], undefined), "Code rules and Secrets in files", "the table answers where the plan was not read");
  assert.equal(boxStepTitle("later"), "later", "a step this build does not know reads as its id, never as nothing");
  const goSteps = readFileSync(new URL("../../../internal/secassess/box.go", import.meta.url), "utf8");
  const goTitles = Object.fromEntries([...goSteps.matchAll(/ID:\s*(Box[A-Za-z]+),\s*Title:\s*"([^"]+)"/g)].map((m) => [m[1], m[2]]));
  // The review step's id keeps its constant beside its code (box_review.go).
  const goIdSrc = goSteps + readFileSync(new URL("../../../internal/secassess/box_review.go", import.meta.url), "utf8");
  const goIds = Object.fromEntries([...goIdSrc.matchAll(/^\s*(Box[A-Za-z]+)\s+BoxStep\s*=\s*"([a-z_]+)"/gm)].map((m) => [m[1], m[2]]));
  const fromGo = Object.fromEntries(Object.entries(goTitles).map(([k, title]) => [goIds[k], title]));
  assert.deepEqual(BOX_STEP_TITLE, fromGo);
  assert.ok(Object.keys(fromGo).length >= 2, "the Go table was read");
});

test("every status the Go rules can give a step has a label", () => {
  const src = readFileSync(new URL("../../../internal/secassess/box_report.go", import.meta.url), "utf8");
  const statuses = [...src.matchAll(/^\s*BoxStatus[A-Za-z]*\s+BoxStatus\s*=\s*"([a-z_]+)"/gm)].map((m) => m[1]);
  assert.deepEqual([...statuses].sort(), Object.keys(BOX_STATUS_LABELS).sort());
  assert.equal(boxStatusLabel("found"), "reported");
  assert.equal(boxStatusLabel("something_new"), "something_new");
});

test("a step that is unknown or not run is a caution, never read as nothing found", () => {
  assert.equal(boxStatusTone("none_reported"), "neutral");
  for (const s of ["found", "unknown", "not_run"]) assert.equal(boxStatusTone(s), "warn", s);
  assert.equal(boxStepLine({ title: "Code rules", words: "unknown: the program failed", engine: "opengrep", version: "1.2.3", seconds: 40 }), "Code rules (opengrep 1.2.3): unknown: the program failed, 40 s");
  assert.equal(boxStepLine({ title: "Secrets in files", words: "no findings reported" }), "Secrets in files: no findings reported");
  assert.equal(
    boxStepLine({ title: "Code rules", words: "no findings reported; the program read 41 files, 120 were copied", engine: "Opengrep" }),
    "Code rules (Opengrep): no findings reported; the program read 41 files, 120 were copied",
  );
});

const importOf = (o: Partial<AssessImport> = {}): AssessImport => ({ at: "2026-12-07T10:00:00Z", outcome: "imported", prepared: 1500, findings: 1500, new: 1500, with_lineage: 0, ...o });

test("a box run's import that kept every result says nothing is left out, and one that did not says how many and why", () => {
  // Every finding is kept: 1500 prepared, 1500 recorded, nothing to say.
  assert.equal(boxLeftOutLine(importOf()), "");
  // An import that did not happen, or failed, has its own line elsewhere.
  for (const outcome of ["failed", "unavailable", "no_findings"]) assert.equal(boxLeftOutLine(importOf({ outcome, findings: 0 })), "", outcome);
  assert.equal(boxLeftOutLine(null), "");
  assert.equal(boxLeftOutLine(undefined), "");
  // A repeat of another result's rule, file and line, one with no place and one the parse could not read.
  assert.equal(
    boxLeftOutLine(importOf({ prepared: 1497, findings: 1497, prep_refused: { duplicate: 2, no_location: 1 }, dropped: 3 })),
    "The findings file held 1,503 results; 1,497 were imported. 6 were not: 2 repeated another result's rule, file and line, 1 had no place in the code, 3 could not be read.",
  );
  // A result the import itself refused when it recorded the file.
  assert.equal(
    boxLeftOutLine(importOf({ prepared: 1500, findings: 1499, refused: { outside_project_root: 1 } })),
    "The findings file held 1,500 results; 1,499 were imported. 1 was not: 1 named a place outside the project when recorded.",
  );
  // Whatever the closed reasons do not name is still counted, never lost.
  assert.equal(
    boxLeftOutLine(importOf({ prepared: 1500, findings: 1000 })),
    "The findings file held 1,500 results; 1,000 were imported. 500 were not: 500 past a limit of the import.",
  );
  // A reason the table does not know reads as itself.
  assert.match(boxLeftOutLine(importOf({ prepared: 4, findings: 3, prep_refused: { odd_new_reason: 1 } })), /1 odd new reason/);
  // Every reason the preparation and the import can give has a phrase of its own.
  const src = readFileSync(new URL("../../../internal/secassess/sarif.go", import.meta.url), "utf8");
  const reasons = [...src.matchAll(/p\.refuse\("([a-z_]+)"\)/g)].map((m) => m[1]);
  assert.ok(reasons.includes("duplicate") && reasons.includes("no_rule_id"), `read ${reasons.join(",")}`);
  for (const r of reasons) assert.ok(Object.prototype.hasOwnProperty.call(BOX_LEFT_OUT_REASONS, r), `no words for the refusal reason ${r}`);
});

test("a box step counts the findings it reported but did not use, so none is left out of its line", () => {
  assert.equal(
    boxStepLine({ title: "Code rules", words: "reported findings", ignored: 0, dropped: 1 }),
    "Code rules: reported findings, 1 reported finding was not used (the report says why)",
  );
  assert.equal(
    boxStepLine({ title: "Code rules", words: "unknown", ignored: 2, dropped: 3 }),
    "Code rules: unknown, 5 reported findings were not used (the report says why)",
  );
  assert.equal(boxStepLine({ title: "Code rules", words: "reported findings", ignored: 0, dropped: 0 }), "Code rules: reported findings");
});

test("a box step that did not read every file says how many and why, beside its status", () => {
  // The server's words carry the count ("in 9 of 12 files"); the line adds the reasons.
  assert.equal(
    boxStepLine({ title: "Secrets in files", words: "no findings reported in 9 of 12 files", skipped: { binary: 2, too_large: 1 } }),
    "Secrets in files: no findings reported in 9 of 12 files, 3 files were not read in full (2 binary, 1 over the size limit)",
  );
  assert.equal(
    boxStepLine({ title: "Code rules", words: "no findings reported in 38 of 40 files", engine: "Opengrep", version: "1.2.3", seconds: 40, skipped: { partially_parsed: 2 }, dropped: 1 }),
    "Code rules (Opengrep 1.2.3): no findings reported in 38 of 40 files, 40 s, 2 files were not read in full (2 not parsed in full by the program), 1 reported finding was not used (the report says why)",
  );
  assert.equal(boxSkippedLine({ unreadable: 1 }), "1 file was not read in full (1 not plain files, or changed while read)");
  // Nothing skipped, or nothing said: the line is as it was.
  assert.equal(boxSkippedLine(undefined), "");
  assert.equal(boxSkippedLine({}), "");
  assert.equal(boxSkippedLine({ binary: 0 }), "");
  assert.equal(boxStepLine({ title: "Secrets in files", words: "no findings reported", skipped: {} }), "Secrets in files: no findings reported");
  // A reason the table does not hold reads as itself, and a count is shown whatever it is.
  assert.equal(boxSkippedLine({ odd_new_reason: 1500 }), "1,500 files were not read in full (1,500 odd new reason)");
});

test("every reason the Go step code can give for a file it did not read has a phrase", () => {
  const src = readFileSync(new URL("../../../internal/secassess/box_skip.go", import.meta.url), "utf8");
  const ids = [...src.matchAll(/^\s*BoxSkip[A-Za-z]*\s*=\s*"([a-z_]+)"/gm)].map((m) => m[1]);
  assert.ok(ids.length >= 4, `read ${ids.join(",")}`);
  assert.deepEqual([...ids].sort(), Object.keys(BOX_SKIP_WORDS).sort());
});

test("the card treats a box run as Observer-run: its states, its place and its polling are its own", () => {
  assert.equal(assessModeTone({ launchable: true, sandbox: "na", mode: "Run by superbased, in a box", box: true }), "info");
  const base = { state: "running", phase: "started", box: boxRun({ phase: "running" }) } as unknown as Pick<AssessRun, "state" | "phase"> & { box: BoxRun };
  assert.equal(assessRunState(base).label, "scanning in a box");
  assert.match(assessRunState(base).next, /Stop ends the run, deletes the box/);
  assert.equal(assessRunState({ ...base, state: "interrupted" }).label, "interrupted");
  assert.match(assessRunState({ ...base, state: "interrupted" }).next, /box was deleted/);
  // A box run that ended with a report and no findings file is a written report, never the agent's "report ready" in the success colour
  // (the box may have scanned nothing), and one whose files were deleted says so without an agent or a terminal in it (BX-1, BX-3).
  const ready = assessRunState({ ...base, state: "report_ready" });
  assert.equal(ready.label, "report written");
  assert.equal(ready.tone, "neutral");
  assert.doesNotMatch(ready.next, /agent|terminal|has not written/i);
  assert.match(ready.next, /Read the report/);
  assert.match(ready.next, /nothing to import/);
  const gone = assessRunState({ ...base, state: "ended_empty", end_why: "terminal_gone" });
  assert.equal(gone.label, "result files gone");
  assert.equal(gone.tone, "neutral");
  assert.doesNotMatch(gone.next, /agent|terminal|session/i);
  assert.match(gone.next, /Delete evidence/);
  assert.match(gone.next, /findings already imported stay/i);
  // The same state on a run that has no box keeps the agent's words.
  assert.equal(assessRunState({ state: "report_ready", phase: "started" }).label, "report ready");
  assert.match(assessRunState({ state: "ended_empty", phase: "started", end_why: "terminal_gone" }).next, /The agent wrote nothing/);
  // The same state on a run that has no box keeps the LLM red team's words.
  assert.equal(assessRunState({ state: "running", phase: "started" }).label, "sending attacks");
  assert.equal(assessRunWhere({ sandboxed: false, backend: "", target: "", box: boxRun() } as never), "");
  assert.equal(assessPolling({ runs: [{ state: "running", box: boxRun({ phase: "running" }) } as unknown as AssessRun] }), true);
  assert.equal(assessPolling({ runs: [{ state: "findings_ready", box: boxRun() } as unknown as AssessRun] }), true);
  assert.equal(assessPolling({ runs: [{ state: "imported", box: boxRun() } as unknown as AssessRun] }), false);
});

test("every box refusal the Go rules can send has words that say nothing was copied or why not", () => {
  // The rules keep their codes beside their code: the plan's and the posture's (box.go), the extra hosts' and the review's.
  const src = ["box.go", "box_hosts.go", "box_review.go"].map((f) => readFileSync(new URL(`../../../internal/secassess/${f}`, import.meta.url), "utf8")).join("\n");
  const codes = [...src.matchAll(/^\s*BoxRefusal[A-Za-z]*\s*=\s*"([a-z0-9_]+)"/gm)].map((m) => m[1]);
  assert.ok(codes.length >= 40, `read ${codes.length} codes`);
  for (const c of codes) {
    assert.ok(Object.prototype.hasOwnProperty.call(ASSESS_REFUSALS, c), c);
    assert.match(ASSESS_REFUSALS[c].words, /copy|copied|made|deleted|Tick that|Choose|Connect|Wait|Read the plan/i, c);
  }
});

test("no sentence the box screens print reads as a clearance", () => {
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  const strings: string[] = [
    BOX_HELD_WORDS,
    boxEndLine(boxRun()),
    boxEndLine(boxRun({ phase: "running" })),
    boxEndLine(boxRun({ stop_words: "the box got more network or less isolation than asked, so it was deleted before any file went in" })),
    boxCleanupLine(boxRun())?.text ?? "",
    boxCleanupLine(boxRun({ boxes_gone: false, box_leftover: true }))?.text ?? "",
    boxLeftOutLine(importOf({ prepared: 1497, findings: 1497, prep_refused: { duplicate: 2, no_location: 1 }, dropped: 3 })),
    boxLeftOutLine(importOf({ prepared: 1500, findings: 1499, refused: { outside_project_root: 1 } })),
    boxLeftOutLine(importOf({ prepared: 1500, findings: 1000 })),
    ...Object.values(BOX_LEFT_OUT_REASONS),
    boxStepLine({ title: "Code rules", words: "reported findings", ignored: 2, dropped: 3 }),
    boxStepLine({ title: "Secrets in files", words: "no findings reported in 9 of 12 files", skipped: { binary: 2, too_large: 1 } }),
    boxStepLine({ title: "Code rules", words: "3 reported in 38 of 40 files", skipped: { partially_parsed: 2 } }),
    boxStepLine({ title: "Secrets in files", words: "unknown: part of the files could not be read in full, so the result is not counted (1 of 4 files read)", skipped: { unreadable: 2, binary: 1 } }),
    ...Object.values(BOX_SKIP_WORDS),
    boxPostureLine({ network: "none", isolation: "hw_vm", accepted: true })?.text ?? "",
    boxPostureLine({ accepted: false, reason: "The sandbox did not say which network." })?.text ?? "",
    boxCopyLine(boxRun()),
    ...boxSettingsLines(plan().settings, plan().steps),
    boxIsolationHint("userspace_kernel"),
    boxIsolationHint("hw_vm"),
    boxFoundLine(boxRun({ findings: 0, results: [{ step: "x", status: "unknown", title: "T", words: "w" }, { step: "y", status: "none_reported", title: "T", words: "w" }] })),
    boxFoundLine(boxRun({ findings: 0, results: [{ step: "x", status: "not_run", title: "T", words: "w" }] })),
    boxProgress({ planned: ["a", "b"], done: 2, phase: "ended", results: [{ status: "unknown" }, { status: "none_reported" }] }).text,
    boxStepLine({ title: "Code rules", words: "unknown: the program printed more than 32 MiB, so none of its findings are listed here", advice: "Plan a run on a smaller folder." }),
    boxRowNote(plan().rows[1]),
    boxRowNote({ id: "c", label: "Gamma", eligible: true, connected: false, chosen: false }),
    BOX_UNAVAILABLE_FALLBACK,
    ...Object.entries(ASSESS_REFUSALS).filter(([k]) => k.startsWith("box_")).map(([, v]) => v.words),
  ];
  for (const s of strings) assert.doesNotMatch(s, banned, s);
});

// ---- the run box, the repository, the model review and the extra hosts ----


const goExtra = [
  { host: "proxy.golang.org", box: "run", group: "go", why: "Go modules for your tests" },
  { host: "sum.golang.org", box: "run", group: "go", why: "Go modules for your tests" },
];
const gitExtra = { host: "gitlab.com", box: "fetch", group: "git", why: "to fetch your repository from GitLab" };
const prof = (over: Partial<BoxProfile> = {}): BoxProfile => ({ name: "assess-run", known: true, exists: true, network: "limited", hosts: ["registry.npmjs.org", "proxy.golang.org"], words: "w", ...over });
const f = (over: Partial<BoxForm> = {}): BoxForm => ({ ...BOX_FORM_EMPTY, ...over });
const provider = (over: Record<string, unknown> = {}) => ({ id: "openai", title: "OpenAI", host: "api.openai.com", models: [], key: "ready", key_words: "", profile: prof({ name: "assess-review-openai", exists: false }), can_offer_profile: true, ...over });

test("the plan address sends what the chosen steps use and nothing a step does not use", () => {
  const empty = new URL(boxPlanPath("h1", BOX_FORM_EMPTY, "n1"), "http://x").searchParams;
  for (const k of ["test_command", "app_start", "repo_url", "review_model", "no_extra_hosts", "run_confirm"]) assert.equal(empty.has(k), false, k);
  // Steps left to the setting send what is typed; the server's rules say which of it a step takes.
  const typed = new URL(boxPlanPath("h1", f({ testCommand: " go test ./... ", runConfirm: true, noExtraHosts: true }), "n2"), "http://x").searchParams;
  assert.equal(typed.get("test_command"), "go test ./...");
  assert.equal(typed.get("run_confirm"), "1");
  assert.equal(typed.get("no_extra_hosts"), "1");
  // Steps the person chose without tests, dast or review send none of their inputs.
  const scanOnly = new URL(boxPlanPath("h1", f({ steps: ["sast"], testCommand: "go test", appStart: "x", appPort: "1", reviewProvider: "openai", reviewModel: "m", reviewConfirm: true, runConfirm: true, dastAccept: true }), "n3"), "http://x").searchParams;
  for (const k of ["test_command", "app_start", "app_port", "review_model", "review_confirm", "run_confirm", "dast_accept"]) assert.equal(scanOnly.has(k), false, k);
  assert.equal(scanOnly.get("steps"), "sast");
  // A repository source sends its address and commit; the folder source sends neither.
  const repo = new URL(boxPlanPath("h1", f({ source: "repo", repoUrl: "https://github.com/o/r", commit: "a".repeat(40) }), "n4"), "http://x").searchParams;
  assert.equal(repo.get("repo_url"), "https://github.com/o/r");
  assert.equal(repo.get("commit"), "a".repeat(40));
  const folder = new URL(boxPlanPath("h1", f({ source: "folder", repoUrl: "https://github.com/o/r", commit: "a".repeat(40) }), "n5"), "http://x").searchParams;
  assert.equal(folder.has("repo_url"), false);
  assert.equal(folder.has("commit"), false);
  // The review model is sent only as provider:model, and its tick only with it.
  const review = new URL(boxPlanPath("h1", f({ steps: ["review"], reviewProvider: "openai", reviewModel: "gpt-5-mini", reviewConfirm: true }), "n6"), "http://x").searchParams;
  assert.equal(review.get("review_model"), "openai:gpt-5-mini");
  assert.equal(review.get("review_confirm"), "1");
  const half = new URL(boxPlanPath("h1", f({ steps: ["review"], reviewProvider: "openai", reviewConfirm: true }), "n7"), "http://x").searchParams;
  assert.equal(half.has("review_model"), false);
  assert.equal(half.has("review_confirm"), false);
});

test("the step helpers tell the run steps and the review apart, and the model parameter needs both halves", () => {
  assert.equal(boxRunsCode(["sast", "tests"]), true);
  assert.equal(boxRunsCode(["dast"]), true);
  assert.equal(boxRunsCode(["sast", "secrets", "review"]), false);
  assert.equal(boxReviews(["review"]), true);
  assert.equal(boxReviews(["sast"]), false);
  assert.equal(boxReviewModelParam({ reviewProvider: " openai ", reviewModel: " gpt-5-mini " }), "openai:gpt-5-mini");
  assert.equal(boxReviewModelParam({ reviewProvider: "openai" }), "");
  assert.equal(boxReviewModelParam({ reviewModel: "gpt-5-mini" }), "");
});

test("the launch body echoes what the plan read and sets a tick only when the plan carried it", () => {
  const p = plan({ request: { steps: ["tests", "review"], subdir: "", sandbox: "alpha", test_command: "go test ./...", run_confirm: true, review_model: "openai:gpt-5-mini", review_confirm: true, repo_url: "https://github.com/o/r", commit: "a".repeat(40), no_extra_hosts: true } });
  const body = boxLaunchBody("h1", "0123456789abcdef", p) as { box: Record<string, unknown> };
  assert.equal(body.box.consent, true);
  assert.equal(body.box.test_command, "go test ./...");
  assert.equal(body.box.run_confirm, true);
  assert.equal(body.box.review_model, "openai:gpt-5-mini");
  assert.equal(body.box.review_confirm, true);
  assert.equal(body.box.repo_url, "https://github.com/o/r");
  assert.equal(body.box.no_extra_hosts, true);
  assert.equal("dast_accept" in body.box, false);
  assert.equal("app_start" in body.box, false);
  // A plan whose request carries none of them sends none.
  const plain = boxLaunchBody("h1", "0123456789abcdef", plan()) as { box: Record<string, unknown> };
  for (const k of ["test_command", "run_confirm", "dast_accept", "repo_url", "commit", "review_model", "review_confirm", "no_extra_hosts"]) assert.equal(k in plain.box, false, k);
});

test("a change to the repository, the review model, the test command or the extra hosts clears the ticked confirmation", () => {
  const base = plan({ scope: "s", provider: "Alpha", minutes: 15 });
  const key = (rq: Partial<BoxPlan["request"]>) => boxConfirmKey("h1", { ...base, request: { ...base.request, ...rq } });
  const k0 = key({});
  for (const rq of [{ repo_url: "https://github.com/o/r" }, { commit: "a".repeat(40) }, { review_model: "openai:gpt-5-mini" }, { test_command: "go test" }, { app_start: "python3 app.py" }, { no_extra_hosts: true }]) assert.notEqual(key(rq), k0, JSON.stringify(rq));
});

test("what the chosen steps still need is said in one sentence, in the order the page shows it", () => {
  const box = plan({ steps: [
    { id: "sast", title: "Code rules", where: "scan_box", words: "", selected: true, runs: true },
    { id: "tests", title: "Tests", where: "run_box", words: "", selected: false, runs: true },
    { id: "dast", title: "App scan", where: "run_box", words: "", selected: false, runs: true },
    { id: "review", title: "Model review", where: "review_box", words: "", selected: false, runs: true },
  ], review: { providers: [provider({ profile: prof({ name: "p", exists: true }), can_offer_profile: false }) as never], limits: [] } });
  assert.equal(boxWaitingFor(undefined, BOX_FORM_EMPTY), "");
  assert.equal(boxWaitingFor(box, BOX_FORM_EMPTY), "");
  assert.equal(boxWaitingFor(box, f({ steps: ["tests"] })), "Type the test command.");
  assert.equal(boxWaitingFor(box, f({ steps: ["tests"], testCommand: "go test" })), "Tick that your project's code runs in a box.");
  assert.equal(boxWaitingFor(box, f({ steps: ["tests"], testCommand: "go test", runConfirm: true })), "");
  assert.equal(boxWaitingFor(box, f({ steps: ["dast"] })), "Type how to start the app and its port.");
  assert.equal(boxWaitingFor(box, f({ steps: ["dast"], appStart: "x", appPort: "1", runConfirm: true })), "Tick that you accept an active scan of the app inside the box.");
  assert.equal(boxWaitingFor(box, f({ source: "repo" })), "Type the repository address and the full commit.");
  assert.equal(boxWaitingFor(box, f({ source: "repo", repoUrl: "https://github.com/o/r", commit: "a".repeat(40) })), "");
  assert.equal(boxWaitingFor(box, f({ steps: ["review"] })), "Choose the provider of the model that writes the review.");
  assert.equal(boxWaitingFor(box, f({ steps: ["review"], reviewProvider: "openai" })), "Choose or type the model that writes the review.");
  assert.equal(boxWaitingFor(box, f({ steps: ["review"], reviewProvider: "openai", reviewModel: "m" })), "Tick that the selected files go to api.openai.com.");
  assert.equal(boxWaitingFor(box, f({ steps: ["review"], reviewProvider: "openai", reviewModel: "m", reviewConfirm: true })), "");
});

test("a waiting-for sentence keeps Start from the button, ahead of the plan's own reason only when the plan is otherwise fine", () => {
  const ready = { hasProject: true, plan: plan({ scope: "s" }), planOk: true, reading: false, confirmed: true, noSteps: false };
  assert.equal(boxStartBlocked(ready), "");
  assert.equal(boxStartBlocked({ ...ready, waitingFor: "Type the test command." }), "Type the test command.");
});

test("the extra hosts are the closed four, each with its reason, and a host list is noted only where it holds one", () => {
  assert.deepEqual([...BOX_EXTRA_HOSTS], ["proxy.golang.org", "sum.golang.org", "gitlab.com", "bitbucket.org"]);
  for (const h of BOX_EXTRA_HOSTS) assert.ok(BOX_EXTRA_HOST_WHY[h], h);
  assert.equal(boxIsExtraHost(" Proxy.Golang.org "), true);
  assert.equal(boxIsExtraHost("github.com"), false);
  assert.equal(boxExtraHostsNote(["github.com", "registry.npmjs.org"]), "");
  assert.equal(boxExtraHostsNote(undefined), "");
  const note = boxExtraHostsNote(["PROXY.golang.org", "sum.golang.org", "gitlab.com", "proxy.golang.org"]);
  assert.match(note, /^Allowed: proxy\.golang\.org, sum\.golang\.org \(Go modules for your tests\); gitlab\.com \(to fetch your repository from GitLab\)\./);
  assert.match(note, /switch them off for one run in its plan, or for every run in Settings, Code security\./);
});

test("the hosts a box reaches are its profile's, without an extra host this run does not allow", () => {
  const hosts = ["registry.npmjs.org", "proxy.golang.org", "gitlab.com"];
  const on = { extra_hosts: { on: true, allowed: [...goExtra, gitExtra], words: "" } };
  assert.deepEqual(boxReachedHosts(on, "run", hosts), ["registry.npmjs.org", "proxy.golang.org"]);
  assert.deepEqual(boxReachedHosts(on, "fetch", hosts), ["registry.npmjs.org", "gitlab.com"]);
  const off = { extra_hosts: { on: false, allowed: [], words: "" } };
  assert.deepEqual(boxReachedHosts(off, "run", hosts), ["registry.npmjs.org"]);
  assert.deepEqual(boxReachedHosts({}, "run", undefined), []);
  assert.equal(boxExtraHostsWords({}), "");
  assert.equal(boxExtraHostsWords({ extra_hosts: { on: true, allowed: [], words: "No extra hosts: every box reaches only its strict list." } }), "No extra hosts: every box reaches only its strict list.");
});

test("the run box and the fetch box say what they reach, and a repository box reaches no host the profile does not list", () => {
  assert.equal(boxRunReachWords({ run: prof({ network: "open" }), extra_hosts: undefined }), "The run box reaches the whole internet, because its profile allows it.");
  assert.equal(boxRunReachWords({ run: prof({ hosts: [] }), extra_hosts: undefined }), "The run box reaches no host.");
  assert.equal(boxRunReachWords({ run: prof(), extra_hosts: { on: true, allowed: goExtra, words: "" } }), "The run box reaches only registry.npmjs.org, proxy.golang.org.");
  assert.match(boxFetchWords({ fetch: prof({ name: "assess-fetch", hosts: ["github.com"] }), extra_hosts: undefined }), /^Observer fetches that commit in a box that reaches only github\.com, brings the files back, deletes that box, then copies them into the scan box, which has no network\./);
  assert.match(boxFetchWords({ fetch: undefined, extra_hosts: undefined }), /a box that reaches only the git hosts you listed/);
});

test("a profile is missing only when a box of the plan needs it and the plan read it", () => {
  const run = prof({ exists: false });
  const fetch = prof({ name: "assess-fetch", exists: false });
  assert.deepEqual(boxProfilesMissing({ run_box: true, run, fetch_box: true, fetch }).map((p) => p.name), ["assess-run", "assess-fetch"]);
  assert.deepEqual(boxProfilesMissing({ run_box: false, run, fetch_box: true, fetch }).map((p) => p.name), ["assess-fetch"]);
  // Unread is not missing; present is not missing.
  assert.deepEqual(boxProfilesMissing({ run_box: true, run: { ...run, known: false }, fetch_box: true, fetch: prof({ name: "assess-fetch" }) }), []);
  assert.deepEqual(boxProfilesMissing({}), []);
});

test("the review provider is the one the form picked, a free-only provider is never offered, and a profile offer needs the review step", () => {
  const box = { review: { providers: [provider() as never, provider({ id: "gemini", title: "Gemini", free: true }) as never], limits: [] } };
  assert.equal(boxReviewProvider(box, { reviewProvider: "openai" })?.title, "OpenAI");
  assert.equal(boxReviewProvider(box, { reviewProvider: "" }), undefined);
  assert.deepEqual(boxReviewChoices(box).map((p) => p.id), ["openai"]);
  assert.equal(boxReviewProfileOffer(box, { reviewProvider: "openai", steps: ["review"] })?.id, "openai");
  assert.equal(boxReviewProfileOffer(box, { reviewProvider: "openai", steps: ["sast"] }), undefined);
  assert.equal(boxReviewProfileOffer(box, { reviewProvider: "", steps: ["review"] }), undefined);
  assert.equal(boxReviewProfileOffer({ review: { providers: [provider({ can_offer_profile: false }) as never], limits: [] } }, { reviewProvider: "openai", steps: ["review"] }), undefined);
});

test("what creating the profiles did is said per profile, with the hosts the organization's network list left out", () => {
  assert.equal(boxProfileOfferWords(undefined), "");
  assert.equal(boxProfileOfferWords([{ name: "assess-run", created: true }]), "assess-run: created.");
  assert.equal(boxProfileOfferWords([{ name: "assess-run", existed: true }]), "assess-run: was already there.");
  assert.equal(boxProfileOfferWords([{ name: "assess-run", problem: "the sandbox refused it" }]), "assess-run: the sandbox refused it");
  assert.equal(boxProfileOfferWords([{ name: "assess-fetch", created: true, left: ["gitlab.com"] }]), "assess-fetch: created without gitlab.com, which your organization's network list does not allow. A box from it reaches only the other hosts.");
  assert.match(boxProfileOfferWords([{ name: "assess-run", updated: true, added: ["proxy.golang.org"], left: ["sum.golang.org"] }]), /^assess-run: was already there; added proxy\.golang\.org\. A run uses each only where it applies, and you can switch them off\. Left out sum\.golang\.org, which your organization's network list does not allow\.$/);
  assert.equal(boxProfileOfferWords([{ name: "a", existed: true, left: ["x.com"] }]), "a: was already there; it does not reach x.com, which your organization's network list does not allow.");
});

test("a run row says where a repository's files came from, with a short commit, and the extra hosts only as the run knew them", () => {
  assert.equal(boxSourceLine({ source: "folder" }), "");
  assert.equal(boxSourceLine({}), "");
  assert.equal(boxSourceLine({ source: "repository", repo: "https://github.com/o/r", commit: "0123456789abcdef0123456789abcdef01234567" }), "Files fetched from https://github.com/o/r at commit 0123456789ab, in a box that reached only the git hosts.");
  assert.equal(boxSourceLine({ source: "repository" }), "Files fetched from a repository, in a box that reached only the git hosts.");
  assert.equal(boxRunWhere({ provider: "Alpha", source: "repository", repo: "https://github.com/o/r" }), "Run by superbased · in a box on Alpha · repository https://github.com/o/r");
  assert.equal(boxRunWhere({ provider: "Alpha", subdir: "api", source: "folder" }), "Run by superbased · in a box on Alpha · folder api");
  assert.equal(boxExtraHostsRunLine({ extra_hosts: [gitExtra] }), "Extra hosts beyond the strict list that this run allowed: gitlab.com (to fetch your repository from GitLab).");
  assert.equal(boxExtraHostsRunLine({ extra_hosts_off: true, more: [{ network: "limited", accepted: true }] }), "Extra hosts were switched off for this run: every box reached only its strict list.");
  // A single-box run has nothing to say about extra hosts.
  assert.equal(boxExtraHostsRunLine({ extra_hosts_off: true }), "");
  assert.equal(boxExtraHostsRunLine({}), "");
});

test("each further box's reading names the box, and the run's cleanup line counts every box", () => {
  const lines = boxMorePostureLines([
    { box: "run", network: "limited", accepted: true },
    { box: "fetch", network: "internet", accepted: false, reason: "wider than asked" },
    { box: "review", network: "limited", accepted: true },
  ]);
  assert.equal(lines.length, 3);
  assert.match(lines[0].text, /^Run box: the sandbox reported the box as: network limited\./);
  assert.match(lines[1].text, /^Fetch box: /);
  assert.equal(lines[1].tone, "danger");
  assert.match(lines[2].text, /^Review box: /);
  assert.deepEqual(boxMorePostureLines(undefined), []);
  assert.equal(boxCleanupLine({ phase: "ended", boxes_gone: true, box_leftover: false, more: [{ network: "limited", accepted: true }] })?.text, "Every box was deleted.");
  assert.equal(boxCleanupLine({ phase: "ended", boxes_gone: true, box_leftover: false })?.text, "The box was deleted.");
});

test("a review step's line names the model, its cost and the host it was sent to, and reads no clearance", () => {
  const line = boxStepLine({ title: "Model review", words: "2 comments", model: "openai/gpt-5-mini", cost_words: "cost 0.02 USD", host_words: "sent to api.openai.com" });
  assert.match(line, /^Model review \(model openai\/gpt-5-mini\): 2 comments/);
  assert.match(line, /cost 0\.02 USD/);
  assert.match(line, /sent to api\.openai\.com/);
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  assert.doesNotMatch(line, banned);
});
