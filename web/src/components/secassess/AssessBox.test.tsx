// Component tests of the box assessment's screens (lane P4-BOXASSESS), rendered
// with react-dom/server under node's test runner (scripts/test-components.mjs, no
// DOM): the plan dialog (the project, the steps, the sandbox rows with the reason
// a row cannot run it, who receives the copy and how big it is, the sentences the
// person ticks, the reason Start waits) and a box run's row (the live count, the
// steps in the server's words, what the box was read back as, where the box ended
// up). A click cannot be simulated here; what a click does is the pure functions of
// src/lib/secAssessBox.test.ts.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { BoxHostsSection, BoxMinutesLine, BoxProfilesSection, BoxReviewSection, BoxRunInputs, BoxSourceSection } from "@/components/secassess/AssessBoxExtra";
import { AssessBoxPlan } from "@/components/secassess/AssessBoxPlan";
import { AssessRunsList } from "@/components/secassess/AssessRunsList";
import { KindRow, SecAssessCard } from "@/components/secassess/SecAssessCard";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";
import type { SecurityProject } from "@/lib/codeSecurity";
import { ASSESS_LIST_PATH, type AssessKind, type AssessList, type AssessPlan, type AssessRun } from "@/lib/secAssess";
import { clearanceRegExp, parseClearanceList } from "@/lib/secAssessBanned";
import { BOX_FORM_EMPTY, boxPlanPath, type BoxForm, type BoxPlan, type BoxProfile, type BoxRun } from "@/lib/secAssessBox";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

// The links go through the governance gate: an unmanaged machine shows them.
const GOVERNANCE_PATH = buildUrl("/api/governance");
const lists = { hidden_sections: [], read_only_sections: [], hidden_settings: [], read_only_settings: [] };
await apiCache.fetch(GOVERNANCE_PATH, async () => ({ active: false, state: "no_grant", version: 0, notice: {}, ...lists }));

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

const boxKind: AssessKind = {
  id: "box_assessment",
  title: "Scan this code in a sandbox box",
  summary: "A copy of this project is scanned inside a box on a remote sandbox you chose.",
  mode: "Run by superbased, in a box",
  launchable: true,
  sandbox: "na",
  target: "none",
  files: ["report.md", "findings.sarif"],
  note: "Observer copies the files of this project that its upload rules allow.",
  box: true,
};

const project = { project_root_hash: "h1", name: "ledger", root_path: "/home/u/ledger", active: true } as SecurityProject;

const boxBlock: BoxPlan = {
  enabled: true,
  available: true,
  steps: [
    { id: "sast", title: "Code rules", engine: "opengrep", where: "scan_box", words: "Runs inside the box on the copy.", selected: true, runs: true },
    { id: "secrets", title: "Secrets in files", where: "daemon", words: "Runs on this machine and sends nothing.", selected: true, runs: true },
  ],
  rows: [
    { id: "alpha", label: "Alpha Sandbox", eligible: true, connected: true, minutes: 40, chosen: true },
    { id: "beta", label: "Beta Sandbox", eligible: false, code: "box_sandbox_ineligible", reason: "It cannot report the network a box really got.", connected: true, chosen: false },
  ],
  request: { steps: ["sast", "secrets"], subdir: "", sandbox: "alpha" },
  provider: "Alpha Sandbox",
  upload: { files: 412, bytes: 3_250_000, excluded: 17 },
  scope: "scope-key-1",
  minutes: 15,
  consent: [
    "a copy of the project ledger leaves this machine for the sandbox provider Alpha Sandbox: 412 files, 3.1 MiB.",
    "The box is deleted when the run ends, however it ends.",
  ],
  settings: { min_isolation: "hw_vm", steps: ["sast", "secrets"], scan_minutes: 15 },
  limits: ["A scan finds what its rules describe, in the files it was given."],
  stop_words: [],
};

function planOf(over: Partial<AssessPlan> = {}, box: Partial<BoxPlan> = {}): AssessPlan {
  return {
    confirm_token: "tok",
    run_id: "20261207-ab12cd",
    kind: boxKind,
    project: { project_root_hash: "h1", name: "ledger", root_path: "/home/u/ledger", on_disk: true },
    ok: true,
    target_typed: false,
    candidates: [],
    boundary: [],
    allowed_tools: null,
    seeds: {},
    box: { ...boxBlock, ...box },
    ...over,
  } as AssessPlan;
}

async function open(plan: AssessPlan, key: string): Promise<string> {
  await apiCache.fetch(boxPlanPath("h1", BOX_FORM_EMPTY, key), async () => plan);
  return render(<AssessBoxPlan kind={boxKind} projects={[project]} onClose={() => {}} readKey={key} />);
}

test("the plan names who receives the copy and how big it is, shows the consent sentences and has not ticked anything", async () => {
  const html = await open(planOf(), "p1");
  const t = text(html);
  assert.match(html, /data-testid="assess-box-plan"/);
  // The copy and the box's lifetime are said once, in the sentences the person ticks (BX-12): no lead line says them first.
  assert.doesNotMatch(html, /data-testid="assess-box-upload"/);
  assert.doesNotMatch(t, /A copy of the project goes to Alpha Sandbox/);
  assert.doesNotMatch(t, /The box may live at most 15 minutes/);
  assert.equal((t.match(/412 files/g) ?? []).length, 1, t);
  // The first sentence starts with a capital like the others.
  assert.match(t, /(^| )A copy of the project ledger leaves this machine for the sandbox provider Alpha Sandbox: 412 files, 3\.1 MiB\./);
  assert.doesNotMatch(html, /<li>a copy of/);
  assert.match(t, /I understand that a copy of this project leaves this machine for Alpha Sandbox, and I start this run\./);
  // Nothing is ticked, so Start waits and says why, beside the button.
  assert.doesNotMatch(html, /type="checkbox"[^>]*data-testid="assess-box-confirm"[^>]*checked/);
  assert.match(html, /Tick the confirmation to start\./);
  assert.match(html, /<button[^>]*disabled=""[^>]*>[^<]*(<[^>]*>)*[^<]*Start the box run/);
});

test("the plan lists the steps, the folder field, each sandbox with the reason one cannot run it, and the settings in force", async () => {
  const html = await open(planOf(), "p2");
  const t = text(html);
  assert.match(t, /Code rules/);
  assert.match(t, /Runs inside the box on the copy\./);
  assert.match(t, /Secrets in files/);
  assert.match(t, /Only this folder \(optional\)/);
  assert.match(t, /Alpha Sandbox, 40 box-minutes left today/);
  // A closed picker shows only its options, so the option is short and the reason is a line of the page beside it, with the way to fix it (BX-6).
  assert.match(t, /Beta Sandbox: cannot run this/);
  assert.doesNotMatch(t, /Beta Sandbox: cannot run this\. It cannot report/);
  assert.match(html, /data-testid="assess-box-row-notes"/);
  assert.match(html, /<li[^>]*data-testid="assess-box-row-note"[^>]*>It cannot report the network a box really got\.<\/li>/);
  assert.match(html, /data-testid="assess-box-sandbox-link"/);
  assert.match(t, /Open Hosted sandboxes/);
  assert.match(t, /Let superbased choose/);
  assert.match(t, /The box must be at least as isolated as: Hardware virtual machine\./);
  // The one sentence under it: the default may need a plan or tier, what happens if it does not, where to lower it; in words, with no key and no command.
  assert.match(t, /Hardware virtual machine boxes may need a plan or tier on the sandbox that offers them, and if yours does not the run ends before any file is copied; to accept a box with less, open the setting below and lower it to User-space kernel or Container\./);
  assert.doesNotMatch(t, /security\.assessments|observer config|userspace_kernel|hw_vm/);
  // The steps a run names when it names none, by their titles.
  assert.match(t, /A run that names no steps does: Code rules and Secrets in files\./);
  assert.match(t, /What this measures and what it does not/);
  assert.match(t, /A scan finds what its rules describe/);
});

test("a step that will not run says why on the plan", async () => {
  const steps = boxBlock.steps.map((s) => (s.id === "sast" ? { ...s, runs: false, reason: "The program is not installed on this machine." } : s));
  const t = text(await open(planOf({}, { steps }), "p3"));
  assert.match(t, /Will not run: The program is not installed on this machine\./);
});

test("a refused plan shows the server's sentence beside Start and offers no confirmation", async () => {
  const html = await open(planOf({ ok: false, code: "box_posture_unknown", reason: "No sandbox that can run the box assessment is set up." }, { provider: undefined, consent: [], scope: "" }), "p4");
  const t = text(html);
  assert.match(t, /No sandbox that can run the box assessment is set up\./);
  assert.doesNotMatch(html, /data-testid="assess-box-confirm"/);
  assert.doesNotMatch(t, /What leaves this machine/);
});

test("with the switch off the plan says nothing is made or copied and links the setting", async () => {
  const html = await open(planOf({ ok: false, code: "box_off", reason: "The box assessment is off." }, { enabled: false, consent: [], scope: "" }), "p5");
  assert.match(html, /data-testid="assess-box-off"/);
  assert.match(text(html), /No box is made and no file leaves this machine while it is off\./);
  assert.match(html, /data-setting="security\.assessments\.box_enabled"/);
  assert.doesNotMatch(html, /data-testid="assess-box-steps"/);
  assert.doesNotMatch(html, /data-testid="assess-box-confirm"/);
});

test("a dashboard with no box runner says so once, in the note, and the footer points at it", async () => {
  const reason = "This dashboard cannot run a box assessment: the box runner is not part of this process. Open the dashboard the Observer daemon serves.";
  const html = await open(planOf({ ok: false, code: "box_unavailable", reason }, { available: false }), "p6");
  const t = text(html);
  assert.equal((t.match(/This dashboard cannot run a box assessment/g) ?? []).length, 1, t);
  assert.match(html, /data-testid="assess-box-unavailable"/);
  assert.match(t, /Open the dashboard the Observer daemon serves\./);
  assert.doesNotMatch(t, /observer start/);
  assert.match(t, /Nothing can start here\. The reason is in the note above\./);
  assert.doesNotMatch(html, /data-testid="assess-box-steps"/);
  // The note comes before the long introduction, where the reader is.
  assert.ok(html.indexOf('data-testid="assess-box-unavailable"') < html.indexOf("A copy of this project is scanned inside a box"), "the note is below the introduction");
});

test("with the switch off the note comes before the introduction, not below it (BX-12)", async () => {
  const html = await open(planOf({ ok: false, code: "box_off", reason: "The box assessment is off." }, { enabled: false, consent: [], scope: "" }), "p5b");
  assert.ok(html.indexOf('data-testid="assess-box-off"') < html.indexOf("A copy of this project is scanned inside a box"), "the off note is below the introduction");
});

test("with no hosted sandbox connected the body says so with the link, and the footer reason links to the same place (BX-6)", async () => {
  const reason = "No sandbox that can run the box assessment is set up: connect a hosted sandbox row that can make a box with no network and report what it made (Terminals > Settings > Hosted sandboxes).";
  const html = await open(planOf({ ok: false, code: "box_no_sandbox", reason }, { rows: [], provider: undefined, consent: [], scope: "" }), "p7");
  const t = text(html);
  assert.match(html, /data-testid="assess-box-no-rows"/);
  assert.match(t, /No hosted sandbox is connected on this machine\./);
  assert.doesNotMatch(t, /offered by this build/);
  assert.match(html, /data-testid="assess-box-sandbox-link"/);
  // The reason beside Start has its own link to the fix.
  assert.match(html, /data-testid="assess-box-reason-sandboxes-link"/);
  assert.match(html, /href="\/terminals\?tab=settings"/);
});

test("a refusal that has no place of its own gets no sandbox link beside Start", async () => {
  const html = await open(planOf({ ok: false, code: "box_bad_subdir", reason: "The folder is not a folder inside this project." }, { consent: [], scope: "" }), "p8");
  assert.doesNotMatch(html, /data-testid="assess-box-reason-sandboxes-link"/);
  assert.match(text(html), /The folder is not a folder inside this project\./);
});

test("the footer keeps the reason and both buttons on one row, and the reason can take focus after a refusal (BX-10, BX-12)", async () => {
  const html = await open(planOf(), "p9");
  assert.match(html, /class="[^"]*\bw-full\b[^"]*\bflex-wrap\b[^"]*"[^>]*data-testid="assess-box-footer"/);
  assert.match(html, /id="[^"]*"[^>]*tabindex="-1"[^>]*data-testid="assess-box-reason"/);
});

// ---- a box run's row ----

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
    posture: { network: "none", isolation: "hw_vm", accepted: true },
    results: [
      { step: "sast", status: "found", findings: 1101, engine: "opengrep", version: "1.2.3", seconds: 40, title: "Code rules", words: "1101 reported" },
      { step: "secrets", status: "unknown", reason: "daemon_canary_missing", title: "Secrets in files", words: "unknown: Observer's own sample for this run did not come back flagged, so its result is not counted" },
    ],
    stop_words: "every selected step was tried",
    boxes_gone: true,
    box_leftover: false,
    findings: 1101,
    started_at: "2026-12-07T09:00:00Z",
    ended_at: "2026-12-07T09:04:00Z",
    ...over,
  };
}

function run(over: Partial<AssessRun> = {}): AssessRun {
  return {
    id: "0123456789abcdef",
    created_at: "2026-12-07T09:00:00Z",
    kind: "box_assessment",
    kind_title: "Scan this code in a sandbox box",
    tool: "",
    project_root_hash: "h1",
    project_name: "ledger",
    seeded: false,
    sandboxed: false,
    state: "findings_ready",
    files: { report: true, sarif: true, commands: false },
    report_bytes: 100,
    has_data: true,
    box: boxRun(),
    ...over,
  } as AssessRun;
}

test("an ended box run says where it ran, what was copied, how the box was read back, each step and that the box was deleted", () => {
  const html = render(<AssessRunsList runs={[run()]} importAvailable={true} onReport={() => {}} />);
  const t = text(html);
  assert.match(t, /Run by superbased · in a box on Alpha Sandbox/);
  assert.match(t, /Copied 412 files, 3\.1 MiB; 17 files left out\./);
  assert.match(t, /The sandbox reported the box as: network none, isolation Hardware virtual machine\. The box was accepted\./);
  assert.match(t, /Code rules \(opengrep 1\.2\.3\): 1101 reported, 40 s/);
  // An unknown step is a caution in the server's words, and never "no findings".
  assert.match(t, /Secrets in files: unknown: Observer(?:'|&#x27;)s own sample for this run did not come back flagged/);
  assert.match(t, /The box was deleted\./);
  // One of the two steps gave no answer, so the line says the count is of the step that did, and the progress counts answers (BX-2).
  assert.match(t, /The run ended because every selected step was tried\. 1,101 findings reported by the 1 step that answered; 1 step gave no answer\./);
  assert.match(t, /1 of 2 steps answered/);
  assert.doesNotMatch(t, /2 of 2 steps done/);
  // The findings are imported through the existing button and the report through the existing dialog.
  assert.match(t, /Read report/);
  assert.match(t, /Import findings/);
  assert.doesNotMatch(html, /role="progressbar"/);
  assert.doesNotMatch(t, /task pasted by hand|Git check/);
});

test("a running box run shows its progress and Stop, in the box's own words", () => {
  const html = render(
    <AssessRunsList
      runs={[run({ state: "running", can_stop: true, files: { report: false, sarif: false, commands: false }, box: boxRun({ phase: "running", done: 1, live: true, current: "secrets", results: undefined, ended_at: undefined, boxes_gone: false, findings: 0 }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /scanning in a box/);
  assert.match(t, /1 of 2 steps done; now Secrets in files/);
  assert.match(html, /role="progressbar"[^>]*aria-valuenow="50"/);
  assert.match(t, /superbased is scanning in a box now\. Stop ends the run, deletes the box/);
  assert.match(t, /\bStop\b/);
  assert.doesNotMatch(t, /sending attacks/);
  assert.doesNotMatch(t, /Import findings|Read report/);
});

const importedRun = (over: Record<string, unknown> = {}) => ({ at: "2026-12-07T10:00:00Z", outcome: "imported", prepared: 1500, findings: 1500, new: 1500, with_lineage: 0, ...over });

test("a box run whose import kept every one of 1500 findings says nothing was left out", () => {
  const html = render(
    <AssessRunsList
      runs={[run({ state: "imported", import: importedRun(), box: boxRun({ findings: 1500, results: [{ step: "sast", status: "found", findings: 1500, engine: "opengrep", title: "Code rules", words: "1500 reported" }, { step: "secrets", status: "none_reported", title: "Secrets in files", words: "no findings reported" }] }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  assert.doesNotMatch(html, /data-testid="assess-run-box-left-out"/);
  assert.match(text(html), /1,500 findings reported\./);
});

test("a box run whose import could not record every result says how many were left out and why, with no wording of clearance", () => {
  const html = render(
    <AssessRunsList
      runs={[run({ state: "imported", import: importedRun({ prepared: 1497, findings: 1497, prep_refused: { duplicate: 2, no_location: 1 }, dropped: 3 }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  assert.match(html, /data-testid="assess-run-box-left-out"/);
  assert.match(text(html), /The findings file held 1,503 results; 1,497 were imported\. 6 were not: 2 repeated another result(?:'|&#x27;)s rule, file and line, 1 had no place in the code, 3 could not be read\./);
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  assert.doesNotMatch(text(html), banned);
  // A run whose import failed has its own failure line elsewhere and no left-out count here.
  const failed = render(<AssessRunsList runs={[run({ state: "findings_ready", import: importedRun({ outcome: "failed", reason: "too_large", findings: 0, prepared: 0 }) })]} importAvailable={true} onReport={() => {}} />);
  assert.doesNotMatch(failed, /data-testid="assess-run-box-left-out"/);
});

test("a box step that reported findings it did not use counts them on its line", () => {
  const html = render(
    <AssessRunsList
      runs={[run({ box: boxRun({ results: [{ step: "sast", status: "found", findings: 1099, dropped: 2, engine: "opengrep", title: "Code rules", words: "1099 reported" }] }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  assert.match(text(html), /Code rules \(opengrep\): 1099 reported, 2 reported findings were not used \(the report says why\)/);
});

test("a box step that read fewer files than it was given says so beside its status and names why", () => {
  const html = render(
    <AssessRunsList
      runs={[
        run({
          box: boxRun({
            results: [
              { step: "sast", status: "none_reported", files: 38, files_given: 40, skipped: { partially_parsed: 2 }, engine: "Opengrep", title: "Code rules", words: "no findings reported in 38 of 40 files" },
              { step: "secrets", status: "none_reported", files: 9, files_given: 12, skipped: { binary: 2, too_large: 1 }, title: "Secrets in files", words: "no findings reported in 9 of 12 files" },
            ],
          }),
        }),
      ]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /Code rules \(Opengrep\): no findings reported in 38 of 40 files, 2 files were not read in full \(2 not parsed in full by the program\)/);
  assert.match(t, /Secrets in files: no findings reported in 9 of 12 files, 3 files were not read in full \(2 binary, 1 over the size limit\)/);
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  assert.doesNotMatch(t, banned);
  // A step that read every file keeps its plain words.
  const plain = render(
    <AssessRunsList
      runs={[run({ box: boxRun({ results: [{ step: "secrets", status: "none_reported", files: 12, files_given: 12, title: "Secrets in files", words: "no findings reported" }] }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  assert.match(text(plain), /Secrets in files: no findings reported(?!\s+in)/);
  assert.doesNotMatch(text(plain), /not read in full/);
});

test("a box step that says how many files were copied shows the server's words beside its status, and they read as no clearance", () => {
  const html = render(
    <AssessRunsList
      runs={[
        run({
          box: boxRun({
            results: [
              { step: "sast", status: "none_reported", files: 41, copied: 120, engine: "Opengrep", title: "Code rules", words: "no findings reported; the program read 41 files, 120 were copied" },
              { step: "secrets", status: "none_reported", files: 9, files_given: 12, skipped: { binary: 2, too_large: 1 }, title: "Secrets in files", words: "no findings reported in 9 of 12 files" },
            ],
          }),
        }),
      ]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /Code rules \(Opengrep\): no findings reported; the program read 41 files, 120 were copied/);
  // The secrets step does not say how many were copied.
  assert.doesNotMatch(t, /Secrets in files: [^.]*copied/);
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  assert.doesNotMatch(t, banned);
});

test("a box run with files that were not unpacked lists them under their spelled-out names and says it is incomplete; one with none shows nothing new", () => {
  const unscanned = {
    total: 3,
    words: "The assessment is incomplete: 3 files of the repository were not scanned.",
    note: "Only the first 2 are listed by name; the other 1 are counted and not named.",
    files: [
      { name: "src/a<U+005C>b.py", why: "its name holds a backslash" },
      { name: "src/c<U+0001>d.py", why: "its name holds a control character or DEL" },
    ],
  };
  const html = render(<AssessRunsList runs={[run({ box: boxRun({ unscanned }) })]} importAvailable={true} onReport={() => {}} />);
  const t = text(html);
  assert.match(html, /data-testid="assess-run-box-unscanned"/);
  assert.match(t, /The assessment is incomplete: 3 files of the repository were not scanned\./);
  // The names are the server's spelled-out ones, printed as text (never as markup).
  assert.match(html, /<code[^>]*>src\/a&lt;U\+005C&gt;b\.py<\/code>: its name holds a backslash\./);
  assert.match(html, /<code[^>]*>src\/c&lt;U\+0001&gt;d\.py<\/code>: its name holds a control character or DEL\./);
  assert.match(t, /Only the first 2 are listed by name; the other 1 are counted and not named\./);
  assert.match(t, /The assessment is incomplete\. /); // the end line says it too
  const none = render(<AssessRunsList runs={[run({ box: boxRun() })]} importAvailable={true} onReport={() => {}} />);
  assert.doesNotMatch(none, /assess-run-box-unscanned/);
  assert.doesNotMatch(text(none), /incomplete/);
});

test("a box the sandbox did not report deleted points the person to the leftover list", () => {
  const html = render(<AssessRunsList runs={[run({ box: boxRun({ boxes_gone: false, box_leftover: true }) })]} importAvailable={true} onReport={() => {}} />);
  const t = text(html);
  assert.match(t, /A box was not reported deleted by the sandbox\./);
  assert.match(html, /data-testid="assess-run-box-leftover-link"/);
  assert.doesNotMatch(t, /The box was deleted\./);
});

test("a run whose box was refused at read-back says no file went in", () => {
  const html = render(
    <AssessRunsList
      runs={[
        run({
          state: "findings_ready",
          box: boxRun({
            files: 0,
            bytes: 0,
            excluded: 0,
            findings: 0,
            posture: { network: "internet", accepted: false, reason: "The sandbox gave the box network internet, wider than the none asked for." },
            results: [{ step: "sast", status: "not_run", reason: "posture_refused", title: "Code rules", words: "not run: the box got more network or less isolation than asked, so it was deleted before any file went in" }],
            stop_why: "posture_refused",
            stop_words: "the box got more network or less isolation than asked, so it was deleted before any file went in",
          }),
        }),
      ]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /No file was copied to the box\./);
  assert.match(t, /The box was refused: The sandbox gave the box network internet/);
  assert.match(t, /deleted before any file went in/);
  // No step answered, so no count of findings is shown: never "0 findings reported" over a step that did not run (BX-2).
  assert.match(t, /No step gave an answer, so no count of findings is shown\./);
  assert.doesNotMatch(t, /0 findings reported/);
  assert.match(t, /0 of 2 steps answered/);
});

test("a box run that ended with a report and no findings file is a written report in neutral words, not a ready one in green (BX-1)", () => {
  const html = render(
    <AssessRunsList
      runs={[run({ state: "report_ready", files: { report: true, sarif: false, commands: false }, box: boxRun({ findings: 0, results: [{ step: "sast", status: "unknown", reason: "output_cap", title: "Code rules", words: "unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied", advice: "Plan a run on a smaller folder." }, { step: "secrets", status: "none_reported", title: "Secrets in files", words: "no findings reported" }] }) })]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /report written/);
  assert.doesNotMatch(t, /report ready/);
  assert.match(t, /Read the report: it says, step by step, what ran and what could not give an answer\. No findings file was written, so there is nothing to import\./);
  assert.doesNotMatch(t, /The agent has not written|agent/i);
  assert.doesNotMatch(t, /Import findings/);
  assert.match(t, /None reported by the 1 step that answered; 1 step gave no answer\./);
});

test("a box run whose result files were deleted says so without an agent or a terminal in the words (BX-3)", () => {
  const html = render(<AssessRunsList runs={[run({ state: "ended_empty", end_why: "terminal_gone", files: { report: false, sarif: false, commands: false } })]} importAvailable={true} onReport={() => {}} />);
  const t = text(html);
  assert.match(t, /result files gone/);
  assert.match(t, /Delete evidence removes them/);
  assert.doesNotMatch(t, /The agent wrote nothing|terminal session|start the assessment again/);
  // The help an ended agent run gets (Start again, the first-start hint) is the agent's: a box run has no agent and no terminal.
  assert.doesNotMatch(html, /assess-run-ended|Start again/);
  assert.match(t, /The step results above stay; findings already imported stay on the Findings tab\./);
});

test("a step that stopped for its size or time says what to do in its own sentence and the row offers to plan another run (BX-5)", () => {
  const capped = { step: "sast", status: "unknown", reason: "output_cap", engine: "Opengrep", seconds: 31, title: "Code rules", words: "unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied", advice: "Plan a run on a smaller folder." };
  const secrets = { step: "secrets", status: "none_reported", title: "Secrets in files", words: "no findings reported" };
  const withIt = render(<AssessRunsList runs={[run({ state: "report_ready", box: boxRun({ results: [capped, secrets] }) })]} importAvailable={true} onReport={() => {}} onPlanAgain={() => {}} />);
  const t = text(withIt);
  assert.match(t, /Code rules \(Opengrep\): unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied, 31 s\. Plan a run on a smaller folder\./);
  assert.doesNotMatch(t, /listed here; copy a smaller folder/);
  assert.match(withIt, /data-testid="assess-box-plan-again"/);
  assert.match(t, /Plan another run/);
  // A run whose steps all answered, and a list that cannot open a plan, offer none.
  const answered = render(<AssessRunsList runs={[run({ box: boxRun({ results: [secrets] }) })]} importAvailable={true} onReport={() => {}} onPlanAgain={() => {}} />);
  assert.doesNotMatch(answered, /assess-box-plan-again/);
  const noHandler = render(<AssessRunsList runs={[run({ box: boxRun({ results: [capped, secrets] }) })]} importAvailable={true} onReport={() => {}} />);
  assert.doesNotMatch(noHandler, /assess-box-plan-again/);
});

test("a box run row's result line can take focus after an action, and a refusal can too (BX-10)", () => {
  const html = render(<AssessRunsList runs={[run()]} importAvailable={true} onReport={() => {}} />);
  assert.match(html, /tabindex="-1"[^>]*data-testid="assess-run-next"/);
});

test("the card offers the box kind with its boundary before anything is started, and no agent dialog", async () => {
  const list: AssessList = {
    kinds: [boxKind],
    runs: [run()],
    target_typed: false,
    candidates: [],
    boundary: [],
    allowed_tools: null,
    seeds: {},
    import_available: true,
    launch: false,
  } as unknown as AssessList;
  await apiCache.fetch(ASSESS_LIST_PATH, async () => list);
  const html = render(<SecAssessCard projects={[project]} />);
  const t = text(html);
  // The row's one line already says a copy of the project is sent to a remote sandbox, and only after the plan is confirmed.
  assert.match(html, /data-testid="assess-kind-brief"[^>]*>Sends a copy of your project to a remote sandbox you choose, after you confirm the plan, and scans it there\./);
  // The full statement is behind the row's More (closed until opened), and in full once opened.
  assert.match(html, /aria-expanded="false"[^>]*>(<svg[^>]*>.*?<\/svg>)?More</);
  assert.doesNotMatch(html, /assess-kind-box-boundary/);
  const open = text(render(<KindRow kind={boxKind} reasons={[]} onStart={() => {}} moreOpen />));
  assert.match(open, /A copy of your project goes to the sandbox provider you choose, and only after you read the plan and confirm it\. The scan box has no network and never runs the code\./);
  assert.match(open, /A scan that reports nothing does not show there is nothing\./);
  assert.doesNotMatch(html, /assess-kind-disabled/);
  // It needs no terminal: Start is not greyed for want of one.
  assert.doesNotMatch(t, /This dashboard cannot start a terminal/);
  assert.doesNotMatch(html, /<button[^>]*disabled=""[^>]*>(<svg[^>]*>.*?<\/svg>)?Start/);
});

test("no sentence the box screens print reads as a clearance", async () => {
  const banned = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
  const screens = [
    text(await open(planOf(), "c1")),
    text(await open(planOf({ ok: false, code: "box_off", reason: "The box assessment is off." }, { enabled: false, consent: [], scope: "" }), "c2")),
    text(render(<AssessRunsList runs={[run()]} importAvailable={true} onReport={() => {}} />)),
    text(render(<AssessRunsList runs={[run({ box: boxRun({ boxes_gone: false, box_leftover: true }) })]} importAvailable={true} onReport={() => {}} />)),
  ];
  for (const s of screens) assert.doesNotMatch(s, banned);
});

test("the screens of the kind render no unescaped markup and use no dangerouslySetInnerHTML", () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  for (const f of readdirSync(dir).filter((n) => /^AssessBox.*\.tsx$/.test(n) && !n.endsWith(".test.tsx"))) {
    const src = readFileSync(path.join(dir, f), "utf8");
    assert.ok(!src.includes("dangerouslySetInnerHTML"), `${f} uses dangerouslySetInnerHTML`);
    assert.ok(!/\.innerHTML\s*=/.test(src), `${f} writes innerHTML`);
  }
});

// ---- the run box, the repository, the model review and the extra hosts ----

const noop = () => {};
const goHosts = [
  { host: "proxy.golang.org", box: "run", group: "go", why: "Go modules for your tests" },
  { host: "sum.golang.org", box: "run", group: "go", why: "Go modules for your tests" },
];
const runProfile: BoxProfile = { name: "assess-run", known: true, exists: true, network: "limited", hosts: ["registry.npmjs.org", "proxy.golang.org", "sum.golang.org"], words: "assess-run reaches registry.npmjs.org, proxy.golang.org, sum.golang.org." };
const fetchProfile: BoxProfile = { name: "assess-fetch", known: true, exists: false, words: "The profile assess-fetch is not on the sandbox yet." };
const reviewProvider = {
  id: "openai",
  title: "OpenAI",
  host: "api.openai.com",
  secret: "OPENAI_API_KEY",
  models: [{ id: "gpt-5-mini", label: "GPT-5 mini" }],
  key: "ready",
  key_words: "Your key OPENAI_API_KEY is on the sandbox, bound to api.openai.com.",
  profile: { name: "assess-review-openai", known: true, exists: true, network: "limited", hosts: ["api.openai.com"], words: "assess-review-openai reaches api.openai.com." } as BoxProfile,
  can_offer_profile: false,
};

function withExtras(over: Partial<BoxPlan> = {}): BoxPlan {
  return {
    ...boxBlock,
    remote_clone_allowed: true,
    run: runProfile,
    fetch: fetchProfile,
    extra_hosts: { on: true, allowed: goHosts, words: "Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)." },
    review: { providers: [reviewProvider], limits: ["A model can be wrong or invent a finding; the review is its opinion."] },
    ...over,
  } as BoxPlan;
}

const form = (over: Partial<BoxForm> = {}): BoxForm => ({ ...BOX_FORM_EMPTY, ...over });

const bannedWords = () => clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));

test("the source section offers the project folder first, and a repository only where the settings allow a fetch", () => {
  const folder = render(<BoxSourceSection box={withExtras()} form={form()} set={noop} />);
  assert.match(folder, /<input[^>]*data-testid="assess-box-source-folder"/);
  assert.doesNotMatch(folder, /data-testid="assess-box-repo-url"/);
  const off = render(<BoxSourceSection box={withExtras({ remote_clone_allowed: false })} form={form()} set={noop} />);
  assert.match(off, /data-testid="assess-box-repo-off"/);
  assert.match(text(off), /Fetching a repository into a box is off\./);
  assert.match(off, /<input[^>]*disabled=""[^>]*data-testid="assess-box-source-repo"|<input[^>]*data-testid="assess-box-source-repo"[^>]*disabled=""/);
});

test("a repository source asks for the address and the full commit and says what the fetch box reaches", () => {
  const gitlab = { host: "gitlab.com", box: "fetch", group: "git", why: "to fetch your repository from GitLab" };
  const box = withExtras({ fetch: { ...fetchProfile, hosts: ["github.com", "gitlab.com"] }, extra_hosts: { on: true, allowed: [gitlab], words: "" } });
  const html = render(<BoxSourceSection box={box} form={form({ source: "repo", repoUrl: "https://gitlab.com/o/r", commit: "a".repeat(40) })} set={noop} />);
  const t = text(html);
  assert.match(html, /data-testid="assess-box-repo-url"/);
  assert.match(html, /data-testid="assess-box-commit"/);
  assert.match(t, /Observer fetches that commit in a box that reaches only github\.com, gitlab\.com, brings the files back, deletes that box, then copies them into the scan box, which has no network\. None of the repository(?:'|&#x27;)s code runs in the fetch box\./);
  // With the extra hosts off the same sentence drops the extra host and keeps the plain git host.
  const off = render(<BoxSourceSection box={withExtras({ fetch: { ...fetchProfile, hosts: ["github.com", "gitlab.com"] }, extra_hosts: { on: false, allowed: [], words: "" } })} form={form({ source: "repo" })} set={noop} />);
  assert.match(text(off), /reaches only github\.com, brings the files back/);
  assert.doesNotMatch(text(off), /gitlab\.com/);
});

test("the run inputs appear for the tests and the app scan only, with the tick that the project's code runs", () => {
  assert.equal(render(<BoxRunInputs box={withExtras()} steps={["sast", "secrets"]} form={form()} set={noop} />), "");
  const tests = render(<BoxRunInputs box={withExtras()} steps={["sast", "tests"]} form={form({ testCommand: "go test ./..." })} set={noop} />);
  assert.match(tests, /data-testid="assess-box-test-command"/);
  assert.match(tests, /value="go test \.\/\.\.\."/);
  assert.doesNotMatch(tests, /data-testid="assess-box-app-start"/);
  assert.doesNotMatch(tests, /data-testid="assess-box-dast-accept"/);
  assert.match(tests, /data-testid="assess-box-run-confirm"/);
  assert.match(text(tests), /The project(?:'|&#x27;)s own code will run in a second box that reaches only the hosts named below\./);
  assert.match(text(tests), /The run box reaches only registry\.npmjs\.org, proxy\.golang\.org, sum\.golang\.org\./);
  const dast = render(<BoxRunInputs box={withExtras()} steps={["dast"]} form={form()} set={noop} />);
  for (const id of ["assess-box-app-start", "assess-box-app-port", "assess-box-app-path", "assess-box-dast-accept", "assess-box-run-confirm"]) assert.match(dast, new RegExp(`data-testid="${id}"`));
  assert.doesNotMatch(dast, /data-testid="assess-box-test-command"/);
});

test("the run box words follow the extra hosts the run allows, and an open profile says so", () => {
  const off = render(<BoxRunInputs box={withExtras({ extra_hosts: { on: false, allowed: [], words: "" } })} steps={["tests"]} form={form()} set={noop} />);
  assert.match(text(off), /The run box reaches only registry\.npmjs\.org\./);
  assert.doesNotMatch(text(off), /proxy\.golang\.org/);
  const open = render(<BoxRunInputs box={withExtras({ run: { ...runProfile, network: "open" } })} steps={["tests"]} form={form()} set={noop} />);
  assert.match(text(open), /The run box reaches the whole internet, because its profile allows it\./);
});

test("the review section lists the providers, says where the key stands, what is sent and what it costs, and offers a missing profile as the person's action", () => {
  const sends = "The selected files are sent to api.openai.com, which then sees them.";
  const missing: BoxProfile = { ...reviewProvider.profile, exists: false };
  const box = withExtras({
    review: {
      model: "openai/gpt-5-mini",
      provider: "openai",
      host: "api.openai.com",
      words: sends,
      cost_words: "Up to about 0.40 USD.",
      priced: true,
      paid: true,
      providers: [{ ...reviewProvider, can_offer_profile: true, profile: missing }, { ...reviewProvider, id: "gemini", title: "Gemini free", free: true }],
      limits: ["A model can be wrong or invent a finding; the review is its opinion."],
    },
  });
  const html = render(<BoxReviewSection box={box} form={form({ reviewProvider: "openai", reviewModel: "gpt-5-mini" })} set={noop} offering={false} onOffer={noop} offerWords="" />);
  const t = text(html);
  assert.match(t, /The review is the model(?:'|&#x27;)s opinion: it is labelled that way in the report, kept apart from the scanners(?:'|&#x27;) findings, and it closes nothing\./);
  assert.match(html, /<option value="openai"[^>]*>OpenAI<\/option>/);
  // A provider whose models answer only its own client is never offered.
  assert.doesNotMatch(html, /Gemini free/);
  assert.match(t, /Your key OPENAI_API_KEY is on the sandbox, bound to api\.openai\.com\./);
  assert.ok(t.includes(sends), t);
  assert.match(t, /Up to about 0\.40 USD\./);
  assert.match(t, /The review profile assess-review-openai is not on the sandbox yet\. It links OPENAI_API_KEY and reaches only api\.openai\.com\. Linking a key is your action: this makes the profile; it does not read the key\./);
  assert.match(html, /data-testid="assess-box-review-offer"/);
  assert.match(t, /The selected files, with secret-shaped values replaced and files the detectors flag held back, will be sent to api\.openai\.com using my key for it\. I understand that provider will see them\./);
  assert.match(t, /A model can be wrong or invent a finding/);
  // No key value, and no word of clearance, is ever printed.
  assert.doesNotMatch(t, /sk-[A-Za-z0-9]/);
  assert.doesNotMatch(t, bannedWords());
});

test("a review with no provider chosen asks for one, offers no profile and prints no sent-to sentence", () => {
  const html = render(<BoxReviewSection box={withExtras()} form={form()} set={noop} offering={false} onOffer={noop} offerWords="" />);
  assert.doesNotMatch(html, /data-testid="assess-box-review-offer"/);
  assert.doesNotMatch(html, /data-testid="assess-box-review-sends"/);
  assert.match(text(html), /The selected files will be sent to the provider I choose, using my key for it\./);
  assert.match(text(html), /Choose a provider/);
});

test("the extra hosts section names the hosts and why, and a setting that switched them off is said with its link", () => {
  const on = render(<BoxHostsSection box={withExtras()} form={form()} set={noop} offering={false} onOffer={noop} offerWords="" />);
  assert.match(text(on), /Allowed: proxy\.golang\.org, sum\.golang\.org \(Go modules for your tests\)\./);
  assert.match(on, /<input[^>]*checked=""[^>]*data-testid="assess-box-extra-hosts-on"|<input[^>]*data-testid="assess-box-extra-hosts-on"[^>]*checked=""/);
  const unticked = render(<BoxHostsSection box={withExtras()} form={form({ noExtraHosts: true })} set={noop} offering={false} onOffer={noop} offerWords="" />);
  assert.doesNotMatch(unticked, /<input[^>]*checked=""[^>]*data-testid="assess-box-extra-hosts-on"|<input[^>]*data-testid="assess-box-extra-hosts-on"[^>]*checked=""/);
  const setting = render(
    <BoxHostsSection box={withExtras({ extra_hosts: { on: false, off_by_setting: true, allowed: [], words: "Extra hosts are switched off in Settings: every box reaches only its strict list." } })} form={form()} set={noop} offering={false} onOffer={noop} offerWords="" />,
  );
  assert.match(setting, /data-testid="assess-box-extra-hosts-setting"/);
  assert.match(setting, /data-setting="security\.assessments\.box_extra_hosts"/);
  assert.match(setting, /<input[^>]*disabled=""[^>]*data-testid="assess-box-extra-hosts-on"|<input[^>]*data-testid="assess-box-extra-hosts-on"[^>]*disabled=""/);
});

test("the profiles section lists only a profile the plan read and the run needs, and offers to create it when the sandbox can", () => {
  const needs = withExtras({ run_box: false, fetch_box: true, can_offer_profiles: true });
  const html = render(<BoxProfilesSection box={needs} offering={false} onOffer={noop} offerWords="" />);
  assert.match(text(html), /assess-fetch: The profile assess-fetch is not on the sandbox yet\./);
  assert.match(html, /data-testid="assess-box-offer"/);
  const cannot = render(<BoxProfilesSection box={{ ...needs, can_offer_profiles: false }} offering={false} onOffer={noop} offerWords="" />);
  assert.doesNotMatch(cannot, /data-testid="assess-box-offer"/);
  // A profile no step of the plan needs was never read: it is not missing, and the section is not there.
  assert.equal(render(<BoxProfilesSection box={withExtras({ fetch_box: false, run_box: false, fetch: { ...fetchProfile, known: false } })} offering={false} onOffer={noop} offerWords="" />), "");
  const done = render(<BoxProfilesSection box={needs} offering={false} onOffer={noop} offerWords="assess-fetch: created." />);
  assert.match(text(done), /assess-fetch: created\./);
});

test("the minutes line adds the boxes up and says today's use only when the sandbox has a limit", () => {
  assert.match(text(render(<BoxMinutesLine box={withExtras({ minutes: 45, daily_minutes: 120, used_minutes: 30 })} />)), /At most 45 box minutes in all; today 30 of 120 are used\./);
  const plain = text(render(<BoxMinutesLine box={withExtras({ minutes: 45 })} />));
  assert.match(plain, /At most 45 box minutes in all\./);
  assert.doesNotMatch(plain, /today/);
});

test("a scan-only plan names no extra hosts, no review and no run inputs, and a plan that makes a run box names its hosts", async () => {
  const scan = await open(planOf({}, { minutes: 30, extra_hosts: { on: true, allowed: [], words: "No extra hosts: every box reaches only its strict list." } }), "x1");
  assert.doesNotMatch(scan, /data-testid="assess-box-extra-hosts"/);
  assert.doesNotMatch(scan, /data-testid="assess-box-review"/);
  assert.doesNotMatch(scan, /data-testid="assess-box-run-inputs"/);
  assert.match(scan, /data-testid="assess-box-source"/);
  assert.match(text(scan), /At most 30 box minutes in all\./);
  const run = await open(planOf({}, { run_box: true, run: runProfile, extra_hosts: { on: true, allowed: goHosts, words: "Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)." } }), "x2");
  assert.match(run, /data-testid="assess-box-extra-hosts"/);
});

test("a run row of a repository run says where the files came from, the extra hosts its boxes allowed and the model that reviewed", () => {
  const html = render(
    <AssessRunsList
      runs={[
        run({
          box: boxRun({
            source: "repository",
            repo: "https://github.com/o/r",
            commit: "0123456789abcdef0123456789abcdef01234567",
            scanned: 9,
            extra_hosts: [{ host: "gitlab.com", box: "fetch", group: "git", why: "to fetch your repository from GitLab" }],
            more: [{ network: "limited", accepted: true }],
            results: [{ step: "review", status: "found", findings: 2, model: "openai/gpt-5-mini", comments: 2, title: "Model review", words: "2 comments" }],
          } as Partial<BoxRun>),
        }),
      ]}
      importAvailable={true}
      onReport={() => {}}
    />,
  );
  const t = text(html);
  assert.match(t, /https:\/\/github\.com\/o\/r/);
  assert.match(t, /Files fetched from https:\/\/github\.com\/o\/r at commit 0123456789ab, in a box that reached only the git hosts\./);
  assert.match(t, /Extra hosts beyond the strict list that this run allowed: gitlab\.com \(to fetch your repository from GitLab\)\./);
  assert.match(t, /Model review/);
  assert.match(t, /openai\/gpt-5-mini/);
});

test("the extra screens print no word of clearance and no key", () => {
  const banned = bannedWords();
  const screens = [
    render(<BoxSourceSection box={withExtras()} form={form({ source: "repo" })} set={noop} />),
    render(<BoxRunInputs box={withExtras()} steps={["tests", "dast"]} form={form()} set={noop} />),
    render(<BoxReviewSection box={withExtras()} form={form({ reviewProvider: "openai" })} set={noop} offering={false} onOffer={noop} offerWords="" />),
    render(<BoxHostsSection box={withExtras()} form={form()} set={noop} offering={false} onOffer={noop} offerWords="" />),
    render(<BoxProfilesSection box={withExtras({ fetch_box: true })} offering={false} onOffer={noop} offerWords="" />),
  ].map(text);
  for (const s of screens) assert.doesNotMatch(s, banned);
});
