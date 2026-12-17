// Pins the Code security page's scanner problem rules
// (src/lib/scannerProblems.ts): one case per rule row (the reason's kind,
// whether it is a setup fact, its words and its next step), then the
// grouping rules: one row per (scanner, reason) across projects, a not-ready
// scan step absorbing its drivers' setup facts, the order, and the counts.
// The regression it guards: a scanner that is not installed read
// "osv: not scanned" on every project and counted as 96 failing scans.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  FAMILY_RUN_RULES,
  INSTALL_BLOCKED_DRIVER,
  INSTALL_BLOCKS,
  REASON_RULES,
  SETUP_REASONS,
  codeWords,
  componentAvailability,
  familyRunState,
  installBlockOf,
  isSetupReason,
  machineInstallBlock,
  problemCounts,
  quietWords,
  scannerName,
  scannerProblems,
  splitReasonCode,
  stepUnavailable,
  switchPills,
  runLabelWords,
  unavailableStepsLine,
  unavailableStepWhy,
  type ScannerProblemKind,
  type ScannerProblemTab,
} from "./scannerProblems.ts";
import type { ScanStep, SecurityProject, SecurityRun } from "./codeSecurity.ts";

function run(driver: string, outcome: string, reason?: string): SecurityRun {
  return { driver, scope: "scheduled", outcome, reason, findings: 0, started_at: "2026-11-06T10:00:00Z", duration_ms: 10 };
}

function project(hash: string, runs: SecurityRun[]): SecurityProject {
  return { project_root_hash: hash, name: hash, active: true, state: "clean", reason: "clean", blocking: 0, open: 0, counts: [], runs };
}

function step(id: string, ready: boolean, reason?: string, label = id): ScanStep {
  return { id, label, ready, reason };
}

// One case per rule row, in table order: a representative reason, the
// outcome it arrives with, and what the row must say.
const RULE_CASES: {
  reason: string;
  outcome: string;
  kind: ScannerProblemKind | "none";
  words?: RegExp;
  tab?: ScannerProblemTab | null;
}[] = [
  { reason: "not_selected", outcome: "not_scanned", kind: "off", words: /^osv-scanner is turned off$/, tab: "scanners" },
  { reason: "not_compiled", outcome: "not_scanned", kind: "off", words: /is not in this build$/, tab: null },
  { reason: "unsupported_platform", outcome: "not_scanned", kind: "off", words: /does not run on this platform$/, tab: null },
  { reason: "no database in this process", outcome: "not_scanned", kind: "off", words: /cannot run from this dashboard$/, tab: null },
  {
    reason: "osv-scanner is not installed: your organization manages this machine, so scanner engines come only from the organization's server (managed_node_uses_org_mirror)",
    outcome: "not_scanned",
    kind: "off",
    words: /^osv-scanner cannot be installed on this managed machine: your organization provides no scanner mirror$/,
    tab: null,
  },
  { reason: "not_installed", outcome: "not_scanned", kind: "setup", words: /^osv-scanner is not installed$/, tab: "scanners" },
  { reason: "database_missing", outcome: "not_scanned", kind: "setup", words: /no vulnerability database/, tab: "scanners" },
  { reason: "database_not_accepted", outcome: "not_scanned", kind: "setup", words: /accept its database download/, tab: "scanners" },
  { reason: "lookup_not_chosen", outcome: "not_scanned", kind: "setup", words: /no package data source/, tab: "scanners" },
  { reason: "remote_not_accepted", outcome: "not_scanned", kind: "setup", words: /consent to online checks/, tab: "scanners" },
  { reason: "isolation_refused", outcome: "failed", kind: "failing", words: /could not start its isolated scan/, tab: "projects" },
  { reason: "driver_unverified", outcome: "failed", kind: "failing", words: /could not be verified/, tab: "scanners" },
  { reason: "self_test_failed", outcome: "not_scanned", kind: "failing", words: /self-test/, tab: "coverage" },
  { reason: "remote_unavailable", outcome: "not_scanned", kind: "failing", words: /online package data/, tab: "coverage" },
  { reason: "no_ecosystem_scanned", outcome: "not_scanned", kind: "failing", words: /could not check any/, tab: "coverage" },
  { reason: "budget_exceeded", outcome: "failed", kind: "failing", words: /time or output limit/, tab: "projects" },
  { reason: "output_cap", outcome: "failed", kind: "failing", words: /printed more than its output limit, so none of its findings are listed/, tab: "projects" },
  { reason: "engine_failed", outcome: "failed", kind: "failing", words: /failed while scanning/, tab: "projects" },
  {
    reason: "history_incomplete",
    outcome: "unknown",
    kind: "failing",
    words: /^The secrets check of the commit history read only part of the history in time, so some commits were not checked$/,
    tab: "projects",
  },
  {
    reason: "workflow_unchecked",
    outcome: "unknown",
    kind: "failing",
    words: /^The built-in workflow check could not read some changed GitHub workflows in full, so they were not checked$/,
    tab: "projects",
  },
  {
    reason: "dockerfile_unchecked",
    outcome: "unknown",
    kind: "failing",
    words: /^The built-in Dockerfile check could not read some changed Dockerfiles in full/,
    tab: "projects",
  },
  { reason: "no_packages", outcome: "not_scanned", kind: "none" },
];

test("every rule row has a case, in table order", () => {
  assert.equal(RULE_CASES.length, REASON_RULES.length);
  RULE_CASES.forEach((c, i) => {
    const row = REASON_RULES[i];
    assert.ok(row.reasons.includes(c.reason) || (row.pattern?.test(c.reason) ?? false), `row ${i} (${row.reasons.join(",")}) has no case`);
    assert.equal(row.kind, c.kind, c.reason);
  });
});

for (const c of RULE_CASES) {
  test(`reason ${c.reason}: ${c.kind}`, () => {
    const out = scannerProblems([project("h1", [run("osv", c.outcome, c.reason)])], []);
    if (c.kind === "none") {
      assert.deepEqual(out, []);
      assert.equal(isSetupReason(c.reason), false);
      return;
    }
    assert.equal(out.length, 1);
    const p = out[0];
    assert.equal(p.kind, c.kind);
    assert.equal(p.setup, c.kind === "setup" || c.kind === "off");
    assert.equal(isSetupReason(c.reason), p.setup);
    assert.match(p.words, c.words!);
    assert.equal(p.action?.tab ?? null, c.tab);
    assert.deepEqual(p.projects, ["h1"]);
    // Never a config key or a raw snake_case reason in the words.
    assert.doesNotMatch(p.words, /[a-z]+_[a-z]+/);
  });
}

test("isSetupReason: the free-text scan step reasons and the edges", () => {
  const cases: [string | undefined, boolean][] = [
    ["not selected (security.scan.opengrep)", true],
    ["not selected (security.scan.scalibr or security.scan.osv)", true],
    ["Opengrep is not installed", true],
    ["trivy is not installed", true],
    ["Opengrep is not installed: your organization manages this machine (managed_node_uses_org_mirror)", true],
    ["not in this build", true],
    ["not in this process", true],
    ["no database in this process", true],
    ["disabled", true],
    ["no_database", true],
    ["isolation_refused", false],
    ["engine_failed", false],
    ["partial_coverage", false],
    ["no_packages", false],
    ["some error the config loader printed", false],
    ["", false],
    [undefined, false],
  ];
  for (const [reason, want] of cases) assert.equal(isSetupReason(reason), want, String(reason));
});

test("SETUP_REASONS lists exactly the setup and off ids of the table", () => {
  for (const r of SETUP_REASONS) assert.equal(isSetupReason(r), true, r);
  for (const r of ["not_installed", "not_compiled", "unsupported_platform", "database_missing", "database_not_accepted"]) {
    assert.ok(SETUP_REASONS.includes(r), r);
  }
  for (const r of ["isolation_refused", "engine_failed", "", "no_packages"]) assert.ok(!SETUP_REASONS.includes(r), r);
});

test("a missing tool is ONE row naming every project it left unchecked", () => {
  const projects = ["a", "b", "c"].map((h) => project(h, [run("osv", "not_scanned", "not_installed"), run("scalibr", "clean")]));
  const out = scannerProblems(projects, [step("deps", true)]);
  assert.equal(out.length, 1);
  assert.equal(out[0].words, "osv-scanner is not installed");
  assert.deepEqual(out[0].projects, ["a", "b", "c"]);
  assert.equal(problemCounts(out).failing, 0, "a setup fact is never a failing scan");
  assert.equal(problemCounts(out).setup, 1);
});

test("rows group by scanner AND reason; a clean or findings run is no problem", () => {
  const out = scannerProblems(
    [
      project("a", [run("scalibr", "failed", "isolation_refused"), run("native", "findings")]),
      project("b", [run("scalibr", "failed", "isolation_refused"), run("osv", "not_scanned", "not_installed")]),
      project("c", [run("scalibr", "failed", "engine_failed"), run("native", "clean")]),
    ],
    [],
  );
  assert.deepEqual(
    out.map((p) => [p.driver, p.reason, p.projects.length]),
    [
      ["scalibr", "isolation_refused", 2],
      ["scalibr", "engine_failed", 1],
      ["osv", "not_installed", 1],
    ],
  );
  const c = problemCounts(out);
  assert.equal(c.failing, 1, "scalibr counts once with two failing reasons");
  assert.equal(c.setup, 1);
  assert.equal(c.attention, 2);
});

test("a failed run with no reason reads as an engine failure; an unknown reason keeps its words", () => {
  const out = scannerProblems([project("a", [run("opengrep", "failed"), run("kics", "not_scanned", "weird_state")])], []);
  const byDriver = Object.fromEntries(out.map((p) => [p.driver, p]));
  assert.equal(byDriver.opengrep.reason, "engine_failed");
  assert.equal(byDriver.opengrep.words, "Opengrep failed while scanning");
  assert.equal(byDriver.kics.kind, "failing");
  assert.equal(byDriver.kics.words, "KICS did not scan: weird state");
  assert.equal(byDriver.kics.action?.tab, "projects");
});

test("a not-ready step is a setup fact that absorbs its drivers' setup rows", () => {
  const projects = [
    project("a", [run("opengrep", "not_scanned", "not_installed")]),
    project("b", [run("opengrep", "not_scanned", "not_installed"), run("opengrep", "failed", "engine_failed")]),
  ];
  const out = scannerProblems(projects, [
    step("code", false, "Opengrep is not installed", "Code rules (Opengrep)"),
    step("history", true),
  ]);
  const setup = out.filter((p) => p.setup);
  assert.equal(setup.length, 1, "Opengrep is not installed shows once");
  assert.equal(setup[0].driver, "code");
  assert.equal(setup[0].words, "Opengrep is not installed");
  assert.deepEqual(setup[0].projects, ["a", "b"]);
  // A failing row of the same driver stays its own row.
  assert.ok(out.some((p) => p.driver === "opengrep" && p.reason === "engine_failed"));
});

test("KICS never counts as needing setup while Trivy, which checks the same files, is ready", () => {
  const kicsMissing = [project("a", [run("kics", "not_scanned", "not_installed")])];
  const covered = scannerProblems(kicsMissing, [step("iac.trivy", true), step("iac.kics", false, "kics is not installed")]);
  assert.deepEqual(covered, []);
  assert.equal(problemCounts(covered).setup, 0);
  const alone = scannerProblems(kicsMissing, [step("iac.trivy", false, "trivy is not installed"), step("iac.kics", false, "kics is not installed")]);
  assert.equal(problemCounts(alone).setup, 2);
  // A failing KICS run is still a problem: only setup is covered.
  const failing = scannerProblems([project("a", [run("kics", "failed", "engine_failed")])], [step("iac.trivy", true)]);
  assert.equal(problemCounts(failing).failing, 1);
});

test("a step that is not selected is off, never counted as needing setup, and its words name no config key", () => {
  const out = scannerProblems([], [
    step("code", false, "not selected (security.scan.opengrep)", "Code rules (Opengrep)"),
    step("iac.kics", false, "not in this build", "IaC misconfigurations (KICS)"),
  ]);
  assert.deepEqual(
    out.map((p) => [p.kind, p.words]),
    [
      ["off", "KICS is not in this build"],
      ["off", "Opengrep is turned off"],
    ],
  );
  for (const p of out) assert.doesNotMatch(p.words, /security\.scan/);
  assert.deepEqual(problemCounts(out), { failing: 0, setup: 0, off: 2, attention: 0 });
});

test("a step that cannot start for an unlisted reason is setup with its reason", () => {
  const out = scannerProblems([], [step("deps", false, "config: read failed", "Dependencies (OSV)")]);
  assert.equal(out.length, 1);
  assert.equal(out[0].kind, "setup");
  assert.equal(out[0].setup, true);
  assert.equal(out[0].words, "Dependency scanning cannot run: config: read failed");
  assert.equal(out[0].action?.tab, "scanners");
});

test("order: failing, then setup, then off; the most projects first within a kind", () => {
  const out = scannerProblems(
    [
      project("a", [run("osv", "not_scanned", "not_installed"), run("scalibr", "failed", "isolation_refused")]),
      project("b", [run("osv", "not_scanned", "not_installed"), run("kics", "failed", "budget_exceeded")]),
      project("c", [run("osv", "not_scanned", "not_installed"), run("kics", "failed", "budget_exceeded")]),
    ],
    [step("code", false, "not selected (security.scan.opengrep)")],
  );
  assert.deepEqual(
    out.map((p) => `${p.kind}:${p.driver}`),
    ["failing:kics", "failing:scalibr", "setup:osv", "off:code"],
  );
});

test("scannerName names known drivers and keeps an unknown id", () => {
  assert.equal(scannerName("osv"), "osv-scanner");
  assert.equal(scannerName("scalibr"), "SCALIBR");
  assert.equal(scannerName("something-new"), "something-new");
});

// ---- the organization's install block (audit P1-2) ----

const MIRROR_WHY =
  "your organization manages this machine, so scanner engines come only from the organization's server. That server provides no scanner mirror, so nothing is installed. Ask your administrator to turn it on (managed_node_uses_org_mirror)";

const BLOCKED_STEPS: ScanStep[] = [
  step("history", true),
  step("deps", true),
  step("code", false, `Opengrep is not installed: ${MIRROR_WHY}`, "Code rules (Opengrep)"),
  step("iac.trivy", false, `trivy is not installed: ${MIRROR_WHY}`, "IaC misconfigurations (Trivy)"),
  step("iac.kics", false, `kics is not installed: ${MIRROR_WHY}`, "IaC misconfigurations (KICS)"),
];

// One case per INSTALL_BLOCKS row: the code is read from the reason's end,
// and only the missing mirror covers every engine on the machine.
const BLOCK_CASES: { code: string; words: RegExp; machineWide: boolean }[] = [
  { code: "managed_node_uses_org_mirror", words: /provides no scanner mirror/, machineWide: true },
  { code: "scanner_source_not_allowed", words: /does not allow downloads from this source/, machineWide: false },
  { code: "mirror_fetch_failed", words: /mirror could not be reached/, machineWide: false },
];

test("every install block row has a case, in table order", () => {
  assert.deepEqual(
    INSTALL_BLOCKS.map((b) => b.code),
    BLOCK_CASES.map((c) => c.code),
  );
});

for (const c of BLOCK_CASES) {
  test(`install block ${c.code}: unavailable, no action, ${c.machineWide ? "machine-wide" : "this scanner only"}`, () => {
    const reason = `Opengrep is not installed: the words the daemon wrote (${c.code})`;
    assert.equal(installBlockOf(reason)?.code, c.code);
    assert.equal(installBlockOf(c.code)?.code, c.code, "the bare code reads too");
    const out = scannerProblems([], [step("code", false, reason)]);
    assert.equal(out.length, 1);
    assert.equal(out[0].kind, "off");
    assert.equal(out[0].setup, true);
    assert.equal(out[0].action, null);
    assert.match(out[0].words, /^Opengrep cannot be installed on this managed machine: /);
    assert.match(out[0].words, c.words);
    assert.doesNotMatch(out[0].words, /\(|_/, "no code in the words");
    assert.equal(machineInstallBlock([step("code", false, reason)]) !== null, c.machineWide);
  });
}

test("the blocked scanners are ONE quiet row, never counted as needing setup", () => {
  const projects = ["a", "b"].map((h) =>
    project(h, [run("osv", "not_scanned", "not_installed"), run("opengrep", "not_scanned", "not_installed"), run("scalibr", "clean")]),
  );
  const out = scannerProblems(projects, BLOCKED_STEPS);
  assert.equal(out.length, 1);
  const row = out[0];
  assert.equal(row.kind, "off");
  assert.equal(row.action, null);
  assert.equal(row.driver, INSTALL_BLOCKED_DRIVER);
  assert.equal(row.words, "osv-scanner, Opengrep, Trivy and KICS cannot be installed on this managed machine: your organization provides no scanner mirror");
  assert.deepEqual(row.drivers, ["osv", "code", "iac.trivy", "iac.kics"]);
  assert.deepEqual(row.projects, ["a", "b"]);
  assert.deepEqual(problemCounts(out), { failing: 0, setup: 0, off: 4, attention: 0 });
});

test("a bare not_installed run stays a setup step where no machine-wide block is known", () => {
  const projects = [project("a", [run("osv", "not_scanned", "not_installed")])];
  // A block on one scanner only (the mirror carries some engines) says
  // nothing about osv-scanner.
  const out = scannerProblems(projects, [step("code", false, "Opengrep is not installed: could not reach it (mirror_fetch_failed)")]);
  const osv = out.find((p) => p.driver === "osv");
  assert.equal(osv?.kind, "setup");
  assert.equal(osv?.words, "osv-scanner is not installed");
  assert.equal(out.find((p) => p.driver === "code")?.kind, "off");
});

test("one blocked scanner keeps its own driver; a failing row of another scanner stays apart", () => {
  const out = scannerProblems([project("a", [run("scalibr", "failed", "isolation_refused")])], [step("code", false, `Opengrep is not installed: ${MIRROR_WHY}`)]);
  assert.deepEqual(
    out.map((p) => [p.kind, p.driver]),
    [
      ["failing", "scalibr"],
      ["off", "code"],
    ],
  );
  assert.equal(out[1].words, "Opengrep cannot be installed on this managed machine: your organization provides no scanner mirror");
});

test("splitReasonCode keeps the words and lifts the code out", () => {
  assert.deepEqual(splitReasonCode(`trivy is not installed: ${MIRROR_WHY}`), {
    words: "trivy is not installed: your organization manages this machine, so scanner engines come only from the organization's server. That server provides no scanner mirror, so nothing is installed. Ask your administrator to turn it on",
    code: "managed_node_uses_org_mirror",
  });
  assert.deepEqual(splitReasonCode("KICS cannot be installed here: no mirror (managed_node_uses_org_mirror)."), { words: "KICS cannot be installed here: no mirror", code: "managed_node_uses_org_mirror" }, "a full stop after the code");
  assert.deepEqual(splitReasonCode("Blocked on this machine."), { words: "Blocked on this machine.", code: "" });
  assert.deepEqual(splitReasonCode("Code rules (Opengrep)"), { words: "Code rules (Opengrep)", code: "" }, "a name in brackets is not a code");
  assert.deepEqual(splitReasonCode(undefined), { words: "", code: "" });
});

test("quietWords: a reason that is no problem reads in muted words; a problem reads none", () => {
  assert.equal(quietWords("no_packages"), "no dependency files");
  assert.equal(quietWords("canceled"), "cancelled");
  for (const r of ["not_installed", "isolation_refused", "engine_failed", "", undefined]) assert.equal(quietWords(r), "", String(r));
});

test("componentAvailability: steps and runs name each component once", () => {
  const projects = [project("a", [run("osv", "not_scanned", "not_installed"), run("scalibr", "failed", "isolation_refused")])];
  const blocked = componentAvailability(projects, BLOCKED_STEPS);
  assert.deepEqual(
    [...blocked.entries()].map(([k, v]) => [k, v.state]).sort(),
    [
      ["security.scan.kics", "install_blocked"],
      ["security.scan.opengrep", "install_blocked"],
      ["security.scan.osv", "install_blocked"],
      ["security.scan.trivy", "install_blocked"],
    ],
  );
  assert.equal(blocked.get("security.scan.osv")?.words, "install blocked by your organization");
  const open = componentAvailability(projects, [step("code", false, "Opengrep is not installed")]);
  assert.equal(open.get("security.scan.opengrep")?.state, "not_installed");
  assert.equal(open.get("security.scan.osv")?.words, "not installed");
  assert.equal(open.has("security.scan.scalibr"), false, "a failing scan is not an availability fact");
});

test("stepUnavailable: blocked or not in this build; a step the person can set up is not", () => {
  const steps = [
    ...BLOCKED_STEPS,
    step("actionlint", false, "not in this build"),
    step("deps", false, "not selected (security.scan.scalibr or security.scan.osv)"),
  ];
  assert.equal(stepUnavailable(steps[2], steps), true);
  assert.equal(stepUnavailable(steps[5], steps), true);
  assert.equal(stepUnavailable(steps[6], steps), false, "turned off: the switch turns it on");
  assert.equal(stepUnavailable(steps[0], steps), false, "a ready step");
  assert.equal(stepUnavailable(step("code", false, "Opengrep is not installed"), []), false, "installable");
  assert.equal(
    unavailableStepWhy(steps[3], steps),
    "Trivy cannot be installed on this managed machine: your organization provides no scanner mirror",
  );
  assert.equal(unavailableStepWhy(steps[5], steps), "actionlint is not in this build");
});

// One case per FAMILY_RUN_RULES row (audit P1-7: "on" means it runs).
const FAMILY_CASES: { id: string; components: string[]; avail: [string, "not_installed" | "install_blocked"][]; waiting: string[]; words: string; detail: number }[] = [
  { id: "all_blocked", components: ["t", "k"], avail: [["t", "install_blocked"], ["k", "install_blocked"]], waiting: [], words: "on · install blocked by your organization", detail: 0 },
  { id: "none_installed", components: ["o"], avail: [["o", "not_installed"]], waiting: [], words: "on · not installed", detail: 0 },
  { id: "waiting", components: ["d"], avail: [], waiting: ["d"], words: "on · waiting for your accept", detail: 0 },
  { id: "runs", components: ["s", "o"], avail: [["o", "install_blocked"]], waiting: [], words: "on", detail: 1 },
];

test("every family run rule has a case, in table order", () => {
  assert.deepEqual(
    FAMILY_RUN_RULES.map((r) => r.id),
    FAMILY_CASES.map((c) => c.id),
  );
});

for (const c of FAMILY_CASES) {
  test(`family run state ${c.id}`, () => {
    const avail = new Map(c.avail.map(([k, s]) => [k, { state: s, words: s === "install_blocked" ? "install blocked by your organization" : "not installed", why: "" }]));
    const got = familyRunState({ state: "on", components: c.components }, avail, new Set(c.waiting), (id) => id.toUpperCase());
    assert.equal(got?.words, c.words);
    assert.equal(got?.detail.length, c.detail);
  });
}

test("family run state: a mixed family names each component that cannot run; a family that is not on is left to its switch state", () => {
  const avail = new Map([["o", { state: "install_blocked" as const, words: "install blocked by your organization", why: "" }]]);
  assert.deepEqual(familyRunState({ state: "on", components: ["s", "o"] }, avail, new Set(), (id) => (id === "o" ? "osv-scanner" : id))?.detail, [
    "osv-scanner: install blocked by your organization",
  ]);
  assert.equal(familyRunState({ state: "not_selected", components: ["o"] }, avail, new Set()), null);
});

test("switchPills: availability first, the build chip gone, beta and run labels in words", () => {
  const blocked = { state: "install_blocked" as const, words: "install blocked by your organization", why: "" };
  assert.deepEqual(
    switchPills(
      [
        { text: "In this build", tone: "success" },
        { text: "Beta on untested", tone: "warn" },
        { text: "Last run: isolated only", tone: "warn" },
        { text: "On after restart", tone: "accent" },
      ],
      blocked,
    ).map((p) => p.text),
    ["Install blocked by your organization", "Beta, not tested on this platform", "Runs only in an isolated sandbox", "On after restart"],
  );
  assert.deepEqual(
    switchPills([{ text: "In this build", tone: "success" }], { state: "not_installed", words: "not installed", why: "" }).map((p) => [p.text, p.tone]),
    [["Not installed", "warn"]],
  );
  // Unknown availability: the chip just goes; a named platform and the
  // not-in-build chip stay as they are.
  assert.deepEqual(
    switchPills([
      { text: "In this build", tone: "success" },
      { text: "Beta on Windows", tone: "warn" },
    ]).map((p) => p.text),
    ["Beta on Windows"],
  );
  assert.deepEqual(switchPills([{ text: "Not in this build", tone: "neutral" }]).map((p) => p.text), ["Not in this build"]);
});

test("runLabelWords", () => {
  assert.equal(runLabelWords("isolated only"), "Runs only in an isolated sandbox");
  assert.equal(runLabelWords("something new"), "something new");
});

test("unavailableStepsLine", () => {
  const blocked = [{ id: "code", label: "Code rules", ready: false, reason: "Opengrep is not installed: no mirror (managed_node_uses_org_mirror)" }];
  assert.equal(unavailableStepsLine(3, blocked), "3 scanners are not available on this managed machine");
  assert.equal(unavailableStepsLine(1, []), "1 scanner is not available on this machine");
});

test("codeWords", () => {
  assert.deepEqual(codeWords("managed_node_uses_org_mirror"), { words: "your organization provides no scanner mirror", code: "managed_node_uses_org_mirror" });
  assert.deepEqual(codeWords("database_missing"), { words: "database missing", code: "database_missing" });
});
