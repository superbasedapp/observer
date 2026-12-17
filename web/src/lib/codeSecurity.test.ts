import { test } from "node:test";
import assert from "node:assert/strict";
import {
  commitHref,
  failingRuns,
  defaultPickerProject,
  DEFAULT_PICK_RULES,
  findingWhere,
  gateWords,
  heldApproveHref,
  isInToolHome,
  isRealPath,
  PICKER_SEPARATOR,
  pickerProjects,
  projectFilterLabel,
  projectHref,
  projectLabel,
  projectScanState,
  scanJobLine,
  scanProgress,
  scanSummary,
  scanToast,
  sessionHref,
  sortProjects,
  worstSeverity,
  type ScanJob,
  type SecurityProject,
} from "./codeSecurity.ts";

const HASH = "9afe4a86fa816d7b0a3fd01f80c25cbc449770305d468251aa8f1ed1c6d0b018";

function row(over: Partial<SecurityProject>): SecurityProject {
  return {
    project_root_hash: HASH,
    name: "",
    active: true,
    state: "clean",
    reason: "clean",
    blocking: 0,
    open: 0,
    counts: [],
    runs: [],
    ...over,
  };
}

// The regression: a project row never renders as its root hash (whose
// 12-character prefix read as a git commit id).
test("projectLabel names a project, never its hash", () => {
  assert.equal(projectLabel(row({ name: "superbased-observer" })), "superbased-observer");
  assert.equal(projectLabel(row({ root_path: "/mnt/d/programsx/test-project" })), "test-project");
  assert.equal(projectLabel(row({ root_path: "D:\\code\\app\\" })), "app");
  const unknown = projectLabel(row({}));
  assert.match(unknown, /^Unknown project \(9afe4a86\)$/);
  for (const r of [row({ name: "x" }), row({ root_path: "/a/b" }), row({})]) {
    assert.notEqual(projectLabel(r), HASH.slice(0, 12));
  }
});

// A Findings project filter the status read cannot resolve (a stale link)
// says so; before the read answers it is the short-hash form; never the
// bare value.
test("projectFilterLabel names a filter value honestly", () => {
  const index = new Map([[HASH, row({ name: "superbased-observer" })]]);
  const other = "f0291b30a69afb1097ff664423afc98c27da82659e501bd7bf1a974d98611ae3";
  assert.equal(projectFilterLabel(HASH, index), "superbased-observer");
  assert.equal(projectFilterLabel(other, index), "Project no longer tracked (f0291b30)");
  assert.equal(projectFilterLabel(other, new Map()), "Project no longer tracked (f0291b30)");
  assert.equal(projectFilterLabel(other, null), "Unknown project (f0291b30)");
  for (const label of [projectFilterLabel(other, index), projectFilterLabel(other, null)]) {
    assert.notEqual(label, other);
  }
});

test("links resolve to the existing detail views, or null", () => {
  assert.equal(projectHref(5), "/projects?project=5");
  assert.equal(projectHref(undefined), null);
  assert.equal(projectHref(0), null);
  assert.equal(commitHref(5, "abc123"), "/projects?project=5&dtab=commits&sha=abc123");
  assert.equal(commitHref(undefined, "abc123"), null);
  assert.equal(sessionHref("s A"), "/sessions?session=s%20A");
  assert.equal(sessionHref(""), null);
});

test("findingWhere", () => {
  assert.equal(findingWhere({ rel_path: "a.go", start_line: 3 }), "a.go:3");
  assert.equal(findingWhere({ rel_path: "a.go", start_line: 0 }), "a.go");
  assert.equal(findingWhere({ rel_path: "", start_line: 0 }), "the project");
});

test("sortProjects puts what needs attention first", () => {
  const got = sortProjects([
    row({ name: "c", state: "clean" }),
    row({ name: "idle", state: "clean", active: false, open: 0 }),
    row({ name: "b", state: "dirty", open: 1 }),
    row({ name: "a", state: "blocking", open: 1 }),
    row({ name: "many", state: "clean", open: 9 }),
  ]).map((r) => r.name);
  assert.deepEqual(got, ["a", "b", "many", "c", "idle"]);
});

test("worstSeverity and failingRuns", () => {
  assert.equal(worstSeverity([{ category: "x", severity: "low", n: 1 }, { category: "x", severity: "high", n: 2 }]), "high");
  assert.equal(worstSeverity([]), "");
  const runs = [
    { driver: "native", scope: "commit", outcome: "clean", findings: 0, started_at: "", duration_ms: 0 },
    { driver: "scalibr", scope: "scheduled", outcome: "failed", findings: 0, started_at: "", duration_ms: 0 },
  ];
  assert.deepEqual(failingRuns(runs).map((r) => r.driver), ["scalibr"]);
});

test("scanSummary", () => {
  const s = scanSummary([
    row({ state: "blocking", open: 2, last_scan_at: "2026-11-02T10:00:00Z" }),
    row({ open: 1, last_scan_at: "2026-11-02T12:00:00Z", runs: [{ driver: "osv", scope: "s", outcome: "not_scanned", findings: 0, started_at: "", duration_ms: 0 }] }),
  ]);
  assert.deepEqual(s, { projects: 2, blocking: 1, open: 3, failing: 1, lastScanAt: "2026-11-02T12:00:00Z" });
});

function job(over: Partial<ScanJob>): ScanJob {
  return { id: "j", state: "running", scope: "all", started_at: "", total: 4, done: 1, projects: [], ...over };
}

test("scan job lines, progress and toast", () => {
  const running = job({ current: { project_root_hash: HASH, name: "app", step: "Code rules" } });
  assert.equal(scanJobLine(running), "Scanning 1 of 4 projects: Code rules on app");
  assert.equal(scanProgress(running), 0.25);
  assert.equal(projectScanState(running, HASH), "scanning");
  assert.equal(projectScanState(running, "other"), "blocked");
  assert.equal(projectScanState(null, HASH), "idle");
  const done = job({
    state: "done",
    scope: "project",
    total: 1,
    done: 1,
    projects: [{ project_root_hash: HASH, name: "app", steps: [{ id: "code", label: "Code", outcome: "findings", findings: 2, new: 1 }] }],
  });
  assert.equal(scanJobLine(done), "Scanned app: 2 finding(s), 1 new");
  assert.equal(scanToast(done).variant, "warn");
  const failed = job({
    state: "done",
    total: 1,
    done: 1,
    projects: [{ project_root_hash: HASH, name: "app", steps: [{ id: "deps", label: "Deps", outcome: "failed", findings: 0, new: 0 }] }],
  });
  assert.equal(scanToast(failed).variant, "danger");
  assert.match(scanJobLine(failed), /1 step\(s\) failed/);
});

// The finding drawer's approve pointer (dashboard CLI parity plan B-CS7): an
// open finding that holds a commit links to its verdict on Security >
// Verdicts, where the commit gate's approve lives; any other finding links
// nowhere.
test("heldApproveHref points at Security > Verdicts for an open finding holding a commit", () => {
  const cases: { name: string; status: string; commits: unknown[]; want: string | null }[] = [
    { name: "open, held", status: "open", commits: [{ sha: "a" }], want: "/security?tab=verdicts" },
    { name: "open, holds nothing", status: "open", commits: [], want: null },
    { name: "closed, held", status: "fixed", commits: [{ sha: "a" }], want: null },
  ];
  for (const c of cases) assert.equal(heldApproveHref({ status: c.status }, c.commits), c.want, c.name);
});

// ---- Project pickers (audit P2-11) ----

test("pickerProjects lists only projects with a real folder, once each", () => {
  const out = pickerProjects([
    row({ project_root_hash: "a", name: "app", root_path: "/mnt/d/code/app", active: true }),
    row({ project_root_hash: "a", name: "app", root_path: "/mnt/d/code/app", active: true }),
    row({ project_root_hash: "u", name: "", root_path: undefined, active: false }),
    row({ project_root_hash: "c", name: "", root_path: "[cursor]", active: true }),
    row({ project_root_hash: "w", name: "win", root_path: "C:\\code\\win", active: false }),
    row({ project_root_hash: "x", name: "bad", root_path: "C:Users\\me\\x", active: true }),
    row({ project_root_hash: "r", name: "root", root_path: "/", active: true }),
  ]);
  assert.deepEqual(
    out.map((p) => [p.project_root_hash, p.label, p.path]),
    [
      ["a", "app", "/mnt/d/code/app"],
      ["w", "win", "C:\\code\\win"],
    ],
  );
  for (const p of out) assert.doesNotMatch(p.label, /Unknown project/);
});

test("pickerProjects: a shared name shows its path; active first, then idle, each alphabetical", () => {
  const out = pickerProjects([
    row({ project_root_hash: "1", name: "cx", root_path: "/tmp/a/cx", active: true }),
    row({ project_root_hash: "2", name: "zeta", root_path: "/z", active: true }),
    row({ project_root_hash: "3", name: "cx", root_path: "/tmp/b/cx", active: true }),
    row({ project_root_hash: "4", name: "", root_path: "/home/me/alpha", active: false }),
  ]);
  assert.deepEqual(
    out.map((p) => [p.label, p.active]),
    [
      [`cx${PICKER_SEPARATOR}/tmp/a/cx`, true],
      [`cx${PICKER_SEPARATOR}/tmp/b/cx`, true],
      ["zeta", true],
      ["alpha", false],
    ],
  );
  assert.equal(out[3].name, "alpha", "a nameless project is named by its folder");
});

test("isRealPath", () => {
  for (const p of ["/home/me/app", "/tmp", "C:\\code", "d:/x"]) assert.equal(isRealPath(p), true, p);
  for (const p of ["", "/", "[cursor]", "C:Users\\me", "relative/path", undefined]) assert.equal(isRealPath(p), false, String(p));
});

// ---- The commit gate in words (audit P3-3) ----

test("gateWords: plain words per state, what it means in the title", () => {
  const dirty = gateWords({ state: "dirty", reason: "unscanned_activity", blocking: 0 });
  assert.equal(dirty.words, "changes not scanned");
  assert.equal(dirty.tone, "neutral"); // normal on an active machine, not a warning
  assert.match(dirty.title, /AI agent changed files after the last scan/);
  assert.deepEqual(
    [gateWords({ state: "clean", reason: "clean", blocking: 0 }).words, gateWords({ state: "clean", reason: "clean", blocking: 0 }).tone],
    ["clean", "success"],
  );
  const blocking = gateWords({ state: "blocking", reason: "blocking_findings", blocking: 2 });
  assert.equal(blocking.words, "blocks commits (2)");
  assert.equal(blocking.tone, "danger");
  assert.match(blocking.title, /^2 open findings block a commit/);
  const unknown = gateWords({ state: "unknown", reason: "posture_missing", blocking: 0 });
  assert.equal(unknown.words, "not known");
  assert.match(unknown.title, /^No scan record exists for this project yet\. /);
  assert.equal(gateWords({ state: "absent", reason: "module_inactive", blocking: 0 }).words, "not checked");
  const odd = gateWords({ state: "brand_new", reason: "some_reason", blocking: 0 });
  assert.deepEqual([odd.words, odd.tone, odd.title], ["brand new", "neutral", "some reason"]);
  // Never a raw id in the words.
  for (const s of ["dirty", "clean", "blocking", "unknown", "absent"]) {
    assert.doesNotMatch(gateWords({ state: s, reason: "", blocking: 1 }).words, /^(dirty|absent)$|_/);
  }
});

// ---- The project a picker opens on ----

type Src = Parameters<typeof pickerProjects>[0][number];
const base = (over: Partial<Src> & { project_root_hash: string }): Src => ({ name: over.project_root_hash, root_path: `/code/${over.project_root_hash}`, active: true, ...over });
const SCANNED = [{ outcome: "clean" }];

// One case per DEFAULT_PICK_RULES row: the rule alone decides between a and b.
const PICK_CASES: Record<string, [Src, Src]> = {
  outside_tool_home: [
    base({ project_root_hash: "a", runs: SCANNED }),
    base({ project_root_hash: "b", root_path: "/home/me/.claude/projects/b", runs: SCANNED, last_scan_at: "2026-12-14T00:00:00Z" }),
  ],
  scanned: [
    base({ project_root_hash: "a", runs: [{ outcome: "findings" }] }),
    base({ project_root_hash: "b", runs: [{ outcome: "not_scanned" }], last_scan_at: "2026-12-14T00:00:00Z" }),
  ],
  active: [base({ project_root_hash: "a", runs: SCANNED }), base({ project_root_hash: "b", runs: SCANNED, active: false, last_scan_at: "2026-12-14T00:00:00Z" })],
  newest_scan: [
    base({ project_root_hash: "b", runs: SCANNED, last_scan_at: "2026-12-14T00:00:00Z" }),
    base({ project_root_hash: "a", runs: SCANNED, last_scan_at: "2026-12-01T00:00:00Z", last_session_at: "2026-12-14T00:00:00Z" }),
  ],
  newest_session: [
    base({ project_root_hash: "b", runs: SCANNED, last_session_at: "2026-12-14T00:00:00Z" }),
    base({ project_root_hash: "a", runs: SCANNED, last_session_at: "2026-12-01T00:00:00Z" }),
  ],
};

test("DEFAULT_PICK_RULES: one case per row, the rule alone decides", () => {
  assert.deepEqual(Object.keys(PICK_CASES), DEFAULT_PICK_RULES.map((r) => r.id));
  for (const [id, [want, other]] of Object.entries(PICK_CASES)) {
    for (const rows of [[want, other], [other, want]]) {
      assert.equal(pickerProjects(rows)[0].project_root_hash, want.project_root_hash, id);
      assert.equal(defaultPickerProject(pickerProjects(rows))?.project_root_hash, want.project_root_hash, id);
    }
  }
});

test("the default opens on a scanned repository, never a tool home, and comes first", () => {
  const out = pickerProjects([
    base({ project_root_hash: "deep", name: "2026-12-06_deep", root_path: "/tmp/scratchpad/apply/logs/2026-12-06_deep", runs: [{ outcome: "not_scanned" }], last_scan_at: "2026-12-13T00:00:00Z" }),
    base({ project_root_hash: "cc", name: "D--programsx-superbased-observer", root_path: "/mnt/c/Users/me/.claude/projects/D--programsx-superbased-observer", runs: SCANNED, last_scan_at: "2026-12-14T09:00:00Z" }),
    base({ project_root_hash: "sbo", name: "superbased-observer", root_path: "/mnt/d/programsx/superbased-observer", runs: [{ outcome: "findings" }], last_scan_at: "2026-12-14T04:41:06Z" }),
    base({ project_root_hash: "idle", name: "aaa", active: false }),
  ]);
  assert.equal(out[0].name, "superbased-observer");
  assert.deepEqual(out.slice(1).map((p) => p.name), ["2026-12-06_deep", "D--programsx-superbased-observer", "aaa"], "the rest stay active first, alphabetical");
  assert.equal(out.find((p) => p.project_root_hash === "cc")?.toolHome, true);
  // Every project in a tool home: the best of them, rather than none.
  assert.equal(defaultPickerProject(pickerProjects([base({ project_root_hash: "x", root_path: "/home/me/.observer/workspaces/x" })]))?.project_root_hash, "x");
  assert.equal(defaultPickerProject([]), undefined);
});

test("isInToolHome", () => {
  for (const p of ["/home/me/.claude/projects/x", "C:\\Users\\me\\.observer\\workspaces\\y"]) assert.equal(isInToolHome(p), true, p);
  for (const p of ["/mnt/d/code/app", "/home/me/my.app", "/a/../b"]) assert.equal(isInToolHome(p), false, p);
});
