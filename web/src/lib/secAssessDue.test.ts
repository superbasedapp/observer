// secAssessDue.test.ts: the words and the ready plan of the Due reminder (lane
// A8, beta). The rules themselves are the server's (secassess.DecideDue, tested
// in Go); this pins what the web does with the answer: the chip says why, a
// project that was not checked is never read as up to date, the ready plan
// carries every named address and never the sub-agents choice, and the
// words use none of the module's clearance words or dashes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import { assessPlanPath } from "./secAssess.ts";
import {
  DUE_BETA_WORDS,
  DUE_HEADING,
  DUE_HEADING_AGAIN,
  DUE_OFF_HINT,
  DUE_PREPARE_FIRST_HINT,
  DUE_PREPARE_FIRST_LABEL,
  DUE_PREPARE_HINT,
  DUE_PREPARE_LABEL,
  dueAssessmentsHref,
  dueBetaWords,
  dueChipWords,
  dueDueProjects,
  dueHeading,
  dueHeld,
  dueLaterHint,
  dueNoticeOf,
  dueOverviewParts,
  dueParamOf,
  duePrepareWords,
  dueQuietOf,
  dueReadyIntro,
  dueReadyOf,
  type DueList,
  type DuePlan,
  type DueProject,
} from "./secAssessDue.ts";
import { fixRowOf } from "./secAssessFixes.ts";

function repoFile(rel: string): string {
  for (const f of [path.resolve(process.cwd(), "..", rel), path.resolve(process.cwd(), rel)]) {
    try {
      readFileSync(f);
      return f;
    } catch {
      // try the next place
    }
  }
  throw new Error(`${rel} is not found`);
}

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(repoFile("internal/secassess/testdata/clearance_words.json"), "utf8")));

function project(over: Partial<DueProject> & { state: DueProject["verdict"]["state"]; code: string }): DueProject {
  const { state, code, ...rest } = over;
  return { hash: "h1", name: "shop", on_disk: true, verdict: { state, code, words: "w", days: 41, ...(rest.verdict ?? {}) }, ...rest };
}

test("the chip says why: a newer release, or the days", () => {
  const rel = project({ state: "due", code: "due_release", verdict: { state: "due", code: "due_release", why: "a newer release v1.1.0 exists", words: "w", days: 3 } });
  assert.equal(dueChipWords(rel), "Due: a newer release v1.1.0 exists");
  const days = project({ state: "due", code: "due_days", verdict: { state: "due", code: "due_days", why: "last pen test 41 days ago", words: "w", days: 41 } });
  assert.equal(dueChipWords(days), "Due: last pen test 41 days ago");
});

test("only a Due project is shown as Due, a hidden one gets a quiet line with its undo", () => {
  const list = {
    projects: [
      project({ hash: "a", state: "due", code: "due_days", verdict: { state: "due", code: "due_days", why: "last pen test 41 days ago", words: "w", days: 41 } }),
      project({ hash: "b", state: "reminded", code: "reminded_later", remind_until: "2026-12-22T09:00:00Z", verdict: { state: "reminded", code: "reminded_later", why: "last pen test 41 days ago", words: "w", days: 41 } }),
      project({ hash: "c", state: "off", code: "turned_off", off: true, verdict: { state: "off", code: "turned_off", why: "a newer release v2 exists", words: "w", days: 4 } }),
      project({ hash: "d", state: "not_due", code: "up_to_date" }),
    ],
  };
  assert.deepEqual(dueDueProjects(list).map((p) => p.hash), ["a"]);
  const b = dueQuietOf(list.projects[1]);
  assert.equal(b?.undo, "show");
  assert.match(b?.text ?? "", /hidden until 2026-12-22/);
  const c = dueQuietOf(list.projects[2]);
  assert.equal(c?.undo, "on");
  assert.equal(dueQuietOf(list.projects[3]), null, "an up to date project says nothing");
  assert.equal(dueQuietOf(list.projects[0]), null, "a Due project has its chip, not a quiet line");
});

test("a check that could not run is never read as not due: it has a line and a row that says what to do", () => {
  for (const code of ["git_unavailable", "git_refused", "not_a_repo", "git_failed", "tags_unread", "folder_gone", "runs_unreadable"]) {
    const q = dueQuietOf(project({ state: "unchecked", code, verdict: { state: "unchecked", code, words: "The release check could not run.", days: 0 } }));
    assert.ok(q, code);
    assert.equal(q.state, "unchecked");
    assert.ok(q.fix !== "" && fixRowOf(q.fix), `${code} has a row in the table of fixes`);
  }
  const notices = dueNoticeOf({ runs_unreadable: true, runs_words: "The run history file cannot be read.", runs_code: "runs_unreadable", notes_unreadable: true, notes_words: "The file cannot be read.", notes_code: "note_unreadable" });
  assert.equal(notices.length, 2);
  assert.ok(notices.every((n) => fixRowOf(n.fix)));
});

test("the Overview names two projects and counts the rest", () => {
  const due = (h: string) => project({ hash: h, state: "due", code: "due_days", verdict: { state: "due", code: "due_days", why: "last pen test 41 days ago", words: "w", days: 41 } });
  const p = dueOverviewParts({ projects: [due("a"), due("b"), due("c"), due("d")] });
  assert.equal(p.shown.length, 2);
  assert.equal(p.more, 2);
  assert.deepEqual(dueOverviewParts({ projects: [] }), { shown: [], more: 0 });
});

test("the ready plan carries every named address and start choice and never the sub-agents choice", () => {
  const plan: DuePlan = {
    project: { project_root_hash: "h1", name: "shop", root_path: "/work/shop", on_disk: true },
    kind: "pentest_local",
    has_plan: true,
    last_run_id: "run1",
    target: "http://127.0.0.1:3000/",
    target_name: "web",
    start: "npm run dev",
    prepare: true,
    more: [
      { name: "api", url: "http://127.0.0.1:4000/", start: "none" },
      { name: "admin", url: "http://127.0.0.1:5000/", start: "" },
    ],
    addresses: [],
    sub_agents: false,
    sub_agents_was: true,
    notes: ["The agent's own sub-agents are off in this plan."],
  };
  const r = dueReadyOf(plan);
  assert.equal(r.projectHash, "h1");
  assert.equal(r.target, "http://127.0.0.1:3000/");
  assert.equal(r.choices.targetName, "web");
  assert.equal(r.choices.start, "npm run dev");
  assert.equal(r.choices.prepare, true);
  assert.deepEqual(r.choices.more?.map((m) => [m.name, m.url, m.start]), [
    ["api", "http://127.0.0.1:4000/", "none"],
    ["admin", "http://127.0.0.1:5000/", ""],
  ]);
  assert.equal(r.choices.subAgents, undefined, "the sub-agents choice is never carried");
  assert.deepEqual(r.notes, plan.notes);
  // The plan read for it names all three addresses and sets no sub-agents.
  const qs = new URL(assessPlanPath("pentest_local", r.projectHash, r.target, undefined, undefined, r.choices), "http://x").searchParams;
  const list = JSON.parse(qs.get("targets") ?? "[]") as { name: string; url: string }[];
  assert.deepEqual(list.map((a) => a.name), ["web", "api", "admin"]);
  assert.equal(qs.get("sub_agents"), null);
});

test("a project with no pen test opens the form with its usual choices", () => {
  const r = dueReadyOf({ project: { project_root_hash: "h2", name: "x", root_path: "/x", on_disk: true }, kind: "pentest_local", has_plan: false, addresses: [], sub_agents: false, notes: ["No pen test has been run on this project yet."] });
  assert.equal(r.hasPlan, false);
  assert.equal(r.target, "");
  assert.deepEqual(r.choices, {});
  assert.match(dueReadyIntro(false), /no pen test to repeat/);
});

test("the link, the held answer, the snooze words and the beta sentence", () => {
  assert.equal(dueAssessmentsHref("abc"), "/code-security?tab=assessments&due=abc");
  assert.equal(dueParamOf(new URLSearchParams("tab=assessments&due=abc")), "abc");
  assert.equal(dueParamOf(new URLSearchParams("tab=assessments")), "");
  assert.equal(dueHeld({ code: "confirm_required" }), true);
  assert.equal(dueHeld({ ok: true }), false);
  assert.match(dueLaterHint(7), /7 days/);
  assert.equal(dueBetaWords({ beta: "from the server" }), "from the server");
  assert.equal(dueBetaWords({}), DUE_BETA_WORDS);
});

test("no sentence of the reminder uses a dash or a clearance word", () => {
  const all: string[] = [DUE_BETA_WORDS, DUE_OFF_HINT, DUE_PREPARE_HINT, DUE_PREPARE_FIRST_HINT, DUE_PREPARE_FIRST_LABEL, DUE_HEADING, DUE_HEADING_AGAIN, dueLaterHint(7), dueReadyIntro(true), dueReadyIntro(false)];
  for (const t of all) {
    assert.ok(!t.includes("—") && !t.includes("–"), t);
    assert.doesNotMatch(t, BANNED, t);
  }
});

test("the lists have no project that is Due and also hidden", () => {
  const l = { projects: [project({ state: "reminded", code: "reminded_later", remind_until: "2026-12-22T00:00:00Z" })] } as Pick<DueList, "projects">;
  assert.equal(dueDueProjects(l).length, 0);
});

test("a project with no pen test yet is worded as a first pen test, never as another one", () => {
  const noRun = project({ state: "due", code: "due_no_run", verdict: { state: "due", code: "due_no_run", why: "no pen test yet", words: "w", days: 0 } });
  const hidden = project({ state: "off", code: "turned_off", verdict: { state: "off", code: "turned_off", words: "w", days: 0, hidden_code: "due_no_run" } });
  const again = project({ state: "due", code: "due_days", verdict: { state: "due", code: "due_days", why: "last pen test 41 days ago", words: "w", days: 41 } });
  assert.deepEqual(duePrepareWords(noRun), { label: "Prepare a plan", hint: "Opens the start form. Nothing starts until you press Start there." });
  assert.deepEqual(duePrepareWords(again), { label: DUE_PREPARE_LABEL, hint: DUE_PREPARE_HINT });
  assert.equal(dueHeading([again]), "Due for another pen test");
  assert.equal(dueHeading([noRun]), "Due for a pen test");
  assert.equal(dueHeading([again, noRun]), "Due for a pen test", "a mixed list reads neutral");
  assert.equal(dueHeading([again, hidden]), "Due for a pen test", "a turned-off project that would say no pen test yet counts too");
  assert.equal(dueHeading([]), "Due for a pen test");
  assert.match(DUE_OFF_HINT, /switch the rules off in Settings\.$/);
});
