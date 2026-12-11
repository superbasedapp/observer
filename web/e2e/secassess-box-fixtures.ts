import { readFileSync } from "node:fs";
import type { Page } from "@playwright/test";
import { KINDS, PROJECT_ALPHA, mockAll, type Json, type Wire } from "./secassess-workflow-fixtures.ts";

// Answers for the box assessment's workflow spec (security-assessments-box.spec.ts, the review
// docs/audits/security-assessments-box-e2e-review-2026-12-08.md): the kind row, a plan for each shape the
// rules can answer, a run in every state the card shows and the report each one wrote, in the exact
// shape of the server's answers.
//
// Where the words come from. Nothing here is typed by hand: every sentence, count, state and file
// the page shows is what the REAL handlers answered, recorded in secassess-box-answers.json by the Go test
// cmd/observer/security_assess_box_answers_test.go (a fake sandbox node, a scripted scanner, the same
// routes the dashboard serves), with the parts that differ on every run (run ids, times, the
// project's hash and path, the plan's tokens) replaced by placeholders that this file fills. That
// test compares the handlers' answers with the JSON on every run, so a word the server changes
// fails there until the file is regenerated (BOX_FIXTURES_WRITE=1, see the test) and the spec is
// run against it. What this file adds is only what a stub cannot say from a single answer: a run's
// id, the order of the list, the states a one-shot harness cannot reach (interrupted, a failed or
// left-out import), and the plan's echo of the steps and folder a person typed.

type Answers = {
  kind: Json;
  kind_off: Json;
  runs: Record<string, Json>;
  reports: Record<string, string>;
  imports: Record<string, Json>;
  deleted: Record<string, Json>;
  plans: Record<string, Json>;
  running: Json;
  stopped_listed: Json;
};

export const ANSWERS: Answers = JSON.parse(readFileSync(new URL("./secassess-box-answers.json", import.meta.url), "utf8"));

/** The project the runs and plans belong to: the server's own harness names it "app", and its words (the consent line, the report title) say so. */
export const BOX_PROJECT = { project_root_hash: "hash-app", name: "app", root_path: "/work/app", active: true, state: "ready", reason: "", blocking: 0, open: 4, counts: [], runs: [] };

export const BOX_KIND_TITLE = "Scan this code in a sandbox box";

/** The newest run of the list was made at this time and the others an hour apart before it: a week before the day this was written, so no run is ever in the future. */
const T0 = Date.parse("2026-12-01T09:00:00Z");

/** A fixed run id for a run of the fixture: 16 hex digits, as the server mints them. */
export function boxId(n: number): string {
  return `00000000000b${n.toString(16).padStart(4, "0")}`;
}

/** The runs of the list, newest first, by the name of the real scenario each one is. */
export const BOX_ORDER = [
  "running",
  "found3",
  "found3of40",
  "none41",
  "none38of40",
  "outcap",
  "one1",
  "canarymissing",
  "timeout",
  "posturerefused",
  "leftover",
  "stopped",
  "many1500",
  "interrupted",
  "deleted",
  "importfailed",
  "leftout",
] as const;

export type BoxScenario = (typeof BOX_ORDER)[number];

/** The run's id by scenario. */
export const BOX_ID = Object.fromEntries(BOX_ORDER.map((n, i) => [n, boxId(i + 1)])) as Record<BoxScenario, string>;

/** The row's position in the list (the card lists runs in this order). */
export function boxRowIndex(name: BoxScenario): number {
  return BOX_ORDER.indexOf(name);
}

type Fill = { id: string; at: string; end: string };

/** fill replaces the placeholders the Go test left for what differs on every run. */
function fill(v: unknown, f: Fill, key = ""): unknown {
  if (typeof v === "string") {
    switch (v) {
      case "<id>":
      case "<run>":
        return f.id;
      case "<time>":
        return key === "ended_at" ? f.end : f.at;
      case "<project>":
        return BOX_PROJECT.project_root_hash;
      case "<root>":
        return BOX_PROJECT.root_path;
      case "<token>":
        return "tok-fixture";
      case "<scope>":
        return "nongit:fixture";
      default:
        return v;
    }
  }
  if (Array.isArray(v)) return v.map((x) => fill(x, f, key));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, f, k)]));
  return v;
}

function clone<T>(x: T): T {
  return JSON.parse(JSON.stringify(x));
}

/** The answer's own run (a row of the real list, a real import or delete answer) made the fixture's: its id, its project, its times. */
function place(raw: Json, name: BoxScenario): Json {
  const i = boxRowIndex(name);
  const at = new Date(T0 - (i + 1) * 3_600_000).toISOString();
  const end = new Date(Date.parse(at) + 20_000).toISOString();
  const r = fill(clone(raw), { id: BOX_ID[name], at, end }) as Json;
  // The harness reports to a fake organization; the page's "reported" pill is not under test here.
  delete r.reported;
  delete r.tenancy;
  return { ...r, project_name: BOX_PROJECT.name };
}

/** The real list answer's row of one scenario, as the card shows it; `over` replaces fields (a box block is merged). */
export function boxRun(name: BoxScenario | string, over: Json = {}): Json {
  const raw = rawRun(name);
  const base = place(raw, name as BoxScenario);
  const { box: boxOver, ...rest } = over;
  const out: Json = { ...base, ...rest };
  if (base.box || boxOver) out.box = { ...(base.box as Json), ...((boxOver as Json) ?? {}) };
  return out;
}

function rawRun(name: string): Json {
  switch (name) {
    case "stopped":
      return ANSWERS.stopped_listed;
    case "interrupted":
      return ANSWERS.runs.none41;
    case "deleted":
      return ANSWERS.deleted.none41;
    case "importfailed":
      return ANSWERS.runs.found3of40;
    case "leftout":
      return ANSWERS.imports.many1500;
    case "running":
      return ANSWERS.running;
    default: {
      const r = ANSWERS.runs[name];
      if (!r) throw new Error(`no recorded answer for the scenario ${name}`);
      return r;
    }
  }
}

/** Every state the card shows: the real answers of the handlers, plus the states a one-shot harness cannot reach (an interrupted run, an import that failed, an import that left findings out). */
export function boxRuns(): Json[] {
  return BOX_ORDER.map((n) => {
    switch (n) {
      case "interrupted":
        return boxRun(n, {
          state: "interrupted",
          can_stop: undefined,
          box: {
            phase: "interrupted",
            stop_why: "daemon_stopped",
            stop_words: "the daemon stopped before the run was done",
            boxes_gone: true,
            done: 1,
            checkpoint_lost: true,
            results: [{ step: "sast", status: "not_run", reason: "daemon_stopped", title: "Code rules", words: "not run: the daemon stopped before it got here", findings: 0, engine: "Opengrep" }],
          },
        });
      case "importfailed":
        return boxRun(n, { state: "import_failed", import: { at: "2026-12-08T05:00:00Z", outcome: "failed", reason: "too_large", prepared: 0, findings: 0, new: 0, with_lineage: 0 } });
      case "leftout":
        // An import that left three results out and refused three more in its preparation: 1,500 reported, 1,497 imported.
        return boxRun(n, {
          import: { at: "2026-11-30T09:00:00Z", outcome: "imported", prepared: 1497, prep_refused: { duplicate: 2, no_location: 1 }, dropped: 3, findings: 1497, new: 1497, with_lineage: 0 },
          box: { findings: 1497 },
        });
      default:
        return boxRun(n);
    }
  });
}

/** The real report of a run, by scenario (the 1,500 finding report is 120 KiB and is not kept). */
export function boxReport(name: string): string | null {
  const text = ANSWERS.reports[name === "deleted" ? "none41" : name === "stopped" ? "outcap" : name];
  if (text === undefined) return null;
  const started = String(boxRun(name).created_at).slice(0, 16).replace("T", " ");
  return text.replace("Run `<run>`", `Run \`${BOX_ID[name as BoxScenario] ?? ""}\``).replace("started <time> UTC", `started ${started} UTC`);
}

/** The kind row of the box, as the server serves it (on, or off with the reason and its code). */
export function boxKindRow(off = false): Json {
  return clone(off ? ANSWERS.kind_off : ANSWERS.kind);
}

/** What the plan route answers for a query: the real plan of the shape the query names, with the steps and the folder the person chose echoed the way the server echoes them. */
export function boxPlanFor(u: URL, n: number): Json {
  const sub = u.searchParams.get("subdir") ?? "";
  const sandbox = u.searchParams.get("sandbox") ?? "";
  const steps = u.searchParams.get("steps");
  let name = "default";
  if (sub === "../x") name = "badsubdir";
  else if (sub === "nodir") name = "nodir";
  else if (sandbox === "zz-weak") name = "weak";
  else if (sandbox === "zz-offline") name = "offline";
  else if (steps === "sast") name = "sastonly";
  return boxPlan(name, n);
}

/** One of the recorded plans (several, two, norows, off, weak, offline, badsubdir, nodir, sastonly, default), with a fresh run id. */
export function boxPlan(name: string, n = 1): Json {
  const raw = ANSWERS.plans[name];
  if (!raw) throw new Error(`no recorded plan for ${name}`);
  const plan = fill(clone(raw), { id: "plan", at: "2026-12-08T09:00:00Z", end: "2026-12-08T09:00:00Z" }) as Json;
  plan.run_id = `plan${String(n).padStart(12, "0")}`;
  const project = plan.project as Json;
  project.name = BOX_PROJECT.name;
  project.project_root_hash = BOX_PROJECT.project_root_hash;
  project.root_path = BOX_PROJECT.root_path;
  return plan;
}

export type BoxWire = Wire & {
  /** The list answers 500, as when the run records cannot be read. */
  listError?: boolean;
  /** How long the plan route holds each read, in milliseconds (a slow provider read). */
  planDelayMs?: number;
  planOf?: (u: URL, n: number) => { status: number; json: Json };
  launchAnswer?: (body: Json) => { status: number; json: Json };
  importAnswer?: (run: Json) => { status: number; json?: Json; body?: string };
  /** The kind rows the list answers (the box row is on unless this says otherwise). */
  boxOff?: boolean;
  /** The run ids asked of the import, stop and delete-data routes, and the report route. */
  imports: string[];
  stops: string[];
  deletes: string[];
  reports: string[];
  /** Any request that was not a read and not one of the routes above. */
  blocked: string[];
  listCalls: number;
  importAvailable: boolean;
};

export function newBoxWire(runs: Json[] = boxRuns(), over: Partial<BoxWire> = {}): BoxWire {
  return {
    runs,
    plans: [],
    modelReads: [],
    launches: [],
    posts: [],
    imports: [],
    stops: [],
    deletes: [],
    reports: [],
    blocked: [],
    listCalls: 0,
    importAvailable: true,
    projects: [PROJECT_ALPHA, BOX_PROJECT],
    ...over,
  };
}

/** The scenario a run id belongs to. */
export function boxNameOf(id: string): BoxScenario | undefined {
  return BOX_ORDER.find((n) => BOX_ID[n] === id);
}

function setRun(wire: BoxWire, id: string, row: Json) {
  const i = wire.runs.findIndex((r) => r.id === id);
  if (i >= 0) wire.runs[i] = row;
}

/** mockBox stubs the assessment routes on top of mockAll: the list (with the box kind), the plan, the launch, the import, Stop, Delete evidence and the report. A request that is a write and is not one of these routes is refused and recorded. */
export async function mockBox(page: Page, wire: BoxWire) {
  await mockAll(page, wire);
  // The lowest priority of the routes below: a write to any other route never reaches the real node.
  await page.route("**/api/**", (route) => {
    const m = route.request().method();
    if (m !== "GET" && m !== "HEAD") {
      wire.blocked.push(`${m} ${new URL(route.request().url()).pathname}`);
      return route.fulfill({ status: 403, json: { error: "blocked by the spec" } });
    }
    return route.fallback();
  });
  await page.route("**/api/jobs*", (route) => route.fulfill({ json: { confirm_token: "tok", jobs: [] } }));
  await page.route("**/api/security/status", (route) => route.fulfill({ json: { module: "code-security", projects: wire.projects ?? [PROJECT_ALPHA, BOX_PROJECT] } }));
  await page.route(/\/api\/security\/assessments(\?.*)?$/, (route) => {
    wire.listCalls++;
    if (wire.listError) return route.fulfill({ status: 500, json: { error: "the run record could not be read" } });
    const kinds = [...KINDS, boxKindRow(wire.boxOff)];
    return route.fulfill({ json: { kinds, runs: wire.runs, import_available: wire.importAvailable, launch: true } });
  });
  await page.route("**/api/security/assessments/plan*", async (route) => {
    const u = new URL(route.request().url());
    wire.plans.push(u);
    const n = wire.plans.length;
    if (wire.planDelayMs) await new Promise((r) => setTimeout(r, wire.planDelayMs));
    const answer = wire.planOf ? wire.planOf(u, n) : { status: 200, json: boxPlanFor(u, n) };
    return route.fulfill({ status: answer.status, json: answer.json });
  });
  await page.route("**/api/security/assessments/launch", async (route) => {
    const body = route.request().postDataJSON() as Json;
    wire.launches.push(body);
    const a = wire.launchAnswer
      ? wire.launchAnswer(body)
      : (() => {
          const added = boxRun("running", { id: body.run_id as string, created_at: new Date(T0).toISOString() });
          wire.runs = [added, ...wire.runs];
          return { status: 200, json: { run_id: body.run_id, run: added } };
        })();
    return route.fulfill({ status: a.status, json: a.json });
  });
  await page.route("**/api/security/assessments/import", async (route) => {
    const body = route.request().postDataJSON() as { run: string };
    wire.imports.push(body.run);
    const run = wire.runs.find((r) => r.id === body.run) as Json;
    const a = wire.importAnswer
      ? wire.importAnswer(run)
      : (() => {
          const done = place(ANSWERS.imports.found3, "found3");
          const row = { ...done, id: body.run };
          setRun(wire, body.run, row);
          return { status: 200, json: { run: row } };
        })();
    if (a.json) return route.fulfill({ status: a.status, json: a.json });
    return route.fulfill({ status: a.status, contentType: "text/plain", body: a.body ?? "" });
  });
  await page.route("**/api/security/assessments/stop", async (route) => {
    const body = route.request().postDataJSON() as { run: string };
    wire.stops.push(body.run);
    // The real answer of the list a moment after a Stop: the run has ended and says why.
    const row = { ...place(ANSWERS.stopped_listed, "stopped"), id: body.run };
    setRun(wire, body.run, row);
    return route.fulfill({ json: { run: row } });
  });
  await page.route("**/api/security/assessments/delete-data", async (route) => {
    const body = route.request().postDataJSON() as { run: string };
    wire.deletes.push(body.run);
    const prior = wire.runs.find((r) => r.id === body.run) as Json;
    // The real answer after a delete: the files are gone and nothing else of the row changes (the step results stay).
    const row = { ...prior, state: "ended_empty", files: { report: false, sarif: false, commands: false, model: false }, has_data: undefined, report_bytes: 0 };
    setRun(wire, body.run, row);
    return route.fulfill({ json: { run: row } });
  });
  await page.route("**/api/security/assessments/report*", (route) => {
    const id = new URL(route.request().url()).searchParams.get("run") ?? "";
    wire.reports.push(id);
    const name = boxNameOf(id);
    const text = name ? boxReport(name) : null;
    if (text === null) return route.fulfill({ status: 404, contentType: "text/plain", body: "the report is not there yet" });
    return route.fulfill({ status: 200, contentType: "text/plain", headers: { "X-Observer-Redacted": "0" }, body: text });
  });
}
