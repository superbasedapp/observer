/**
 * Run control over the SDK control API (AI gateway wave 2, lane W2-RUN, gap
 * row J3): start a run with the caps the app declares, read it back, kill it
 * (and its descendants). Online only: `<orgUrl>/v1/sdk/runs` with the SDK key
 * (scope `sdk:write`), the organization's AI gateway being what holds runs.
 *
 * Unlike scores and prompts these reject: the caller needs the answer (a
 * started run, a run's state) to go on. A failure rejects with
 * {@link RunControlError}; a bad run id or no service with `RunProblemError`
 * before any call.
 */

import { call, targets, type ControlOptions, type ControlResponse } from "./control.js";
import type { PlanRefusalError } from "./planrefusal.js";
import { RunProblemError, runHeaders, type RunLimits } from "./runlimits.js";

/** The SDK control API's runs collection, under `<orgUrl>/v1/sdk`. */
export const RUNS_PATH = "/runs";

/** A run's state on the gateway. */
export type RunState = "open" | "killed" | "expired";

/** A run as the gateway holds it (the `run` object of the control API's answers). */
export interface RunView {
  runId: string;
  parentRunId: string | null;
  service: string;
  /** 0 for a root run, the parent's depth plus one for a child. */
  depth: number;
  /** The run's caps in force (null: uncapped on that axis). */
  caps: { requests: number | null; usd: number | null; tokens: number | null; wallClockSeconds: number | null };
  /** What the run used. */
  used: { requests: number; usd: number; tokens: number };
  /** What calls in flight hold against the caps. */
  held: { usd: number; tokens: number };
  startedAt: string | null;
  deadlineAt: string | null;
  killedAt: string | null;
  killReason: string | null;
  state: RunState | string;
}

/** A run control call failed: `status` is the HTTP status (0: no answer), `code` the control API's error code or a client reason. */
export class RunControlError extends Error {
  readonly status: number;
  readonly code: string;
  readonly url: string;
  readonly planRefusal?: PlanRefusalError;
  constructor(r: Pick<ControlResponse, "status" | "error" | "message" | "url" | "planRefusal">, what: string) {
    super(`${what} failed: ${r.status ? `HTTP ${r.status} ` : ""}${r.error}${r.message ? `: ${r.message}` : ""}`);
    this.name = "RunControlError";
    this.status = r.status;
    this.code = r.error;
    this.url = r.url;
    if (r.planRefusal) this.planRefusal = r.planRefusal;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const numOrNull = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const num = (v: unknown): number => numOrNull(v) ?? 0;
const strOrNull = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/** A control API `run` object as a {@link RunView} (null when it is not one). */
export function parseRunView(o: unknown): RunView | null {
  if (!isObj(o) || typeof o.run_id !== "string" || !o.run_id) return null;
  const caps = isObj(o.caps) ? o.caps : {};
  const used = isObj(o.used) ? o.used : {};
  const held = isObj(o.held) ? o.held : {};
  return {
    runId: o.run_id,
    parentRunId: strOrNull(o.parent_run_id),
    service: typeof o.service === "string" ? o.service : "",
    depth: num(o.depth),
    caps: { requests: numOrNull(caps.requests), usd: numOrNull(caps.usd), tokens: numOrNull(caps.tokens), wallClockSeconds: numOrNull(caps.wall_clock_seconds) },
    used: { requests: num(used.requests), usd: num(used.usd), tokens: num(used.tokens) },
    held: { usd: num(held.usd), tokens: num(held.tokens) },
    startedAt: strOrNull(o.started_at),
    deadlineAt: strOrNull(o.deadline_at),
    killedAt: strOrNull(o.killed_at),
    killReason: strOrNull(o.kill_reason),
    state: typeof o.state === "string" ? o.state : "",
  };
}

function checkService(service: string): void {
  if (typeof service !== "string" || !service.trim()) throw new RunProblemError("bad_service", "a run call names the app's service");
}

function checkRunId(runId: string): void {
  if (typeof runId !== "string") throw new RunProblemError("bad_run_id", "a run call names the run");
  runHeaders(runId); // the run id rule
}

async function online(what: string, method: "GET" | "POST", path: string, body: unknown, opts: ControlOptions): Promise<Record<string, unknown>> {
  const [t] = targets("write", { ...opts, target: "online" });
  if (!t) {
    throw new RunControlError(
      { status: 0, error: "no_target", message: "runs live on the organization's AI gateway: set orgUrl and an SDK key (SUPERBASED_ORG_URL, SUPERBASED_API_KEY)", url: "" },
      what,
    );
  }
  const r = await call(t, method, path, { body, timeoutMs: opts.timeoutMs });
  if (!r.ok) throw new RunControlError(r, what);
  if (!isObj(r.body)) throw new RunControlError({ ...r, error: "bad_response", message: "the answer is not a JSON object" }, what);
  return r.body;
}

function runOf(o: Record<string, unknown>, what: string): RunView {
  const v = parseRunView(o.run);
  if (!v) throw new RunControlError({ status: 200, error: "bad_response", message: "the answer carries no run", url: "" }, what);
  return v;
}

/**
 * Start a run on the organization's AI gateway with the caps `limits`
 * declares (`POST /v1/sdk/runs`, body {@link RunLimits.runStartBody}).
 * Declared caps only lower the org's or service's default run caps. Resolves
 * with the run as the gateway holds it.
 */
export async function startRun(limits: RunLimits, service: string, opts: ControlOptions = {}): Promise<RunView> {
  const body = limits.runStartBody(service);
  return runOf(await online("start run", "POST", RUNS_PATH, body, opts), "start run");
}

/**
 * Kill a run and every run below it (`POST /v1/sdk/runs/{run_id}/kill`):
 * the gateway refuses their later requests with `run_killed`. Resolves with
 * the ids of the runs killed.
 */
export async function killRun(service: string, runId: string, reason = "", opts: ControlOptions = {}): Promise<string[]> {
  checkService(service);
  checkRunId(runId);
  const o = await online("kill run", "POST", `${RUNS_PATH}/${encodeURIComponent(runId)}/kill`, { service, reason: reason ?? "" }, opts);
  if (!Array.isArray(o.killed)) throw new RunControlError({ status: 200, error: "bad_response", message: "the answer carries no killed list", url: "" }, "kill run");
  return o.killed.filter((x): x is string => typeof x === "string");
}

/** Read a run back (`GET /v1/sdk/runs/{run_id}?service=...`). */
export async function getRun(service: string, runId: string, opts: ControlOptions = {}): Promise<RunView> {
  checkService(service);
  checkRunId(runId);
  const path = `${RUNS_PATH}/${encodeURIComponent(runId)}?service=${encodeURIComponent(service)}`;
  return runOf(await online("get run", "GET", path, undefined, opts), "get run");
}
