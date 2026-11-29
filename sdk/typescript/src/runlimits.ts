/**
 * Runs and usage limits (AI gateway wave 2, lane W2-RUN, gap row J3; the
 * shared cases are `run_headers`, `run_start` and `usage_limits` in
 * `sdk/contract/ai-gateway-cases.json`).
 *
 * A run is one agent task: the model requests and tool calls it makes, and
 * the child runs it starts. Two halves:
 *
 * - {@link runHeaders}: the `X-SBO-Run-Id` / `X-SBO-Parent-Run-Id` headers a
 *   model request names its run with. The gateway counts the run's requests,
 *   tokens and spend against the run's caps (the org's or service's default
 *   run caps, lowered by what the app declared at {@link startRun}) and
 *   refuses past them (`run_limit_exceeded`, `run_killed`).
 * - {@link RunLimits}: the same limits counted in this process, checked
 *   before a request is sent and before a tool runs, so an agent loop stops
 *   on its own without a round trip. `tool_calls` is counted here only.
 *
 * Problems with the input (a bad run id, a limit that is not a positive
 * number, no service) throw {@link RunProblemError}; a limit reached throws
 * {@link UsageLimitExceededError}.
 */

/** The header naming a request's run. */
export const RUN_ID_HEADER = "X-SBO-Run-Id";
/** The header naming the run's parent run. */
export const PARENT_RUN_ID_HEADER = "X-SBO-Parent-Run-Id";

/** A run id (and a parent run id): letters, digits and `._:-`, 1 to 128 characters. */
const RUN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

/** Why a run, a limit or a run start is not usable ({@link RunProblemError.problem}). */
export type RunProblem = "bad_run_id" | "bad_limit" | "bad_service";

/** The input to a run helper is not usable; `problem` says which part. */
export class RunProblemError extends Error {
  readonly problem: RunProblem;
  constructor(problem: RunProblem, message: string) {
    super(message);
    this.name = "RunProblemError";
    this.problem = problem;
  }
}

/** The limit a {@link UsageLimitExceededError} names. */
export type UsageLimitName = "iterations" | "tool_calls" | "tokens" | "usd" | "wall_clock";

/** A usage limit was reached in this process: the request or tool call was not counted and should not be made. */
export class UsageLimitExceededError extends Error {
  readonly limit: UsageLimitName;
  constructor(limit: UsageLimitName, message: string) {
    super(message);
    this.name = "UsageLimitExceededError";
    this.limit = limit;
  }
}

const absent = (v: unknown): v is null | undefined => v === null || v === undefined;

function checkRunIds(runId: string | null | undefined, parentRunId: string | null | undefined): void {
  if (!absent(runId) && (typeof runId !== "string" || !RUN_ID_RE.test(runId))) {
    throw new RunProblemError("bad_run_id", `run id ${JSON.stringify(runId)} is not 1 to 128 letters, digits or . _ : -`);
  }
  if (absent(parentRunId)) return;
  if (typeof parentRunId !== "string" || !RUN_ID_RE.test(parentRunId)) {
    throw new RunProblemError("bad_run_id", `parent run id ${JSON.stringify(parentRunId)} is not 1 to 128 letters, digits or . _ : -`);
  }
  if (absent(runId)) throw new RunProblemError("bad_run_id", "a parent run id needs a run id");
  if (runId === parentRunId) throw new RunProblemError("bad_run_id", `run ${runId} cannot be its own parent`);
}

/**
 * The headers a model request names its run with: `X-SBO-Run-Id`, and
 * `X-SBO-Parent-Run-Id` when a parent is named (`{}` when neither is).
 * Throws {@link RunProblemError} (`bad_run_id`) for an id outside
 * `^[A-Za-z0-9._:-]{1,128}$`, a parent without a run, or a run that is its
 * own parent. A header names a run, never a cap.
 */
export function runHeaders(runId?: string | null, parentRunId?: string | null): Record<string, string> {
  checkRunIds(runId, parentRunId);
  const out: Record<string, string> = {};
  if (!absent(runId)) out[RUN_ID_HEADER] = runId;
  if (!absent(parentRunId)) out[PARENT_RUN_ID_HEADER] = parentRunId;
  return out;
}

/** The limits of a run; an absent (or null) limit is unlimited. */
export interface UsageLimitsInput {
  /** Model requests (the gateway's run cap `requests`). Whole. */
  iterations?: number | null;
  /** Tool calls, counted in this process only (never sent). Whole. */
  toolCalls?: number | null;
  /** Spend in USD recorded from responses. */
  usd?: number | null;
  /** Tokens recorded from responses plus the next request's estimate. Whole. */
  tokens?: number | null;
  /** Seconds since the limits were created (sent rounded up to whole seconds). */
  wallClockSeconds?: number | null;
}

/** The limits as they are validated: a set limit is a positive finite number; whole for counts. */
export class UsageLimits {
  readonly iterations: number | null;
  readonly toolCalls: number | null;
  readonly usd: number | null;
  readonly tokens: number | null;
  readonly wallClockSeconds: number | null;

  /** Throws {@link RunProblemError} (`bad_limit`) for a limit that is not a positive number (or not whole where it must be). */
  constructor(input: UsageLimitsInput = {}) {
    const one = (name: string, v: unknown, whole: boolean): number | null => {
      if (absent(v)) return null;
      if (typeof v !== "number" || !Number.isFinite(v) || v <= 0 || (whole && !Number.isInteger(v))) {
        throw new RunProblemError("bad_limit", `${name} must be a positive ${whole ? "whole number" : "number"}, not ${JSON.stringify(v)}`);
      }
      return v;
    };
    const i = input ?? {};
    this.iterations = one("iterations", i.iterations, true);
    this.toolCalls = one("toolCalls", i.toolCalls, true);
    this.usd = one("usd", i.usd, false);
    this.tokens = one("tokens", i.tokens, true);
    this.wallClockSeconds = one("wallClockSeconds", i.wallClockSeconds, false);
  }
}

/** The body of `POST /v1/sdk/runs` (contract `run_start`). */
export interface RunStartBody {
  service: string;
  run_id: string;
  parent_run_id?: string;
  caps: { requests?: number; usd?: number; tokens?: number; wall_clock_seconds?: number };
}

/** {@link RunLimits} options. */
export interface RunLimitsOptions {
  /** The run these limits are for; sent as `X-SBO-Run-Id` and in the run start. */
  runId?: string | null;
  /** The run that started this one. */
  parentRunId?: string | null;
  /** Milliseconds from any fixed origin (default: `performance.now`); the wall clock starts at construction. */
  clock?: () => number;
}

const defaultClock = (): number => (typeof performance !== "undefined" ? performance.now() : Date.now());

/**
 * Usage limits counted in this process. The wall clock starts when it is
 * created. Before each model request call {@link checkRequest} with the
 * request's estimated input tokens (`countTokens`); after each response
 * {@link record} its usage; before each tool call {@link checkToolCall}. A
 * check that fails throws {@link UsageLimitExceededError} and counts nothing.
 *
 *     const limits = new RunLimits({ iterations: 20, usd: 0.5 }, { runId: "job-7" });
 *     await startRun(limits, "checkout-api"); // the gateway holds the same caps
 *     limits.checkRequest(countTokens(prompt));
 *     const resp = await openai.chat.completions.create(body, { headers: limits.headers() });
 *     limits.record(resp.usage.total_tokens, costUsd);
 */
export class RunLimits {
  readonly limits: UsageLimits;
  readonly runId: string | null;
  readonly parentRunId: string | null;
  private readonly clock: () => number;
  private readonly startedAt: number;
  private requestCount = 0;
  private toolCallCount = 0;
  private tokenCount = 0;
  private usdSpent = 0;

  /** Throws {@link RunProblemError}: `bad_limit` for a bad limit, `bad_run_id` for a bad run or parent id. */
  constructor(limits: UsageLimits | UsageLimitsInput = {}, opts: RunLimitsOptions = {}) {
    this.limits = limits instanceof UsageLimits ? limits : new UsageLimits(limits);
    checkRunIds(opts.runId, opts.parentRunId);
    this.runId = opts.runId ?? null;
    this.parentRunId = opts.parentRunId ?? null;
    this.clock = opts.clock ?? defaultClock;
    this.startedAt = this.clock();
  }

  /** Model requests counted so far. */
  get requests(): number {
    return this.requestCount;
  }

  /** Tool calls counted so far. */
  get toolCalls(): number {
    return this.toolCallCount;
  }

  /** Tokens recorded so far. */
  get tokens(): number {
    return this.tokenCount;
  }

  /** USD recorded so far. */
  get usd(): number {
    return this.usdSpent;
  }

  /** Seconds since the limits were created. */
  get elapsedSeconds(): number {
    return (this.clock() - this.startedAt) / 1000;
  }

  private wallClockPassed(): boolean {
    const w = this.limits.wallClockSeconds;
    return w !== null && this.elapsedSeconds >= w;
  }

  /**
   * Check a model request before it is sent, in the order wall_clock,
   * iterations, tokens (recorded plus `estimatedTokens`), usd (recorded
   * spend at the limit). Throws {@link UsageLimitExceededError} naming the
   * first limit that fails, and does not count the request; otherwise counts
   * it.
   */
  checkRequest(estimatedTokens = 0): void {
    const l = this.limits;
    if (this.wallClockPassed()) throw new UsageLimitExceededError("wall_clock", `the run's wall-clock limit of ${l.wallClockSeconds}s has passed`);
    if (l.iterations !== null && this.requestCount + 1 > l.iterations) {
      throw new UsageLimitExceededError("iterations", `the run's limit of ${l.iterations} model requests is reached`);
    }
    if (l.tokens !== null && this.tokenCount + (estimatedTokens || 0) > l.tokens) {
      throw new UsageLimitExceededError("tokens", `the run's token limit of ${l.tokens} would be passed (${this.tokenCount} used, ${estimatedTokens} estimated)`);
    }
    if (l.usd !== null && this.usdSpent >= l.usd) throw new UsageLimitExceededError("usd", `the run's spend limit of $${l.usd} is reached`);
    this.requestCount += 1;
  }

  /** Add a response's usage (tokens and USD). */
  record(tokens = 0, usd = 0): void {
    this.tokenCount += tokens || 0;
    this.usdSpent += usd || 0;
  }

  /** Check a tool call before it runs (wall_clock, then tool_calls); counts it when it passes. */
  checkToolCall(): void {
    const l = this.limits;
    if (this.wallClockPassed()) throw new UsageLimitExceededError("wall_clock", `the run's wall-clock limit of ${l.wallClockSeconds}s has passed`);
    if (l.toolCalls !== null && this.toolCallCount + 1 > l.toolCalls) {
      throw new UsageLimitExceededError("tool_calls", `the run's limit of ${l.toolCalls} tool calls is reached`);
    }
    this.toolCallCount += 1;
  }

  /** The run headers for this run ({@link runHeaders}); `{}` when it has no run id. */
  headers(): Record<string, string> {
    return runHeaders(this.runId, this.parentRunId);
  }

  /**
   * The body of `POST /v1/sdk/runs` that starts this run with the caps the
   * app declares: `requests` from iterations, `usd`, `tokens` and
   * `wall_clock_seconds` (rounded up to whole seconds), each only when set;
   * tool calls are never sent. Throws {@link RunProblemError}: `bad_service`
   * with no service, `bad_run_id` with no run id.
   */
  runStartBody(service: string): RunStartBody {
    if (typeof service !== "string" || !service.trim()) throw new RunProblemError("bad_service", "a run start names the app's service");
    if (this.runId === null) throw new RunProblemError("bad_run_id", "a run start needs a run id");
    const l = this.limits;
    const caps: RunStartBody["caps"] = {};
    if (l.iterations !== null) caps.requests = l.iterations;
    if (l.usd !== null) caps.usd = l.usd;
    if (l.tokens !== null) caps.tokens = l.tokens;
    if (l.wallClockSeconds !== null) caps.wall_clock_seconds = Math.ceil(l.wallClockSeconds);
    return this.parentRunId !== null ? { service, run_id: this.runId, parent_run_id: this.parentRunId, caps } : { service, run_id: this.runId, caps };
  }
}
