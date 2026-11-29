/**
 * App approvals (AI gateway competitive build-out, wave 3, lane
 * W3-APPROVALS): park a tool call for a named person to approve, wait for the
 * decision, and redeem it once, bound to the exact call.
 *
 * - `requestApproval(call)` parks any tool call (`POST /v1/sdk/approvals`);
 *   no admission verdict is needed.
 * - `admit(message, { defer: true, tool, args, ... })` parks an `ask` the
 *   organization routes to a person (`code: "approval_required"`).
 * - `getApproval(id)` reads its state; `waitForApproval(id, timeoutMs)` polls
 *   until it is decided or the time is up, and never rejects.
 * - `consumeApproval(id, call)` presents the call again and answers a
 *   {@link Verdict}: `allowed: true` exactly once, for exactly that call.
 *
 * Online only: `<orgUrl>/v1/sdk/approvals` with the SDK key, which never goes
 * anywhere else. The organization's app approvals are off by default; until
 * an admin turns them on, every call here rejects with an
 * {@link ApprovalError} whose `code` is `not_found`.
 */

import { activeTraceId, parseVerdict, serviceName, type Verdict } from "./admit.js";
import type { Env } from "./config.js";
import { call as controlCall, targets, type ControlOptions, type ControlResponse } from "./control.js";
import type { PlanRefusalError } from "./planrefusal.js";

/** The SDK control API's approvals collection, under `<orgUrl>/v1/sdk`. */
export const APPROVALS_PATH = "/approvals";
/** How long to wait between polls when the answer names no `retry_after_ms`. */
export const DEFAULT_APPROVAL_POLL_MS = 5000;
/** The code of a deferred ask (202). */
export const APPROVAL_REQUIRED = "approval_required";
/** The code of a second use of one approval (409). */
export const APPROVAL_ALREADY_USED = "approval_already_used";

/** An approval's state, as the organization answers it. Never content. */
export interface Approval {
  id: string;
  /** `pending`, `approved`, `denied`, `expired`, `consumed` or `invalidated`. */
  status: string;
  /** RFC 3339 ("" when none). */
  expiresAt: string;
  /** When a person decided it (RFC 3339; "" while undecided). */
  decidedAt: string;
  /** While pending: how long to wait before polling again, in ms (0 otherwise). */
  retryAfterMs: number;
}

/**
 * A tool call, as parked or presented again. The decision is bound to
 * `tool`, `args`, `service` and `runId`, so redeem with the same values.
 */
export interface ApprovalCall {
  /** The tool's name. Required to park; empty for a message-only admit approval. */
  tool?: string;
  /** The call's arguments, a JSON object. */
  args?: Record<string, unknown>;
  /** The app's service. Default: the service name admit() sends. */
  service?: string;
  /** The run the call belongs to. */
  runId?: string;
  /** Park only: the member (id or email) who should decide; they must be on the organization's reviewer list. */
  reviewer?: string;
  /** Park only: the trace the call belongs to. Default: the active span's. */
  traceId?: string;
  /** Consume only: the message of a message-only admit approval (hashed by the organization, never stored). */
  text?: string;
}

/** What `waitForApproval` resolves with: the final status, or why it stopped. */
export type ApprovalWaitResult =
  | "approved"
  | "denied"
  | "expired"
  | "consumed"
  | "invalidated"
  | "timeout"
  | "not_found"
  | "error"
  | (string & {});

/** Options of `waitForApproval`. */
export interface WaitForApprovalOptions extends ControlOptions {
  /** How to wait between polls (tests); default a timer. */
  sleep?: (ms: number) => Promise<void>;
}

/** An approvals call failed: `status` is the HTTP status (0: no answer), `code` the control API's error code or a client reason. */
export class ApprovalError extends Error {
  readonly status: number;
  readonly code: string;
  readonly url: string;
  readonly planRefusal?: PlanRefusalError;
  constructor(r: Pick<ControlResponse, "status" | "error" | "message" | "url" | "planRefusal">, what: string) {
    super(`${what} failed: ${r.status ? `HTTP ${r.status} ` : ""}${r.error}${r.message ? `: ${r.message}` : ""}`);
    this.name = "ApprovalError";
    this.status = r.status;
    this.code = r.error;
    this.url = r.url;
    if (r.planRefusal) this.planRefusal = r.planRefusal;
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : 0);

/** An approval view (`{id, status, expires_at, decided_at, retry_after_ms}`) as an {@link Approval}; null when it is not one. */
export function parseApproval(o: unknown): Approval | null {
  if (!isObj(o) || typeof o.id !== "string" || !o.id || typeof o.status !== "string") return null;
  return {
    id: o.id,
    status: o.status,
    expiresAt: str(o.expires_at),
    decidedAt: str(o.decided_at),
    retryAfterMs: num(o.retry_after_ms),
  };
}

function env(): Env {
  return (typeof process !== "undefined" ? process.env : {}) as Env;
}

function checkId(id: string): void {
  if (typeof id !== "string" || !id.trim()) throw new RangeError("@superbased/sdk: name the approval (its id)");
}

/** The wire body of a call: only the fields set, the service defaulted to admit()'s. */
function body(c: ApprovalCall, park: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (c.tool) out.tool = c.tool;
  if (c.args !== undefined && c.args !== null) out.args = c.args;
  out.service = c.service || serviceName(env());
  if (c.runId) out.run_id = c.runId;
  if (park) {
    if (c.reviewer) out.reviewer = c.reviewer;
    const trace = c.traceId ?? activeTraceId();
    if (trace) out.trace_id = trace;
  } else if (c.text) {
    out.text = c.text;
  }
  return out;
}

async function online(what: string, method: "GET" | "POST", path: string, payload: unknown, opts: ControlOptions): Promise<ControlResponse> {
  const [t] = targets("write", { ...opts, target: "online" });
  if (!t) {
    throw new ApprovalError(
      { status: 0, error: "no_target", message: "app approvals live on the organization: set orgUrl and an SDK key (SUPERBASED_ORG_URL, SUPERBASED_API_KEY)", url: "" },
      what,
    );
  }
  return controlCall(t, method, path, { body: payload, timeoutMs: opts.timeoutMs });
}

function approvalOf(r: ControlResponse, what: string): Approval {
  if (!r.ok) throw new ApprovalError(r, what);
  const a = parseApproval(r.body);
  if (!a) throw new ApprovalError({ ...r, error: "bad_response", message: "the answer is not an approval" }, what);
  return a;
}

/**
 * Park a tool call for a person to approve (`POST /v1/sdk/approvals`), with
 * no admission verdict needed. Resolves with the approval (`pending`, 202);
 * parking the same call again while it is open answers the same approval.
 * Rejects with {@link ApprovalError} (`not_found` while the organization's
 * app approvals are off; `bad_request` for a malformed call or a reviewer
 * not on the organization's list), or a RangeError without a tool.
 */
export async function requestApproval(call: ApprovalCall, opts: ControlOptions = {}): Promise<Approval> {
  if (!call || typeof call.tool !== "string" || !call.tool.trim()) throw new RangeError("@superbased/sdk: requestApproval names the tool");
  return approvalOf(await online("request approval", "POST", APPROVALS_PATH, body(call, true), opts), "request approval");
}

/** Read an approval's state (`GET /v1/sdk/approvals/{id}`). Rejects with {@link ApprovalError} (`not_found` for an unknown id). */
export async function getApproval(id: string, opts: ControlOptions = {}): Promise<Approval> {
  checkId(id);
  return approvalOf(await online("get approval", "GET", `${APPROVALS_PATH}/${encodeURIComponent(id)}`, undefined, opts), "get approval");
}

const timerSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Poll an approval until a person decided it or `timeoutMs` passed. Between
 * polls it waits the answer's `retry_after_ms` (default
 * {@link DEFAULT_APPROVAL_POLL_MS}), never past the deadline. Never rejects:
 * resolves with the final status (`approved`, `denied`, `expired`, ...),
 * `timeout` while still pending at the deadline, `not_found` for an unknown
 * id (or approvals off), or `error` for any other failure.
 */
export async function waitForApproval(id: string, timeoutMs: number, opts: WaitForApprovalOptions = {}): Promise<ApprovalWaitResult> {
  try {
    const sleep = opts.sleep ?? timerSleep;
    const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 0);
    for (;;) {
      let a: Approval;
      try {
        a = await getApproval(id, opts);
      } catch (err) {
        return err instanceof ApprovalError && err.status === 404 ? "not_found" : "error";
      }
      if (a.status !== "pending") return a.status;
      const left = deadline - Date.now();
      if (left <= 0) return "timeout";
      await sleep(Math.min(a.retryAfterMs > 0 ? a.retryAfterMs : DEFAULT_APPROVAL_POLL_MS, left));
    }
  } catch {
    return "error";
  }
}

/**
 * Present the call again to redeem an approval (`POST
 * /v1/sdk/approvals/{id}/consume`), and get the organization's verdict:
 * `allowed: true` exactly once for the approved call; `allowed: false` with
 * `approvalStatus` `pending` (still waiting, or a changed argument parked as
 * a new approval with a new `approvalId`), `denied` (the reviewer's note in
 * `reason`), `expired` or `invalidated` (the policy changed). A second use
 * answers a verdict too: `decision: "deny"`, `code: "approval_already_used"`.
 * Rejects with {@link ApprovalError} for an unknown id (`not_found`), a
 * malformed call (`bad_request`) or no answer.
 */
export async function consumeApproval(id: string, call: ApprovalCall, opts: ControlOptions = {}): Promise<Verdict> {
  checkId(id);
  const what = "consume approval";
  const r = await online(what, "POST", `${APPROVALS_PATH}/${encodeURIComponent(id)}/consume`, body(call ?? {}, false), opts);
  if (r.status === 409 && r.error === APPROVAL_ALREADY_USED) return alreadyUsed(id, r);
  if (!r.ok) throw new ApprovalError(r, what);
  const v = parseVerdict(r.body);
  if (!v) throw new ApprovalError({ ...r, error: "bad_response", message: "the answer is not a verdict" }, what);
  v.httpStatus = r.status;
  return v;
}

/** The verdict of a second use (409 approval_already_used): denied, never thrown. */
function alreadyUsed(id: string, r: ControlResponse): Verdict {
  return {
    allowed: false,
    decision: "deny",
    severity: "",
    criterion: "",
    reason: r.message,
    mode: "",
    enforceDecision: "",
    degraded: "",
    judgeUsed: false,
    latencyMs: 0,
    verdictId: "",
    httpStatus: r.status,
    error: "",
    code: APPROVAL_ALREADY_USED,
    approvalId: id,
    approvalStatus: "consumed",
    retryAfterMs: 0,
    expiresAt: "",
  };
}
