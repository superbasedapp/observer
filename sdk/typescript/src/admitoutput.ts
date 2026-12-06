/**
 * `admitOutput()`: check a model's FINAL answer against the organization's
 * output guardrails (its published `admission.output` policy) before the app
 * shows it to the end user. The answer goes to the org's
 * `POST /v1/sdk/admit/output`, which decides with the same output engine and
 * judge the org's AI gateway runs on streamed answers.
 *
 * Use it when the app calls its model provider directly. An app whose model
 * calls go through the org's AI gateway has its answers checked there as they
 * stream, and needs no second check.
 *
 * Never throws or rejects. When no decision can be obtained the answer is
 * released (fail open, the default) or withheld (`failClosed`); `degraded`
 * says why.
 */

import { envFlag, onlineUsable, type Env } from "./config.js";
import { getCurrentAttributes } from "./context.js";
import { activeTraceId, Degraded, DEFAULT_ADMIT_TIMEOUT_MS, serviceName } from "./admit.js";
import { fetchBounded, startTimer, transportDetail, type RequestTimer } from "./http.js";
import { parsePlanRefusal, type PlanRefusalError } from "./planrefusal.js";
import { destinationKnown, runtime } from "./runtime.js";

/** Path of the org SDK control API's output check, under an org URL. */
export const SDK_ADMIT_OUTPUT_PATH = "/v1/sdk/admit/output";

/**
 * The degraded cause of an answer the organization would not check because
 * it is too large (HTTP 413: the route takes at most 512 KiB of request
 * body). Such an answer is withheld unless `releaseTooLarge` is set: an
 * answer too large to check is not a reason to show it unchecked.
 */
export const OUTPUT_TOO_LARGE = "output-too-large";

/**
 * The most request body the organization's output check accepts, in bytes
 * (the server's `AdmitOutputMaxBodyBytes`, 512 KiB). {@link admitOutput}
 * measures the UTF-8 encoded body it would send (the answer, its JSON
 * escaping and the identifiers) and does not send one over this: the server
 * would answer 413 before reading it and close the connection, which the
 * client sees as a reset, not a 413 (RV2-OUT-2). Such an answer is degraded
 * {@link OUTPUT_TOO_LARGE} without a call.
 */
export const OUTPUT_CHECK_MAX_BODY_BYTES = 512 * 1024;

/** The result of an {@link admitOutput} check. */
export interface OutputVerdict {
  /**
   * Whether the answer may be shown: as it is, or as {@link redactedText}
   * when `decision` is `redact`. Under `observe` the org records what it
   * would decide and always allows.
   */
  allowed: boolean;
  /** allow / flag / redact / deny. */
  decision: string;
  severity: string;
  /** The criterion that decided, if any. */
  criterion: string;
  /** Content free: the criterion and the kind of value, never the answer. */
  reason: string;
  /** enforce / observe / off (`off`: the org has no output guardrails in force). */
  mode: string;
  /** The answer with the masked or redacted values replaced (`decision` redact only): show it instead. */
  redactedText: string;
  /** Criteria that fired without deciding. */
  flags: string[];
  /** A check could not run and the policy's fail mode released the answer without it. */
  notEnforced: boolean;
  judgeUsed: boolean;
  latencyMs: number;
  /** The org's id for the recorded verdict ("" for a dry run or none). */
  verdictId: string;
  /** The published admission.output version decided under. */
  policyVersion: string;
  /** Empty for a clean decision; otherwise why it is not one (see `Degraded`). */
  degraded: string;
  /** HTTP status of the response (0 when none arrived). */
  httpStatus: number;
  /** Detail for a client-degraded verdict. */
  error: string;
  /** Set when the org's plan refused the check. */
  planRefusal?: PlanRefusalError;
}

export interface AdmitOutputOptions {
  /** The model that answered; narrows a policy's applies_to. */
  model?: string;
  /** The model name the app asked for, when it differs (an alias). */
  requestedModel?: string;
  /** Defaults to the request scope's (`propagateAttributes`), then `init`'s. */
  tenant?: string;
  user?: string;
  session?: string;
  /** Defaults to the active span's trace id. */
  traceId?: string;
  requestId?: string;
  /** Full output-check URL (overrides orgUrl). */
  endpoint?: string;
  /** Org base URL; the check goes to `<orgUrl>/v1/sdk/admit/output`. Env: SUPERBASED_ORG_URL. */
  orgUrl?: string;
  /** SDK credential, sent as `Authorization: Bearer`. Env: SUPERBASED_API_KEY. */
  apiKey?: string;
  headers?: Record<string, string>;
  /** Per-call timeout in ms. Default 12000. */
  timeoutMs?: number;
  /** Withhold the answer when no decision could be obtained. Env: SUPERBASED_OUTPUT_FAIL_CLOSED. Default false. */
  failClosed?: boolean;
  /** Decide without recording the verdict. */
  dryRun?: boolean;
  /**
   * Release an answer too large to check (degraded `output-too-large`:
   * over {@link OUTPUT_CHECK_MAX_BODY_BYTES} encoded, or refused with HTTP
   * 413). Default false: such an answer is withheld even when `failClosed`
   * is false. It never overrides `failClosed`: with `failClosed` set, a too
   * large answer is withheld whatever this says. Env:
   * SUPERBASED_OUTPUT_RELEASE_TOO_LARGE.
   */
  releaseTooLarge?: boolean;
}

function str(d: Record<string, unknown>, k: string): string {
  const v = d[k];
  return typeof v === "string" ? v : "";
}

function num(d: Record<string, unknown>, k: string): number {
  const v = d[k];
  return typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : 0;
}

/** Normalize a parsed response body into an OutputVerdict; null when it is not one. */
export function parseOutputVerdict(body: unknown): OutputVerdict | null {
  if (body === null || typeof body !== "object" || Array.isArray(body)) return null;
  const d = body as Record<string, unknown>;
  if (typeof d.allowed !== "boolean") return null;
  const flags = Array.isArray(d.flags) ? d.flags.filter((f): f is string => typeof f === "string") : [];
  return {
    allowed: d.allowed,
    decision: str(d, "decision") || (d.allowed ? "allow" : "deny"),
    severity: str(d, "severity"),
    criterion: str(d, "criterion"),
    reason: str(d, "reason"),
    mode: str(d, "mode"),
    redactedText: str(d, "redacted_text"),
    flags,
    notEnforced: d.not_enforced === true,
    judgeUsed: d.judge_used === true,
    latencyMs: num(d, "latency_ms"),
    verdictId: str(d, "verdict_id"),
    policyVersion: str(d, "policy_version"),
    degraded: "",
    httpStatus: 0,
    error: "",
  };
}

function degradedOutput(cause: string, failClosed: boolean, started: number, httpStatus = 0, error = ""): OutputVerdict {
  return {
    allowed: !failClosed,
    decision: failClosed ? "deny" : "allow",
    severity: "",
    criterion: "",
    reason: failClosed ? "output check unavailable" : "",
    mode: "",
    redactedText: "",
    flags: [],
    notEnforced: false,
    judgeUsed: false,
    latencyMs: Math.round(Date.now() - started),
    verdictId: "",
    policyVersion: "",
    degraded: cause,
    httpStatus,
    error: error.slice(0, 300),
  };
}

/**
 * The verdict for an answer too large to check (RV2-OUT-2). Withheld by
 * default, whatever `failClosed` says: releasing it would show it
 * unchecked. `releaseTooLarge` releases it, but never under `failClosed`.
 */
function tooLargeOutput(failClosed: boolean, releaseTooLarge: boolean, started: number, httpStatus: number, error: string): OutputVerdict {
  const release = releaseTooLarge && !failClosed;
  const v = degradedOutput(OUTPUT_TOO_LARGE, !release, started, httpStatus, error);
  if (!release) v.reason = "answer too large to check";
  return v;
}

/**
 * Where the check goes: an explicit `endpoint`, then `orgUrl`, then the org
 * init's destination chose, then SUPERBASED_ORG_URL. Output guardrails are an
 * organization policy: there is no machine fallback, so with no org the
 * answer is "" and the check is not made.
 */
function outputTarget(opts: AdmitOutputOptions, env: Env): string {
  if (opts.endpoint) return opts.endpoint;
  if (opts.orgUrl) return opts.orgUrl.replace(/\/+$/, "") + SDK_ADMIT_OUTPUT_PATH;
  const s = runtime.settings;
  if (s?.orgUrl && onlineUsable(s)) return s.orgUrl.replace(/\/+$/, "") + SDK_ADMIT_OUTPUT_PATH;
  const org = (env.SUPERBASED_ORG_URL ?? "").trim();
  return org ? org.replace(/\/+$/, "") + SDK_ADMIT_OUTPUT_PATH : "";
}

/**
 * Check a model's final answer against the organization's output guardrails
 * before showing it.
 *
 * ```ts
 * const answer = await callModel(prompt);
 * const v = await admitOutput(answer, { model: "gpt-5", session: "s1" });
 * if (!v.allowed) return "Sorry, I can't share that answer.";
 * return v.decision === "redact" ? v.redactedText : answer;
 * ```
 *
 * For a streamed answer, check the whole text once the stream ends (hold the
 * stream until then for a guarantee), or check the text so far at points of
 * your choosing and stop the stream on a deny; see the README.
 *
 * Never rejects.
 */
export async function admitOutput(text: string, opts: AdmitOutputOptions = {}): Promise<OutputVerdict> {
  const started = Date.now();
  const env = (typeof process !== "undefined" ? process.env : {}) as Env;
  const failClosed = opts.failClosed ?? envFlag(env, ["SUPERBASED_OUTPUT_FAIL_CLOSED"], false);
  const releaseTooLarge = opts.releaseTooLarge ?? envFlag(env, ["SUPERBASED_OUTPUT_RELEASE_TOO_LARGE"], false);
  let timer: RequestTimer | undefined;
  try {
    if (!opts.endpoint && !opts.orgUrl) await destinationKnown();
    const url = outputTarget(opts, env);
    if (!url) {
      return degradedOutput(Degraded.ROUTE_NOT_CONFIGURED, failClosed, started, 0, "no organization URL: set orgUrl or SUPERBASED_ORG_URL");
    }
    const cur = getCurrentAttributes();
    const s = runtime.settings;
    const payload = JSON.stringify({
      text: text == null ? "" : String(text),
      tenant: opts.tenant || cur.tenant || s?.tenant || "",
      user: opts.user || cur.user || s?.user || "",
      session: opts.session || cur.sessionId || s?.sessionId || "",
      service: serviceName(env),
      trace_id: opts.traceId ?? activeTraceId(),
      request_id: opts.requestId ?? "",
      ...(opts.model ? { model: opts.model } : {}),
      ...(opts.requestedModel ? { requested_model: opts.requestedModel } : {}),
      ...(opts.dryRun ? { dry_run: true } : {}),
    });
    // The body as it goes on the wire (fetch sends a string as UTF-8): over
    // the route's cap the server answers 413 early and resets the
    // connection, which reads as a transport failure and would fail open.
    const bodyBytes = new TextEncoder().encode(payload).byteLength;
    if (bodyBytes > OUTPUT_CHECK_MAX_BODY_BYTES) {
      return tooLargeOutput(
        failClosed,
        releaseTooLarge,
        started,
        0,
        `the answer's check body is ${bodyBytes} bytes; the output check accepts at most ${OUTPUT_CHECK_MAX_BODY_BYTES}`,
      );
    }
    const key = opts.apiKey ?? (s?.apiKey || env.SUPERBASED_API_KEY || "");
    const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
    if (key) headers.Authorization = `Bearer ${key}`;
    if (opts.headers) Object.assign(headers, opts.headers);
    const timeoutMs = opts.timeoutMs ?? DEFAULT_ADMIT_TIMEOUT_MS;
    timer = startTimer(timeoutMs, false);
    const sent = await fetchBounded(url, { method: "POST", headers, body: payload }, timer);
    if ("failed" in sent) {
      if (timer.timedOut()) return degradedOutput(Degraded.TIMEOUT, failClosed, started, 0, `timed out after ${timeoutMs}ms`);
      return degradedOutput(Degraded.TRANSPORT, failClosed, started, 0, transportDetail(sent.failed));
    }
    const resp = sent.resp;
    let raw: string;
    try {
      raw = await resp.text();
    } catch (err) {
      if (timer.timedOut()) return degradedOutput(Degraded.TIMEOUT, failClosed, started, resp.status, `timed out after ${timeoutMs}ms`);
      return degradedOutput(Degraded.TRANSPORT, failClosed, started, resp.status, String(err));
    }
    if (resp.status === 403 || resp.status === 429) {
      const refusal = parsePlanRefusal(resp.status, raw, resp.headers);
      if (refusal) {
        const v = degradedOutput(resp.status === 403 ? Degraded.UNAVAILABLE : Degraded.HTTP_ERROR, failClosed, started, resp.status, `HTTP ${resp.status} ${refusal.code}`);
        v.planRefusal = refusal;
        return v;
      }
    }
    if (resp.status === 413) {
      // A server with a lower cap than OUTPUT_CHECK_MAX_BODY_BYTES (or a
      // proxy in front of it) that still answered 413.
      return tooLargeOutput(failClosed, releaseTooLarge, started, resp.status, "HTTP 413: the answer is larger than the output check accepts");
    }
    // 404 is also a server older than v1.49.0 (no output route): with no
    // decision the answer is released unless failClosed.
    if (resp.status === 403 || resp.status === 404) return degradedOutput(Degraded.UNAVAILABLE, failClosed, started, resp.status, `HTTP ${resp.status}`);
    if (!resp.ok) return degradedOutput(Degraded.HTTP_ERROR, failClosed, started, resp.status, `HTTP ${resp.status}`);
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch (err) {
      return degradedOutput(Degraded.BAD_RESPONSE, failClosed, started, resp.status, String(err));
    }
    const v = parseOutputVerdict(body);
    if (!v) return degradedOutput(Degraded.BAD_RESPONSE, failClosed, started, resp.status, "response field 'allowed' is missing or not a boolean");
    v.httpStatus = resp.status;
    return v;
  } catch (err) {
    return degradedOutput(Degraded.BAD_RESPONSE, failClosed, started, 0, String(err));
  } finally {
    timer?.clear();
  }
}
