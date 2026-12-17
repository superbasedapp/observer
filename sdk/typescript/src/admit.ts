/**
 * `admit()`: the input-admission pre-flight check (admission spec §6.1).
 *
 * Never throws or rejects. Any failure (transport, timeout, HTTP error, a body
 * that is not a JSON object, a field of the wrong type) yields a degraded
 * verdict that admits (fail open, the default) or denies (`failClosed`).
 */

import { homedir } from "node:os";

import { trace } from "@opentelemetry/api";

import { envFlag, onlineUsable, resolveServiceName, type Env } from "./config.js";
import { getCurrentAttributes } from "./context.js";
import {
  discoverDestination,
  discoveryOutcome,
  isLoopbackUrl,
  MACHINE_ADMISSION_FIX,
  MACHINE_INIT_WARNING,
  MACHINE_REASON,
  MACHINE_RECHECK_SECONDS,
  MACHINE_RECOVERED,
  MACHINE_TRANSPORT_FIX,
  machineAdmission,
} from "./destination.js";
import { fetchBounded, startTimer, transportDetail, type RequestTimer } from "./http.js";
import { notePlanRefusal, parsePlanRefusal, type PlanRefusalError } from "./planrefusal.js";
import { destinationKnown, runtime, VERSION } from "./runtime.js";
import * as seam from "./seam.js";
import { sdkCredentialPath } from "./credfile.js";
import { policyFloorPath } from "./policyfloor.js";

/**
 * This machine's admission check before init has asked the machine (a route of
 * its local dashboard). After init the edge route goes where discovery said,
 * and calls nothing when no dashboard answers (a node started with
 * --no-dashboard): admission-route-cases.json machine_admission.
 */
export const DEFAULT_ADMISSION_ENDPOINT = "http://127.0.0.1:8081/api/obs/admission/check";
/** The path of a machine's admission check. */
const MACHINE_ADMISSION_PATH = "/api/obs/admission/check";
/** Path of the org SDK control API's admission endpoint, under an org URL. */
export const SDK_ADMIT_PATH = "/v1/sdk/admit";
/**
 * Default client timeout (ms). Longer than the server's 10 s judge budget, so
 * the client does not fail open on a request the server would still decide.
 * A server that advertises a recommended timeout (the
 * `recommended_client_timeout_ms` body field or the
 * `X-SBO-Recommended-Timeout-Ms` header, sent by both the org SDK control API
 * and the local machine) overrides it for later calls.
 */
export const DEFAULT_ADMIT_TIMEOUT_MS = 12_000;

/**
 * The advertised-timeout names, canonical first. The second of each pair is
 * the pre-release spelling, still read so an older server keeps working.
 */
export const TIMEOUT_HEADERS = ["x-sbo-recommended-timeout-ms", "x-superbased-admit-timeout-ms"] as const;
export const TIMEOUT_FIELDS = ["recommended_client_timeout_ms", "recommended_timeout_ms"] as const;

/** Client-side degraded reasons (`Verdict.degraded`). Server values pass through. */
export const Degraded = {
  /** HTTP 403/404: admission is off on the server or not permitted. */
  UNAVAILABLE: "admission-unavailable",
  TIMEOUT: "client-timeout",
  TRANSPORT: "client-transport",
  HTTP_ERROR: "client-http-error",
  BAD_RESPONSE: "client-bad-response",
  /**
   * The organization answered mode `off`: it has no admission policy, so it
   * made no decision (live finding L-05, ruling D29). Under destination `both`
   * the SDK then asks this machine; otherwise the verdict is degraded.
   */
  ADMISSION_OFF: "admission-off",
  /** No admission route is set: no check was made and nothing was called. */
  ROUTE_NOT_CONFIGURED: "route_not_configured",
} as const;

/** The result of an {@link admit} check. */
export interface Verdict {
  /**
   * What the app should honour. In `observe` mode the server always returns
   * `true` and records the shadow verdict; in `enforce` mode it returns the
   * real decision (`ask`/`deny` → `false`, `flag` still admits).
   */
  allowed: boolean;
  /** The raw decision, one of: allow / flag / ask / deny. */
  decision: string;
  severity: string;
  /** The criterion id that fired, if any. */
  criterion: string;
  /** A short string to surface to the user on a block. */
  reason: string;
  mode: string;
  /** What enforce mode WOULD decide, so you can measure before flipping. */
  enforceDecision: string;
  /** Empty for a clean decision; otherwise why it is not one (see {@link Degraded}). */
  degraded: string;
  /** Whether the server consulted its LLM judge (server field `judge_used`). */
  judgeUsed: boolean;
  /** Server-side decision latency; for a client-degraded verdict, the client's elapsed time (`latency_ms`). */
  latencyMs: number;
  /** The server's id for the recorded verdict, when it returns one. */
  verdictId: string;
  /** HTTP status of the response (0 when none arrived). */
  httpStatus: number;
  /** Detail for a client-degraded verdict. */
  error: string;
  /**
   * Set when the org's plan refused the check (its `message` and
   * `upgradeUrl` say why and where to fix it); the verdict is degraded as
   * for any other refusal.
   */
  planRefusal?: PlanRefusalError;
  // App approvals (lane W3-APPROVALS): the org's answer to a deferred ask,
  // or to consumeApproval(). Each is "" (or 0) when the body lacks it, as
  // every answer from a server without app approvals does.
  /** `approval_required` on a deferred ask, `approval_already_used` on a second use, else "". */
  code: string;
  /** The approval the answer is about ("" when none). */
  approvalId: string;
  /**
   * `pending`, `approved`, `denied`, `expired`, `consumed` or `invalidated`;
   * `unavailable` when the org could not park the approval (the ask is then
   * answered as without defer); "" when none.
   */
  approvalStatus: string;
  /** How long to wait before polling the approval again, in ms (0 when the answer names none). */
  retryAfterMs: number;
  /** When the approval expires (RFC 3339; "" when none). */
  expiresAt: string;
}

export interface AdmitOptions {
  /** The request subject a policy's selector and allow-lists read (ai-apps-seam C11); sent only when set. */
  model?: string;
  models?: string[];
  provider?: string;
  tags?: string[];
  /** The app's tenant. Defaults to the request scope's (`propagateAttributes`), then `init`'s. */
  tenant?: string;
  /** The app's end user. Defaults to the request scope's, then `init`'s. */
  user?: string;
  /** The app's session. Defaults to the request scope's `sessionId`, then `init`'s. */
  session?: string;
  /** Defaults to the active span's trace id. */
  traceId?: string;
  requestId?: string;
  /** Full admission URL. Defaults to $SUPERBASED_ADMISSION_ENDPOINT, then the destination (see resolveTarget), then this machine. */
  endpoint?: string;
  /** Org base URL; the check goes to `<orgUrl>/v1/sdk/admit`. Env: SUPERBASED_ORG_URL. */
  orgUrl?: string;
  /**
   * SDK credential, sent as `Authorization: Bearer`. Env: SUPERBASED_API_KEY.
   * Only an explicit `apiKey` goes to a loopback endpoint; the configured key
   * rides only to an org URL or an explicit remote endpoint.
   */
  apiKey?: string;
  /** Extra or overriding request headers. */
  headers?: Record<string, string>;
  /** Per-call timeout in ms. Default: the server-advertised timeout, else 12000. */
  timeoutMs?: number;
  /** Deny when no decision could be obtained. Env: SUPERBASED_ADMISSION_FAIL_CLOSED. Default false. */
  failClosed?: boolean;
  // App approvals (lane W3-APPROVALS). Sent only to the organization's admit
  // route (`<orgUrl>/v1/sdk/admit`), never to a machine's admission check;
  // an option left unset is not sent.
  /** The tool call being admitted; an approval is bound to it. */
  tool?: string;
  /** The tool call's arguments, a JSON object; an approval is bound to them. */
  args?: Record<string, unknown>;
  /** The run the call belongs to; an approval is bound to it. */
  runId?: string;
  /** The member (id or email) who should decide; they must be on the organization's reviewer list. */
  reviewer?: string;
  /**
   * Wait for a person on an `ask`: with the organization's app approvals on,
   * the answer is `allowed: false`, `code: "approval_required"` and an
   * `approvalId` to wait on ({@link waitForApproval}) and redeem
   * (`consumeApproval`). Sent only when true.
   */
  defer?: boolean;
}

/** The app approval fields admit() sends to the org's admit route: only those the caller set. */
function deferFields(opts: AdmitOptions): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (opts.tool) out.tool = opts.tool;
  if (opts.args !== undefined && opts.args !== null) out.args = opts.args;
  if (opts.runId) out.run_id = opts.runId;
  if (opts.reviewer) out.reviewer = opts.reviewer;
  if (opts.defer === true) out.defer = true;
  return out;
}

/** Whether the check goes to the organization's admit route: the org's URL, or an endpoint on its `/v1/sdk/admit` path. */
function isOrgAdmission(target: Target): boolean {
  if (target.org) return true;
  try {
    return new URL(target.url).pathname.replace(/\/+$/, "").endsWith(SDK_ADMIT_PATH);
  } catch {
    return false;
  }
}

const advertised = new Map<string, number>();

// --- saying so when admit() could not decide (review E-39) -------------------
//
// admit() fails open (the contract), but never silently: every degraded
// verdict is counted for diagnostics(), and one console.warn per cause per
// minute names the cause and the fix. Python does the same (logging).

/** How often (ms) admit() may warn about the same cause. */
export const DEGRADED_LOG_INTERVAL_MS = 60_000;

/** [cause, lowest status, highest status, what to fix, where]: the first matching row wins; 0..999 matches any status; where is "machine" (the check went to a machine's admission path) or "" for any address. Python has the same table. */
const FIXES: ReadonlyArray<[string, number, number, string, string]> = [
  [
    Degraded.UNAVAILABLE,
    404,
    404,
    "this machine has no admission check: update Observer (a current machine answers allow while no admission policy is set), or turn admission on",
    "machine",
  ],
  [Degraded.UNAVAILABLE, 0, 0, MACHINE_ADMISSION_FIX, ""],
  [Degraded.HTTP_ERROR, 300, 399, "the address redirects, and admit() never follows a redirect (the key must not move hosts): use the final URL", ""],
  [Degraded.HTTP_ERROR, 401, 401, "the SDK key was refused: check apiKey / SUPERBASED_API_KEY, or sign in again", ""],
  [Degraded.UNAVAILABLE, 403, 403, "the key may not run admission checks, or admission is off for this app", ""],
  [Degraded.UNAVAILABLE, 404, 404, "no admission check at this address: point orgUrl / SUPERBASED_ORG_URL at the AI Apps gateway (not the dashboard), or turn admission on", ""],
  [Degraded.HTTP_ERROR, 429, 429, "the server is rate limiting admission checks", ""],
  [Degraded.HTTP_ERROR, 0, 999, "the admission server answered with an error", ""],
  [Degraded.TIMEOUT, 0, 999, "no answer within the timeout: raise timeoutMs, or check the server", ""],
  [Degraded.TRANSPORT, 0, 999, MACHINE_TRANSPORT_FIX, "machine"],
  [Degraded.TRANSPORT, 0, 999, "nothing answered at this address: check the URL and that Observer is running", ""],
  [Degraded.BAD_RESPONSE, 0, 999, "the address did not answer like an admission check: check the URL", ""],
  [Degraded.ROUTE_NOT_CONFIGURED, 0, 999, "no admission route is set, so nothing was checked: run superbased-sdk setup, or set SUPERBASED_ADMISSION_ROUTE (in-sdk, org, edge or both); see " + seam.DOCS_ROUTE, ""],
  [Degraded.ADMISSION_OFF, 0, 999, "your organization has no admission policy for AI Apps (mode off): ask an admin to turn admission on, or use destination both so this machine's policy applies", ""],
];

/** What to fix for a degraded verdict ("" for a server-side reason). */
export function degradedFix(cause: string, status: number, url = ""): string {
  const machine = isMachineAdmission(url);
  for (const [c, lo, hi, fix, at] of FIXES) {
    if (c === cause && status >= lo && status <= hi && (!at || (at === "machine") === machine)) return fix;
  }
  return "";
}

/** Whether url is a machine's admission check (its path). */
function isMachineAdmission(url: string): boolean {
  try {
    return new URL(url).pathname.replace(/\/+$/, "").endsWith(MACHINE_ADMISSION_PATH);
  } catch {
    return false;
  }
}

/** Process-wide admit() counters, read by diagnostics(). */
export const admitStats = { degraded: 0, lastError: "", lastErrorAt: 0, loggedAt: new Map<string, number>() };

export function resetAdmitStats(): void {
  admitStats.degraded = 0;
  admitStats.lastError = "";
  admitStats.lastErrorAt = 0;
  admitStats.loggedAt.clear();
}

/** scheme://host[:port]/path of a URL: no user info, no query. */
function where(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return "the admission address";
  }
}

/** A field of the server's error envelope a refusal warning may quote. */
type ServerField = "error" | "message" | "next" | "link";
/** The server's own words in a refusal body, cleaned (serverSaid). */
export type ServerSaid = Record<ServerField, string>;
/** Each field's limit in characters (code points), contract admit_degraded. */
export const SERVER_FIELD_LIMITS: ReadonlyArray<readonly [ServerField, number]> = [
  ["error", 64],
  ["message", 300],
  ["next", 300],
  ["link", 200],
];

function cleanServerText(text: string, key: string, limit: number): string {
  const t = (key ? text.split(key).join("[key]") : text)
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/ +/g, " ")
    .replace(/^ | $/g, "");
  return Array.from(t).slice(0, limit).join("");
}

/**
 * The server's error envelope in a refusal body (AE-2): error, message, next
 * and link, each with the key replaced by [key], control characters turned
 * into spaces and cut to its limit. null when the body is not a JSON object
 * with a string `error`.
 */
export function serverSaid(text: string, key = ""): ServerSaid | null {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const o = data as Record<string, unknown>;
  if (typeof o.error !== "string") return null;
  const out = { error: "", message: "", next: "", link: "" } as ServerSaid;
  for (const [name, limit] of SERVER_FIELD_LIMITS) {
    const v = o[name];
    if (typeof v === "string") out[name] = cleanServerText(v, key, limit);
  }
  return out.error ? out : null;
}

/** The fix a warning names when the server said why: its next step, else the SDK's own fix and the server's code. */
export function serverFix(own: string, said: ServerSaid): string {
  if (said.next) return `the server said ${said.error}: ${said.next}${said.link ? ` (see ${said.link})` : ""}`;
  const told = said.error + (said.message ? `: ${said.message}` : "");
  return `${own ? `${own} ` : ""}(the server said ${told})`;
}

function noteDegraded(v: Verdict, url: string, said?: ServerSaid | null): void {
  try {
    const detail = v.httpStatus ? `HTTP ${v.httpStatus}` : v.error || v.degraded;
    let fix = degradedFix(v.degraded, v.httpStatus, url);
    if (v.planRefusal) {
      // The org's plan refused it: its own words and where to fix it.
      fix = `${v.planRefusal.message.split(/\s+/).join(" ")} (upgrade: ${v.planRefusal.upgradeUrl})`;
      notePlanRefusal(v.planRefusal);
    } else if (said) {
      fix = serverFix(fix, said);
    }
    const outcome = v.allowed ? "admitted (fail open)" : "denied (failClosed)";
    const msg =
      `admit() got no decision${url ? ` from ${where(url)}` : ""} (${v.degraded}: ${detail}); the message was ${outcome}` +
      (fix ? `. Fix: ${fix}` : "");
    const now = Date.now();
    admitStats.degraded += 1;
    admitStats.lastError = msg.slice(0, 1000);
    admitStats.lastErrorAt = now;
    const key = `${v.degraded}:${v.httpStatus}:${said?.error ?? ""}`;
    if (!runtime.settings?.debug && now - (admitStats.loggedAt.get(key) ?? -Infinity) < DEGRADED_LOG_INTERVAL_MS) return;
    admitStats.loggedAt.set(key, now);
    console.warn(`@superbased/sdk: ${msg}`);
  } catch {
    // reporting never breaks admit()
  }
}

/** Forget server-advertised timeouts (tests). */
export function resetAdvertisedTimeouts(): void {
  advertised.clear();
}

/** The server-advertised timeout remembered for url, in ms (tests). */
export function advertisedTimeoutMs(url: string): number | undefined {
  return advertised.get(url);
}

/** The first of names whose get(name) is neither null nor undefined. */
function firstPresent(get: (name: string) => unknown, names: readonly string[]): unknown {
  for (const n of names) {
    const v = get(n);
    if (v !== null && v !== undefined) return v;
  }
  return undefined;
}

function str(d: Record<string, unknown>, k: string): string {
  const v = d[k];
  return typeof v === "string" ? v : "";
}

function num(d: Record<string, unknown>, k: string): number {
  const v = d[k];
  return typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : 0;
}

function rememberTimeout(url: string, raw: unknown): void {
  if (raw == null || typeof raw === "boolean") return;
  const ms = Number(raw);
  if (Number.isFinite(ms) && ms >= 100 && ms <= 120_000) advertised.set(url, ms);
}

/** Normalize a parsed response body into a Verdict; null when it is not one. */
export function parseVerdict(body: unknown): Verdict | null {
  if (body === null || typeof body !== "object" || Array.isArray(body)) return null;
  const d = body as Record<string, unknown>;
  if (typeof d.allowed !== "boolean") return null;
  const vid = d.verdict_id ?? d.id;
  return {
    allowed: d.allowed,
    decision: str(d, "decision") || (d.allowed ? "allow" : "deny"),
    severity: str(d, "severity"),
    criterion: str(d, "criterion"),
    reason: str(d, "reason"),
    mode: str(d, "mode"),
    enforceDecision: str(d, "enforce_decision"),
    degraded: str(d, "degraded"),
    judgeUsed: d.judge_used === true,
    latencyMs: num(d, "latency_ms"),
    verdictId: typeof vid === "string" || (typeof vid === "number" && Number.isFinite(vid)) ? String(vid) : "",
    httpStatus: 0,
    error: "",
    code: str(d, "code"),
    approvalId: str(d, "approval_id"),
    approvalStatus: str(d, "approval_status"),
    retryAfterMs: num(d, "retry_after_ms"),
    expiresAt: str(d, "expires_at"),
  };
}

/**
 * Where the check goes and whether the SDK key rides with it (contract
 * destination.md section 8): an explicit `endpoint` / `orgUrl` wins, then
 * SUPERBASED_ADMISSION_ENDPOINT; after init, the destination decides (`local`
 * the machine, `online` / `both` with a usable gateway the org, degraded the
 * machine); before init, SUPERBASED_ORG_URL, else the machine. The configured
 * key is sent to the org, or to a remote endpoint you named, never to a
 * loopback address (only an explicit `apiKey` goes there).
 */
function resolveTarget(opts: AdmitOptions, env: Env): Target {
  if (opts.endpoint) return { url: opts.endpoint, sendKey: !isLoopbackUrl(opts.endpoint), org: "" };
  if (opts.orgUrl) return { url: opts.orgUrl.replace(/\/+$/, "") + SDK_ADMIT_PATH, sendKey: true, org: "named" };
  const ep = (env.SUPERBASED_ADMISSION_ENDPOINT ?? "").trim();
  if (ep) return { url: ep, sendKey: !isLoopbackUrl(ep), org: "" };
  const s = runtime.settings;
  const machine = machineAdmissionUrl();
  if (s && runtime.destinationSource) {
    if ((runtime.destination === "online" || runtime.destination === "both") && s.orgUrl && onlineUsable(s)) {
      return { url: s.orgUrl + SDK_ADMIT_PATH, sendKey: true, org: "plan" };
    }
    if (runtime.destination) return { url: machine, sendKey: false, org: "" };
  }
  const org = (env.SUPERBASED_ORG_URL ?? "").trim();
  if (org) return { url: org.replace(/\/+$/, "") + SDK_ADMIT_PATH, sendKey: true, org: "named" };
  return { url: machine, sendKey: false, org: "" };
}

/** Where the check goes; `org` says whether it is the org init's destination chose (plan) or one the caller named. */
interface Target {
  url: string;
  sendKey: boolean;
  org: "" | "plan" | "named";
}

/**
 * This machine's admission check: the one init's discovery decided (loopback
 * only), else the machine URL's route; "" when none answers there
 * (runtime.admissionWhy says why), which makes no call.
 */
function machineAdmissionUrl(): string {
  if (runtime.admissionWhy) return "";
  const s = runtime.settings;
  return runtime.admissionUrl || (s ? s.nodeUrl + MACHINE_ADMISSION_PATH : DEFAULT_ADMISSION_ENDPOINT);
}

let recheckMs = MACHINE_RECHECK_SECONDS * 1000;
let recheck: Promise<void> | null = null;

/**
 * Ask discovery again while no admission check answers on this machine
 * (admission-route-cases.json machine_admission): at most once per
 * recheck_seconds, one ask at a time, never awaited by admit(). The answer
 * goes through machineAdmission; an address it gives is used by every later
 * call.
 */
function recheckMachine(): void {
  const s = runtime.settings;
  if (recheck || !s || !runtime.admissionWhy || Date.now() - runtime.admissionAskedAt < recheckMs) return;
  runtime.admissionAskedAt = Date.now();
  recheck = discoverDestination(s.nodeUrl, s.discoverTimeoutMs)
    .then((answer) => {
      if (runtime.settings !== s || !runtime.admissionWhy) return; // a new init decided meanwhile
      const m = machineAdmission(s.nodeUrl, discoveryOutcome(answer), answer.found);
      if (m.url) {
        try {
          console.info(MACHINE_RECOVERED.replace("{url}", m.url));
        } catch {
          // ignore
        }
      }
      runtime.admissionUrl = m.url;
      runtime.admissionWhy = m.why;
    })
    .catch(() => undefined)
    .finally(() => {
      recheck = null;
    });
}

/** Tests only: shorten the re-ask interval, and wait for an ask in flight. */
export function _setMachineRecheckMsForTests(ms: number): void {
  recheckMs = ms;
}
export function _machineRecheckForTests(): Promise<void> {
  return recheck ?? Promise.resolve();
}

/**
 * admit() when no admission check answers on this machine: no check and no
 * call (admission-route-cases.json machine_admission). Starts a background
 * re-ask when one is due.
 */
function machineUnavailable(failClosed: boolean, started: number): Verdict {
  recheckMachine();
  const reason = MACHINE_REASON.replace("{why}", runtime.admissionWhy);
  const v = degraded(Degraded.UNAVAILABLE, failClosed, started, 0, reason);
  v.reason = reason;
  noteDegraded(v, "");
  return v;
}

/**
 * Init's warning when the edge or both route asks this machine and nothing
 * there answers an admission check: said once, once discovery has answered,
 * not as a connection error on every admit().
 */
export function warnMachineAdmission(env: Env): void {
  if (!runtime.admissionWhy || !routeConfig || !runtime.settings) return;
  let route: string;
  try {
    const dsrc = runtime.destinationSource === "exporter" ? runtime.destinationChoiceSource || "default" : runtime.destinationSource;
    [route] = seam.resolveRoute(routeConfig.argument, env[seam.ENV_ROUTE], runtime.sdkSeam?.admissionRoute, runtime.destination, dsrc);
  } catch {
    return;
  }
  if (route !== "edge" && route !== "both") return;
  const line = MACHINE_INIT_WARNING.replace("{route}", route).replace("{why}", runtime.admissionWhy);
  if (announcedLines.has(line)) return;
  announcedLines.add(line);
  log(line);
}

/** The active span's trace id ("" when none). */
export function activeTraceId(): string {
  try {
    const ctx = trace.getActiveSpan()?.spanContext();
    if (ctx && /^[0-9a-f]{32}$/.test(ctx.traceId) && !/^0+$/.test(ctx.traceId)) return ctx.traceId;
  } catch {
    // ignore
  }
  return "";
}

function stampSpan(v: Verdict): void {
  try {
    const sp = trace.getActiveSpan();
    if (!sp || !sp.isRecording()) return;
    sp.setAttribute("sbo.admission.allowed", v.allowed);
    sp.setAttribute("sbo.admission.decision", v.decision);
    if (v.verdictId) sp.setAttribute("sbo.admission.verdict_id", v.verdictId);
    if (v.degraded) sp.setAttribute("sbo.admission.degraded", v.degraded);
    const st = routeState;
    if (st) {
      sp.setAttribute(seam.ATTR_ROUTE, st.route);
      sp.setAttribute(seam.ATTR_ROUTE_SOURCE, st.source);
      sp.setAttribute(seam.ATTR_POLICY_VERSION, st.policy?.version ?? 0);
    }
  } catch {
    // ignore
  }
}

function degraded(cause: string, failClosed: boolean, started: number, httpStatus = 0, error = ""): Verdict {
  return {
    allowed: !failClosed,
    decision: failClosed ? "deny" : "allow",
    severity: "",
    criterion: "",
    reason: failClosed ? "admission check unavailable" : "",
    mode: "",
    enforceDecision: "",
    degraded: cause,
    judgeUsed: false,
    latencyMs: Math.round(Date.now() - started),
    verdictId: "",
    httpStatus,
    error: error.slice(0, 300),
    code: "",
    approvalId: "",
    approvalStatus: "",
    retryAfterMs: 0,
    expiresAt: "",
  };
}

/**
 * The `service.name` the app's spans carry: the resource of the last span
 * the SDK saw (its own provider's, or the app's when attached), else the
 * configured name (serviceName, SUPERBASED_SERVICE_NAME, OTEL_SERVICE_NAME,
 * OTEL_RESOURCE_ATTRIBUTES, custom-app). OpenTelemetry's `unknown_service`
 * default is no name.
 */
export function serviceName(env: Env): string {
  const seen = runtime.resourceService.trim();
  if (seen && !seen.startsWith("unknown_service")) return seen;
  return runtime.settings?.serviceName || resolveServiceName(undefined, env);
}

/**
 * Check an incoming user message against the app's admission policy BEFORE
 * running the agent, and get an allow/flag/ask/deny verdict.
 *
 * ```ts
 * const v = await admit(userMessage, { model: "gpt-5-nano", user: "alice", session: "s1" });
 * if (!v.allowed) return v.reason; // or route to a human on `ask`
 * ```
 *
 * Pass `model` (and `models`) as the model the app is about to call: a
 * policy with `allow.models` refuses a check that names none.
 *
 * Never rejects. When no decision can be obtained it admits, unless
 * `failClosed` is set; `degraded` says why.
 *
 * App approvals: with `defer: true` (and the call's `tool`, `args`, `runId`,
 * `reviewer`), an `ask` the organization routes to a person answers
 * `allowed: false`, `code: "approval_required"` and an `approvalId`: wait
 * with `waitForApproval`, then redeem the decision once with
 * `consumeApproval`. These options go to the organization only.
 */
export async function admit(message: string, opts: AdmitOptions = {}): Promise<Verdict> {
  const started = Date.now();
  const env = (typeof process !== "undefined" ? process.env : {}) as Env;
  const failClosed = opts.failClosed ?? envFlag(env, ["SUPERBASED_ADMISSION_FAIL_CLOSED"], false);
  let url = DEFAULT_ADMISSION_ENDPOINT;
  try {
    // The org or the machine is known only once discovery answered (review E-33).
    await destinationKnown();
    const explicit = !!(opts.endpoint || opts.orgUrl || (env.SUPERBASED_ADMISSION_ENDPOINT ?? "").trim());
    const st = currentRoute(env);
    let target = resolveTarget(opts, env);
    if (!explicit) {
      announce(st);
      if (st.route === "none" || (st.route === "org" && !st.gateway)) {
        // No route (or an org route with no gateway): no check and no network
        // call, never a silent 127.0.0.1:8081 fallback.
        const why = st.route === "none" ? seam.ROUTE_NONE_REASON : seam.ROUTE_ORG_MISSING;
        const v = degraded(Degraded.ROUTE_NOT_CONFIGURED, failClosed, started, 0, why);
        v.reason = why;
        noteDegraded(v, "");
        stampSpan(v);
        return v;
      }
      if (st.route === "in-sdk") {
        const local = await inSdk(message, opts, env, started, st);
        if (local) {
          stampSpan(local);
          return local;
        }
      }
      if (st.route === "org") reportState(st);
      if (st.route === "org" || st.route === "in-sdk") target = { url: st.gateway + SDK_ADMIT_PATH, sendKey: true, org: "named" };
      else if (st.route === "edge") target = { url: machineAdmissionUrl(), sendKey: false, org: "" };
    }
    url = target.url;
    if (!url && !target.org) {
      const v = machineUnavailable(failClosed, started);
      stampSpan(v);
      return v;
    }
    // Identity: the argument, else the request scope (propagateAttributes),
    // else init's process-wide value (contract section 2), as in Python.
    const cur = getCurrentAttributes();
    const s = runtime.settings;
    const fields = {
      text: message == null ? "" : String(message),
      tenant: opts.tenant || cur.tenant || s?.tenant || "",
      user: opts.user || cur.user || s?.user || "",
      session: opts.session || cur.sessionId || s?.sessionId || "",
      // service.name: service-scoped budget caps bind on it, on the machine
      // and on the org.
      service: serviceName(env),
      trace_id: opts.traceId ?? activeTraceId(),
      request_id: opts.requestId ?? "",
      ...(opts.model ? { model: opts.model } : {}),
      ...(opts.provider ? { provider: opts.provider } : {}),
      ...(opts.models?.length ? { models: opts.models } : {}),
      ...(opts.tags?.length ? { tags: opts.tags } : {}),
    };
    // The app approval fields and this process's instance id (the org
    // check's rate.per_instance bucket, apps seam P7) go to the org's admit
    // route only, never to a machine (W3-APPROVALS); the fallback below sends
    // the plain payload.
    const payload = JSON.stringify(fields);
    const first = isOrgAdmission(target)
      ? JSON.stringify({ ...fields, instance_id: seamInstance(), ...deferFields(opts) })
      : payload;
    const key = opts.apiKey ?? (target.sendKey ? (runtime.settings?.apiKey || env.SUPERBASED_API_KEY || "") : "");
    let v = await post(url, key, first, opts, failClosed, started);
    if (target.org && !v.degraded && v.mode === "off") {
      // The org has no admission policy, so it made no decision (L-05).
      // Under destination both, this machine's policy decides (the key never
      // goes there); otherwise the verdict says nothing decided.
      if (target.org === "plan" && runtime.destination === "both") {
        url = machineAdmissionUrl();
        v = url
          ? await post(url, "", payload, { ...opts, headers: withoutAuthorization(opts.headers) }, failClosed, started)
          : machineUnavailable(failClosed, started);
      } else {
        v = degraded(Degraded.ADMISSION_OFF, failClosed, started, v.httpStatus, "the organization answered mode off");
        noteDegraded(v, url);
      }
    }
    stampSpan(v);
    return v;
  } catch (err) {
    // The last line of defence: never reject into the host.
    const v = degraded(Degraded.BAD_RESPONSE, failClosed, started, 0, String(err));
    stampSpan(v);
    noteDegraded(v, url);
    return v;
  }
}

function withoutAuthorization(h: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!h) return h;
  return Object.fromEntries(Object.entries(h).filter(([k]) => k.toLowerCase() !== "authorization"));
}

/** One admission request to url; a failure is a counted degraded verdict. The caller stamps the span. */
async function post(url: string, key: string, payload: string, opts: AdmitOptions, failClosed: boolean, started: number): Promise<Verdict> {
  const fail = (cause: string, status = 0, error = "", refusal?: PlanRefusalError, said?: ServerSaid | null): Verdict => {
    const v = degraded(cause, failClosed, started, status, error);
    if (refusal) v.planRefusal = refusal;
    noteDegraded(v, url, said);
    return v;
  };
  // The org's plan refusal in a 403 / 429 answer, else null.
  const refusalOf = (resp: Response, text: string): PlanRefusalError | null => {
    if (resp.status !== 403 && resp.status !== 429) return null;
    try {
      return parsePlanRefusal(resp.status, text, resp.headers);
    } catch {
      return null;
    }
  };
  let timer: RequestTimer | undefined;
  try {
    const timeoutMs = opts.timeoutMs ?? advertised.get(url) ?? DEFAULT_ADMIT_TIMEOUT_MS;
    const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
    if (key) headers.Authorization = `Bearer ${key}`;
    if (opts.headers) Object.assign(headers, opts.headers);
    timer = startTimer(timeoutMs, false);
    const sent = await fetchBounded(url, { method: "POST", headers, body: payload }, timer);
    if ("failed" in sent) {
      if (timer.timedOut()) return fail(Degraded.TIMEOUT, 0, `timed out after ${timeoutMs}ms`);
      return fail(Degraded.TRANSPORT, 0, transportDetail(sent.failed));
    }
    const resp = sent.resp;
    rememberTimeout(url, firstPresent((n) => resp.headers.get(n), TIMEOUT_HEADERS));
    if (!resp.ok) {
      // The answer's body (read within the deadline): a plan refusal, or the
      // server's own error and next step (AE-2).
      let text = "";
      try {
        text = await resp.text();
      } catch {
        // no body to read: the status alone
      }
      const cause = resp.status === 403 || resp.status === 404 ? Degraded.UNAVAILABLE : Degraded.HTTP_ERROR;
      const refusal = refusalOf(resp, text);
      if (refusal) return fail(cause, resp.status, `HTTP ${resp.status} ${refusal.code}: ${refusal.message}`, refusal);
      const said = serverSaid(text, key);
      const told = said ? ` ${said.error}${said.next || said.message ? `: ${said.next || said.message}` : ""}` : "";
      return fail(cause, resp.status, `HTTP ${resp.status}${told}`, undefined, said);
    }
    let text: string;
    try {
      text = await resp.text();
    } catch (err) {
      if (timer.timedOut()) return fail(Degraded.TIMEOUT, resp.status, `timed out after ${timeoutMs}ms`);
      return fail(Degraded.TRANSPORT, resp.status, String(err));
    }
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch (err) {
      return fail(Degraded.BAD_RESPONSE, resp.status, String(err));
    }
    const v = parseVerdict(body);
    if (!v) {
      const kind = body === null ? "null" : Array.isArray(body) ? "array" : typeof body;
      return fail(
        Degraded.BAD_RESPONSE,
        resp.status,
        kind === "object" ? "response field 'allowed' is missing or not a boolean" : `response body is ${kind}, not an object`,
      );
    }
    const fields = body as Record<string, unknown>;
    rememberTimeout(url, firstPresent((n) => fields[n], TIMEOUT_FIELDS));
    v.httpStatus = resp.status;
    return v;
  } catch (err) {
    return fail(Degraded.BAD_RESPONSE, 0, String(err));
  } finally {
    timer?.clear();
  }
}


// --- admission route (ai-apps-seam contract 2.2, 2.3, 2.7) -------------------------------

interface RouteState {
  route: seam.AdmissionRoute;
  source: string;
  gateway: string;
  key: string;
  policy: seam.PolicyClient | null;
  bucket: seam.RateBucket;
  lease: seam.LeaseClient | null;
  pulledAt: number;
  announced: boolean;
  announcedVersion: number;
  reportedSig: string;
  reportedAt: number;
}

let routeConfig: { argument?: string; pin?: string } | null = null;
let routeState: RouteState | null = null;
const announcedLines = new Set<string>();
const POLICY_REFRESH_MS = 60_000;
let instanceId = "";

/** Record init()'s route options; an invalid argument or env value throws (no fallback). */
export function configureAdmissionRoute(argument: string | undefined, pin: string | undefined, env: Record<string, string | undefined>): void {
  seam.resolveRoute(argument, env[seam.ENV_ROUTE], null, "", "default");
  routeConfig = { argument, pin };
  routeState = null;
}

/**
 * An explicit in-sdk or org route needs the organization's gateway and an SDK
 * key (the app's own, or the SDK-held file's): without them init throws
 * (contract 2.7, "gateway URL missing -> init error"), as Python and Go do.
 */
export function checkAdmissionRouteTarget(
  argument: string | undefined,
  env: Record<string, string | undefined>,
  s: { orgUrl: string; apiKey: string },
  file: { record?: { gateway: string; key: string; admissionRoute?: string } | null } | null,
): void {
  const [route, source] = seam.resolveRoute(argument, env[seam.ENV_ROUTE], file?.record?.admissionRoute, "", "default");
  const reachable = !!((s.orgUrl && s.apiKey) || (file?.record?.gateway && file.record.key));
  if ((route === "in-sdk" || route === "org") && !reachable) {
    throw new seam.RouteError(
      `superbased: admission route ${route} (${source}) needs the organization's gateway and an SDK key: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY; see ${seam.DOCS_ROUTE}`,
    );
  }
  // A configured route is announced at init (contract 2.7); a derived one at
  // the first admit(), so an app that never admits logs nothing new.
  if (source === "default") return;
  const line = seam.announceLine(route, source);
  if (announcedLines.has(line)) return;
  announcedLines.add(line);
  try {
    console.info(line);
  } catch {
    // ignore
  }
}

export function resetAdmissionRoute(): void {
  routeConfig = null;
  routeState = null;
  announcedLines.clear();
}

function log(line: string): void {
  try {
    console.warn(line);
  } catch {
    // ignore
  }
}

/** The route for this init (resolved once the destination is known); before init, the environment's. */
function currentRoute(env: Env): RouteState {
  if (routeState) return routeState;
  const s = runtime.settings;
  const fileSeam = runtime.sdkSeam;
  let route: seam.AdmissionRoute;
  let source: string;
  let gateway = "";
  let key = "";
  if (routeConfig && s) {
    try {
      // An exporter replaces every destination but the app's own choice still
      // maps to a legacy route (rows 3-5); discovery ("machine") never does.
      const dsrc = runtime.destinationSource === "exporter" ? runtime.destinationChoiceSource || "default" : runtime.destinationSource;
      [route, source] = seam.resolveRoute(routeConfig.argument, env[seam.ENV_ROUTE], fileSeam?.admissionRoute, runtime.destination, dsrc);
    } catch (e) {
      log(String((e as Error).message));
      [route, source] = ["none", "default"];
    }
    if (s.orgUrl && onlineUsable(s)) {
      gateway = s.orgUrl;
      key = s.apiKey;
    }
  } else {
    const org = (env.SUPERBASED_ORG_URL ?? "").trim();
    try {
      [route, source] = seam.resolveRoute(null, env[seam.ENV_ROUTE], null, org ? "online" : "", org ? "inferred" : "default");
    } catch {
      [route, source] = ["none", "default"];
    }
    if (route === "in-sdk") route = "org";
    gateway = org.replace(/\/+$/, "");
    key = env.SUPERBASED_API_KEY ?? "";
  }
  const st: RouteState = { route, source, gateway, key, policy: null, bucket: new seam.RateBucket(), lease: null, pulledAt: 0, announced: false, announcedVersion: 0, reportedSig: "", reportedAt: 0 };
  if (route === "in-sdk" && gateway) {
    let pin = (routeConfig?.pin || env[seam.ENV_PIN] || fileSeam?.policyKeyPin || "").trim().toLowerCase();
    const orgId = (env[seam.ENV_ORG_ID] || fileSeam?.orgId || "").trim();
    // The bound app comes as a pair: the environment's, else the file's.
    let service = fileSeam?.service ?? "";
    let environmentId = fileSeam?.environmentId ?? "";
    if ((env[seam.ENV_BOUND_SERVICE] ?? "").trim()) {
      service = env[seam.ENV_BOUND_SERVICE] ?? "";
      environmentId = env[seam.ENV_BOUND_ENVIRONMENT_ID] ?? "";
    }
    service = service.trim();
    environmentId = environmentId.trim();
    const warning = seam.seamCredentialWarning(pin, orgId, service);
    if (warning) {
      log(warning);
      pin = "";
    }
    st.policy = new seam.PolicyClient(gateway, key, { pin, orgId, service, environmentId }, seamFetch, log, policyFloorPath(floorCredentialPath(env)));
  } else if (route === "in-sdk") {
    st.route = "org";
  }
  if (routeConfig && s) routeState = st;
  return st;
}

/** The SDK-held credential file's path here, which the policy replay floor
 *  sits next to ("" when the platform names none). */
function floorCredentialPath(env: Env): string {
  let home = "";
  try {
    home = homedir();
  } catch {
    // no home: only SUPERBASED_CREDENTIAL_FILE (or %LOCALAPPDATA%) can name it
  }
  return sdkCredentialPath({ platform: process.platform, env, home });
}

function announce(st: RouteState): void {
  if (st.announced) return;
  st.announced = true;
  const line = seam.announceLine(st.route, st.source);
  if (announcedLines.has(line)) return;
  announcedLines.add(line);
  try {
    console.info(line);
  } catch {
    // ignore
  }
}

const seamFetch: seam.SeamFetch = async (method, url, headers, body) => {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const r = await fetch(url, { method, headers, body, redirect: "manual", signal: ctrl.signal });
    const h: Record<string, string> = {};
    r.headers.forEach((v, k) => (h[k] = v));
    return { status: r.status, headers: h, body: await r.text() };
  } finally {
    clearTimeout(timer);
  }
};

function seamInstance(): string {
  if (!instanceId) {
    const b = new Uint8Array(8);
    globalThis.crypto.getRandomValues(b);
    instanceId = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }
  return instanceId;
}

/** The in-SDK check, or null when the request goes to the org check. */
async function inSdk(message: string, opts: AdmitOptions, env: Env, started: number, st: RouteState): Promise<Verdict | null> {
  const pol = st.policy;
  if (!pol || !pol.pin) return null;
  if (!st.pulledAt || Date.now() - st.pulledAt >= POLICY_REFRESH_MS) {
    st.pulledAt = Date.now();
    await pol.refresh();
    if (pol.version && pol.version !== st.announcedVersion) {
      st.announcedVersion = pol.version;
      try {
        console.info(seam.announceLine(st.route, st.source, pol.version));
      } catch {
        // ignore
      }
    }
    reportState(st);
  }
  const acc = pol.accepted;
  if (!acc || acc.judged || !acc.body) return null;
  if (!st.lease) {
    st.lease = new seam.LeaseClient(async (body) => {
      try {
        const r = await seamFetch("POST", st.gateway + "/v1/sdk/lease", { Authorization: "Bearer " + st.key, "Content-Type": "application/json", Accept: "application/json" }, JSON.stringify(body));
        return r.status === 200 ? (JSON.parse(r.body) as seam.LeaseAnswer) : null;
      } catch {
        return null;
      }
    }, seamInstance());
    await st.lease.acquire();
  }
  const [where, reason, leaseDegraded] = await st.lease.check();
  if (where === "org") return null;
  const base = degraded("", false, started);
  if (where === "deny") return { ...base, allowed: false, decision: "deny", severity: "warn", criterion: "budget.lease", reason, mode: "enforce", degraded: "" };
  const cur = getCurrentAttributes();
  const r = seam.evaluate(acc.body, {
    text: message == null ? "" : String(message),
    // The applies_to subject is the verified bound service (finding M1),
    // never the app's own service.name.
    service: acc.service,
    key_id: st.key.split(".")[0] ?? "",
    model: opts.model ?? "",
    models: opts.models ?? [],
    provider: opts.provider ?? "",
    tags: opts.tags ?? ((cur as Record<string, unknown>).tags as string[] | undefined) ?? [],
  }, st.bucket);
  return {
    ...base,
    allowed: r.allowed,
    decision: r.decision,
    severity: r.severity,
    criterion: r.criterion,
    reason: r.reason,
    mode: r.mode,
    degraded: r.degraded || leaseDegraded,
    retryAfterMs: r.retryAfterMs,
  };
}

// --- policy state report (contract 2.4) and the lease draw (2.3) -----------------------

const STATE_REPORT_EVERY_MS = 3_600_000;

/** The POST /v1/sdk/policy/state body (orgcontract.SDKPolicyStateReport). */
export function stateReportBody(st: { route: string; source: string; policy: seam.PolicyClient | null }): Record<string, unknown> {
  const pol = st.policy;
  const body: Record<string, unknown> = {
    family: "admission.input",
    instance_id: seamInstance(),
    route: st.route,
    route_source: st.source,
    applied_version: pol?.accepted?.version ?? 0,
    status: pol ? pol.status : "none",
    capabilities: [...seam.ADVERTISED],
    sdk_lang: "typescript",
    sdk_version: VERSION,
  };
  if (pol?.accepted) body.applied_digest = pol.accepted.digest;
  if (pol && pol.rejectCode && pol.status !== "accepted" && pol.status !== "none") body.reject_code = pol.rejectCode;
  if (pol && pol.missing.length) body.missing_capabilities = [...pol.missing];
  return body;
}

/**
 * Send the state report on a status or version change and at most once an
 * hour otherwise, off the request path. Only with a gateway and a key (an
 * edge or unconfigured route has no one to tell).
 */
function reportState(st: RouteState): void {
  if (!st.gateway || !st.key) return;
  const body = stateReportBody(st);
  const sig = `${body.status}|${body.applied_version}|${body.reject_code ?? ""}`;
  const now = Date.now();
  if (sig === st.reportedSig && now - st.reportedAt < STATE_REPORT_EVERY_MS) return;
  st.reportedSig = sig;
  st.reportedAt = now;
  void seamFetch(
    "POST",
    st.gateway + "/v1/sdk/policy/state",
    { Authorization: "Bearer " + st.key, "Content-Type": "application/json", Accept: "application/json" },
    JSON.stringify(body),
  ).catch(() => {
    // a report that cannot be sent is retried at the next change or hour
  });
}

/**
 * Draw a finished LLM span's tokens from the held slices: its
 * gen_ai.usage.total_tokens, else input + output. Spans setUsage() and
 * auto-instrumentation write both reach here.
 */
export function drawFromSpan(attrs: Record<string, unknown>): void {
  const lease = routeState?.lease;
  if (!lease || !lease.leases.length) return;
  const n = (k: string) => (typeof attrs[k] === "number" ? (attrs[k] as number) : 0);
  const total = typeof attrs["gen_ai.usage.total_tokens"] === "number" ? n("gen_ai.usage.total_tokens") : n("gen_ai.usage.input_tokens") + n("gen_ai.usage.output_tokens");
  if (total > 0) lease.record(total);
}

/** Settle the held slices at what was spent (shutdown). */
export async function releaseLeases(): Promise<void> {
  const lease = routeState?.lease;
  if (!lease) return;
  try {
    await lease.release();
  } catch {
    // the org reclaims an unreleased lease at its TTL
  }
}

runtime.spanEndHook = drawFromSpan;
