/**
 * The read and check verbs of `superbased-sdk` (v1.49.0 lane sdk, tracker
 * rows CV1-1, CV2-12, CV2-19, CV2-20): whoami, doctor, traces list|show|tail,
 * admit, cost, budget, prompts. setup stays the installer (run.ts).
 *
 * One contract with the Python SDK: sdk/contract/cli-verbs.json names the
 * verbs, their flags, the JSON document (`--json`: exactly one document on
 * stdout) and the error codes, and both test suites run its cases.
 *
 * Every verb reads the org's hosted SDK API (`/v1/sdk/*`) with the key in
 * SUPERBASED_API_KEY and the address in SUPERBASED_ORG_URL, else the SDK key
 * file setup wrote. The key goes only to that address (https, or http on
 * this computer), never follows a redirect (net.ts), and is never printed:
 * the reporter guards every byte (output.ts), and only the public key id is
 * shown.
 */

import { readSdkCredentialFile } from "../credfile.js";
import type { Clock } from "./device.js";
import { DEFAULT_NODE_URL } from "./facts.js";
import { obj, secureOrLoopback, str, type HttpAnswer, type HttpFn } from "./net.js";
import { Reporter, type Sink } from "./output.js";

/** What the verbs reach outside themselves (a subset of setup's Deps). */
export interface VerbDeps {
  env: Record<string, string | undefined>;
  home: string;
  platform: string;
  stdout: Sink;
  stderr: Sink;
  http: HttpFn;
  clock: Clock;
}

export const CLI_API_VERSION = 1;

/** The verbs and their flags (cli-verbs.json "verbs"); a flag listed in `bool` takes no value. */
export const VERB_FLAGS: Readonly<Record<string, { args: readonly string[]; flags: readonly string[] }>> = {
  whoami: { args: [], flags: ["--json", "--org-url"] },
  doctor: { args: [], flags: ["--json", "--org-url", "--node-url"] },
  "traces list": { args: [], flags: ["--json", "--org-url", "--service", "--since", "--until", "--has-model", "--decision", "--q", "--limit", "--cursor"] },
  "traces show": { args: ["id"], flags: ["--json", "--org-url"] },
  "traces tail": { args: [], flags: ["--json", "--org-url", "--service", "--has-model", "--decision", "--interval", "--count"] },
  admit: { args: ["text"], flags: ["--json", "--org-url", "--replay", "--service", "--dry-run"] },
  cost: { args: ["trace_id"], flags: ["--json", "--org-url"] },
  budget: { args: [], flags: ["--json", "--org-url", "--customer", "--end-user"] },
  prompts: { args: [], flags: ["--json", "--org-url", "--limit", "--after"] },
};

const BOOL_FLAGS = new Set(["--json", "--dry-run"]);

/** The error codes and their exits (cli-verbs.json "error_codes"). */
export const VERB_ERRORS: Readonly<Record<string, number>> = {
  usage: 4,
  no_key: 4,
  no_org_url: 4,
  bad_org_url: 4,
  unreachable: 4,
  rate_limited: 4,
  unavailable: 4,
  unauthorized: 3,
  insufficient_scope: 3,
  service_mismatch: 3,
  customer_api_disabled: 4,
  not_supported: 4,
  not_found: 1,
  bad_request: 1,
  replay_unavailable: 4,
  denied: 3,
  ask: 2,
  checks_failed: 4,
  unexpected: 1,
};

export const VERB_USAGE = `Usage: npx @superbased/sdk <verb> [options]

  setup                     add superbased to this app (setup --help)
  whoami                    the key's id, scopes, services, org and expiry
  doctor                    one screen: destination, key, org, ingest, the
                            last trace and verdict, Observer on this computer
  traces list               --service --since 24h --until --has-model
                            true|false|any (default any: every trace)
                            --decision allow|flag|redact|ask|deny
                            --q <text, a trace id or an sdk- request id>
                            --limit --cursor
  traces show <id>          a trace (or an sdk- request id): spans, admission,
                            scores, cost, its AI gateway calls
  traces tail               new traces as they arrive (--interval 5s, --count N)
  admit "<text>"            ask the org's admission policy (--dry-run records
                            nothing); exit 0 when allowed (an observe-mode
                            deny is allowed), 2 ask, 3 deny; prints the mode
  admit --replay <traceId>  only where the input was stored: the SDK API keeps
                            none, so this says where to replay instead
  cost <traceId>            the trace's cost and where it came from
  budget                    the newest AI gateway call among the newest model
                            traces: reserved, settled, the budget warning,
                            the downgrade skip reason;
                            --customer <id> | --end-user <id>: their caps
  prompts                   the org's prompts ("0 prompts" when none);
                            --limit, --after <name> for the next page

Every verb: --json writes one JSON document on stdout
({api_version, command, ok, exit, result, error}); without it, lines for
people go to stdout and a failure's lines to stderr. --org-url <https url>
names the org (else SUPERBASED_ORG_URL, else the SDK key file). The key is
SUPERBASED_API_KEY, else the SDK key file; it is never printed.

Exit codes: 0 done; 1 not found or a bad request; 2 a person decides (admit:
ask); 3 refused (the key, its scope; admit: deny); 4 environment or usage
(not_supported: the org's server predates the verb's route).`;

/** The verbs' first words. */
const FIRST_WORDS = new Set(["whoami", "doctor", "traces", "admit", "cost", "budget", "prompts"]);

/** Whether argv names a verb this module runs. */
export function isVerb(argv: readonly string[]): boolean {
  return argv.length > 0 && FIRST_WORDS.has(argv[0]);
}

export interface VerbArgs {
  verb: string;
  positional: string[];
  flags: Record<string, string>;
  json: boolean;
}

class UsageError extends Error {}

/** Parse argv into a verb, its positional argument and its flags. Throws UsageError. */
export function parseVerbArgs(argv: readonly string[]): VerbArgs {
  const args = [...argv];
  let verb = args.shift() ?? "";
  if (verb === "traces") {
    const sub = args.shift() ?? "";
    if (!["list", "show", "tail"].includes(sub)) throw new UsageError(`traces takes list, show or tail, not ${JSON.stringify(sub)}`);
    verb = `traces ${sub}`;
  }
  const spec = VERB_FLAGS[verb];
  if (!spec) throw new UsageError(`unknown verb ${JSON.stringify(verb)}`);
  const out: VerbArgs = { verb, positional: [], flags: {}, json: false };
  while (args.length) {
    const raw = args.shift()!;
    if (!raw.startsWith("--")) {
      out.positional.push(raw);
      continue;
    }
    const eq = raw.indexOf("=");
    const flag = eq > 0 ? raw.slice(0, eq) : raw;
    if (!spec.flags.includes(flag)) throw new UsageError(`${verb} takes no ${flag}`);
    if (BOOL_FLAGS.has(flag)) {
      if (eq > 0) throw new UsageError(`${flag} takes no value`);
      out.flags[flag] = "true";
      continue;
    }
    const v = eq > 0 ? raw.slice(eq + 1) : args.shift();
    if (v === undefined || (eq < 0 && v.startsWith("--"))) throw new UsageError(`${flag} needs a value`);
    out.flags[flag] = v;
  }
  out.json = out.flags["--json"] === "true";
  const replay = verb === "admit" && out.flags["--replay"] !== undefined;
  const want = replay ? 0 : spec.args.length;
  if (out.positional.length !== want) {
    throw new UsageError(want ? `${verb} takes ${spec.args.map((a) => `<${a}>`).join(" ")}` : `${verb} takes no argument ${JSON.stringify(out.positional[0])}`);
  }
  return out;
}

/** A verb's failure: a stable code, words, and where to go next. */
export interface VerbError {
  code: string;
  message: string;
  next: string;
  link: string;
}

class Fail extends Error {
  constructor(
    readonly err: VerbError,
    readonly result: Record<string, unknown> | null = null,
  ) {
    super(err.message);
  }
}

function fail(code: string, message: string, next = "", link = "", result: Record<string, unknown> | null = null): never {
  throw new Fail({ code, message, next, link }, result);
}

/** Where the verbs read and with which key. */
export interface Target {
  key: string;
  keyId: string;
  orgUrl: string;
  keySource: "env" | "file";
  expiresAt: string;
  destination: string;
  dashboardUrl: string;
  file: string;
}

/** The key and the org address (the destination ladder of the runtime, contract destination.md). */
export function resolveTarget(deps: VerbDeps, orgUrlFlag: string): Target {
  const held = readSdkCredentialFile(deps.env, deps.home, deps.platform);
  const r = held.record;
  const envKey = (deps.env.SUPERBASED_API_KEY ?? "").trim();
  const key = envKey || r?.key || "";
  if (!key) {
    fail("no_key", held.present && !r ? `the SDK key file was refused: ${held.error}` : "no SDK key: SUPERBASED_API_KEY is not set and there is no SDK key file", "run `npx @superbased/sdk setup --online`, or set SUPERBASED_API_KEY", "https://superbased.app/docs/sdk/keys-and-scopes");
  }
  const orgUrl = (orgUrlFlag.trim() || (deps.env.SUPERBASED_ORG_URL ?? "").trim() || r?.gateway || "").replace(/\/+$/, "");
  if (!orgUrl) fail("no_org_url", "no org address for the key", "set SUPERBASED_ORG_URL or pass --org-url https://<your org>");
  if (!secureOrLoopback(orgUrl)) fail("bad_org_url", `the org address must be https (http only on this computer): ${orgUrl}`);
  const dot = key.indexOf(".");
  return {
    key,
    keyId: dot > 0 ? key.slice(0, dot) : "",
    orgUrl,
    keySource: envKey ? "env" : "file",
    expiresAt: envKey ? "" : (r?.expiresAt ?? ""),
    destination: (deps.env.SUPERBASED_DESTINATION ?? "").trim().toLowerCase() || r?.destination || "online",
    dashboardUrl: r?.dashboardUrl ?? "",
    file: held.path,
  };
}

/** The start of the org's 404 message for a route it does not have (the
 * server's sdkapi.UnknownRouteMessage, the same on every released server). */
export const UNKNOWN_ROUTE = "no SDK control API route ";

/** The verb's error for an HTTP answer that is not a 2xx. */
export function answerError(a: HttpAnswer): VerbError {
  const b = obj(a.body);
  const server = str(b, "error");
  const message = str(b, "message") || `the org answered ${a.status}`;
  const by: Record<number, string> = { 400: "bad_request", 401: "unauthorized", 403: "insufficient_scope", 404: "not_found", 429: "rate_limited" };
  let code = by[a.status] ?? (a.status >= 500 ? "unavailable" : "unexpected");
  // The org's own code when it is one of ours (service_mismatch, customer_api_disabled).
  if (server && server in VERB_ERRORS && server !== "usage") code = server;
  // A route the org's server does not have: it predates this verb (a v1.48
  // server asked for /v1/sdk/traces), never "no such trace".
  if (a.status === 404 && server === "not_found" && str(b, "message").startsWith(UNKNOWN_ROUTE)) {
    return {
      code: "not_supported",
      message: `the org's server does not have this request (${str(b, "message").slice(UNKNOWN_ROUTE.length) || "the route"}): it predates v1.49`,
      next: "ask the org's admin to upgrade the org server to v1.49 or later",
      link: "https://superbased.app/docs/sdk/cli",
    };
  }
  let next = str(b, "next");
  if (!next && code === "insufficient_scope" && str(b, "required_scope")) next = `use a key with the ${str(b, "required_scope")} scope`;
  if (!next && code === "rate_limited" && a.retryAfter) next = `try again in ${a.retryAfter} s`;
  return { code, message, next, link: str(b, "link") };
}

/** One request to the org with the key. */
async function call(deps: VerbDeps, t: Target, method: "GET" | "POST", path: string, body?: unknown): Promise<HttpAnswer> {
  try {
    return await deps.http({ method, url: t.orgUrl + path, headers: { Authorization: `Bearer ${t.key}`, "X-SBO-SDK-API-Version": "1" }, body, timeoutMs: 10_000 });
  } catch (err) {
    fail("unreachable", `${t.orgUrl} did not answer (${err instanceof Error ? err.message : "no answer"})`);
  }
}

/** A GET whose answer must be 2xx. */
async function getOK(deps: VerbDeps, t: Target, path: string): Promise<Record<string, unknown>> {
  const a = await call(deps, t, "GET", path);
  if (a.status < 200 || a.status > 299) {
    const e = answerError(a);
    fail(e.code, e.message, e.next, e.link);
  }
  return obj(a.body);
}

const enc = encodeURIComponent;

/** The query of a traces list, in the contract's fixed order. */
export function tracesQuery(flags: Record<string, string>): string {
  const pairs: [string, string][] = [
    ["service", "--service"],
    ["since", "--since"],
    ["until", "--until"],
    ["has_model", "--has-model"],
    ["decision", "--decision"],
    ["q", "--q"],
    ["limit", "--limit"],
    ["cursor", "--cursor"],
  ];
  const q = pairs.filter(([, f]) => flags[f] !== undefined && flags[f] !== "").map(([k, f]) => `${k}=${enc(flags[f])}`);
  return q.length ? `?${q.join("&")}` : "";
}

/** What a verb printed: its result (the JSON document's `result`) and lines for people. */
interface Done {
  result: Record<string, unknown>;
  lines: string[];
  exit?: number;
  error?: VerbError;
}

type Runner = (a: VerbArgs, deps: VerbDeps, out: Reporter) => Promise<Done>;

const money = (v: unknown) => (typeof v === "number" ? `$${v.toFixed(6).replace(/0+$/, "").replace(/\.$/, "")}` : "-");

async function whoami(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const b = await getOK(deps, t, "/v1/sdk/whoami");
  const list = (k: string) => (Array.isArray(b[k]) ? (b[k] as unknown[]).filter((x): x is string => typeof x === "string") : []);
  // services: null when the org did not report them (a server before
  // v1.49), [] when the key is bound to none (it reads every service).
  const services = Array.isArray(b.services) ? list("services") : null;
  const result = {
    key_id: str(b, "key_id") || t.keyId,
    org_id: str(b, "org_id"),
    workspace_id: str(b, "workspace_id"),
    credential_id: str(b, "credential_id"),
    scopes: list("scopes"),
    services,
    signals: list("signals"),
    org_url: t.orgUrl,
    destination: t.destination,
    key_source: t.keySource,
    expires_at: t.expiresAt,
  };
  return {
    result,
    lines: [
      `key ${result.key_id} (${t.keySource === "env" ? "SUPERBASED_API_KEY" : t.file})`,
      `org ${result.org_id}, workspace ${result.workspace_id}, at ${t.orgUrl}`,
      `scopes: ${result.scopes.join(", ") || "(none: this key only sends traces)"}`,
      `services: ${services === null ? "not reported by this server" : services.join(", ") || "any (the key is bound to no service)"}`,
      `destination: ${t.destination}`,
      `expires: ${t.expiresAt || (t.keySource === "env" ? "not known (the key came from SUPERBASED_API_KEY)" : "not recorded in the SDK key file")}`,
    ],
  };
}

function traceLine(tr: Record<string, unknown>): string {
  const adm = obj(tr.admission);
  return [str(tr, "trace_id"), str(tr, "started_at"), str(tr, "service") || "-", tr.has_model === true ? "model" : "no model", str(adm, "decision") ? `admission ${str(adm, "decision")}` : ""].filter(Boolean).join("  ");
}

async function tracesList(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const b = await getOK(deps, t, "/v1/sdk/traces" + tracesQuery(a.flags));
  const traces = Array.isArray(b.traces) ? (b.traces as unknown[]).map(obj) : [];
  const result = { traces, total: typeof b.total === "number" ? b.total : traces.length, next_cursor: str(b, "next_cursor"), model_calls_hidden: typeof b.model_calls_hidden === "number" ? b.model_calls_hidden : 0 };
  const lines = traces.length ? traces.map(traceLine) : ["0 traces"];
  if (result.model_calls_hidden) lines.push(hiddenLine(result.model_calls_hidden, a.flags["--has-model"] ?? ""));
  if (result.next_cursor) lines.push(`more: --cursor ${result.next_cursor}`);
  return { result, lines };
}

/** The --has-model values that keep the traces WITHOUT a model call (the
 * server's has_model vocabulary); anything else that hides keeps those with one. */
const HAS_MODEL_WITHOUT = new Set(["false", "0", "no", "without"]);

/** The line for the traces --has-model hid: which side it hid depends on the
 * direction asked for. */
export function hiddenLine(n: number, hasModel: string): string {
  const side = HAS_MODEL_WITHOUT.has(hasModel.trim().toLowerCase()) ? "with" : "without";
  return `${n} trace${n === 1 ? "" : "s"} ${side} a model call ${n === 1 ? "is" : "are"} hidden (--has-model any shows every trace)`;
}

async function tracesShow(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const b = await getOK(deps, t, `/v1/sdk/traces/${enc(a.positional[0])}`);
  const tr = obj(b.trace);
  const spans = Array.isArray(b.spans) ? (b.spans as unknown[]).map(obj) : [];
  const verdicts = Array.isArray(b.verdicts) ? (b.verdicts as unknown[]).map(obj) : [];
  const requests = Array.isArray(b.requests) ? (b.requests as unknown[]).map(obj) : [];
  const lines = [`trace ${str(tr, "trace_id")}  ${str(tr, "service") || "-"}  ${str(tr, "started_at")}`];
  for (const s of spans) lines.push(`  span ${str(s, "name")}${str(s, "model") ? ` (${str(s, "model")})` : ""}`);
  for (const v of verdicts) lines.push(`  ${str(v, "direction") || "input"} verdict ${str(v, "decision")}${str(v, "criterion_id") ? ` (${str(v, "criterion_id")})` : ""}`);
  for (const r of requests) lines.push(`  AI gateway call ${str(r, "request_id")}: ${str(r, "requested_model")}${str(r, "served_model") && str(r, "served_model") !== str(r, "requested_model") ? ` -> ${str(r, "served_model")}` : ""}, reserved ${money(r.reserved_usd)}, settled ${money(r.settled_usd)}`);
  const cost = obj(b.cost);
  if (typeof cost.total_usd === "number") lines.push(`  cost ${money(cost.total_usd)}`);
  return { result: b, lines };
}

/** traces tail's bounds: how far back each poll reaches past the previous
 * one (a trace reaches the org after it started; one later than this is
 * missed by tail, `traces list` still shows it), the page size, the most
 * pages one poll follows, and the most ids remembered. */
export const TAIL_LAG_S = 300;
const TAIL_PAGE = 200;
const TAIL_MAX_PAGES = 10;
const TAIL_MAX_SEEN = 10_000;

/** The since of one traces tail poll: a duration the server counts back from
 * ITS clock, never an instant from this machine's (round 4: a client clock
 * ahead of the server's by more than the lag hid every new trace). The first
 * poll reaches TAIL_LAG_S back; each later one the time since the previous
 * poll began, measured here (a difference, so this machine's offset from the
 * server cancels; rounded down, so a window never starts before the previous
 * one), plus TAIL_LAG_S. */
export function tailSince(pollAtMs: number, prevPollMs: number | null): string {
  if (prevPollMs === null) return `${TAIL_LAG_S}s`;
  return `${Math.floor(Math.max(0, pollAtMs - prevPollMs) / 1000) + TAIL_LAG_S}s`;
}

async function tracesTail(a: VerbArgs, deps: VerbDeps, out: Reporter): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const intervalS = parseSeconds(a.flags["--interval"] ?? "5s");
  const count = a.flags["--count"] !== undefined ? Number(a.flags["--count"]) : Infinity;
  if (!(count >= 1)) fail("usage", "--count takes a number from 1");
  // Each id listed, with the last poll that listed it. An id a whole poll
  // (every page followed) no longer lists has left the server's window and
  // cannot come back, since a window never starts before the previous one;
  // it is forgotten one poll later. The server decides, so nothing here
  // compares a trace's start with this machine's clock. Never more than
  // TAIL_MAX_SEEN (the oldest go first).
  const seen = new Map<string, number>();
  let prevPoll: number | null = null;
  let poll = 0;
  let shown = 0;
  for (;;) {
    const pollAt = deps.clock.now();
    poll += 1;
    const flags: Record<string, string> = { ...a.flags, "--since": tailSince(pollAt, prevPoll), "--limit": String(TAIL_PAGE) };
    prevPoll = pollAt;
    delete flags["--interval"];
    delete flags["--count"];
    // Every page of the window (newest first), then oldest first: a burst of
    // more than one page is shown whole, not cut at the newest page.
    const batch: Record<string, unknown>[] = [];
    let whole = false;
    for (let page = 0; page < TAIL_MAX_PAGES; page++) {
      const b = await getOK(deps, t, "/v1/sdk/traces" + tracesQuery(flags));
      batch.push(...(Array.isArray(b.traces) ? (b.traces as unknown[]).map(obj) : []));
      const next = str(b, "next_cursor");
      if (!next) {
        whole = true;
        break;
      }
      flags["--cursor"] = next;
    }
    for (const tr of batch.reverse()) {
      const id = str(tr, "trace_id");
      if (!id) continue;
      const isNew = !seen.has(id);
      seen.set(id, poll);
      if (!isNew) continue;
      if (a.json) deps.stdout.write(out.redact(JSON.stringify({ api_version: CLI_API_VERSION, command: "traces tail", trace: tr })) + "\n");
      else out.say(traceLine(tr));
      shown += 1;
      if (shown >= count) return { result: { shown }, lines: [] };
    }
    if (whole) for (const [id, at] of seen) if (at < poll - 1) seen.delete(id);
    while (seen.size > TAIL_MAX_SEEN) seen.delete(seen.keys().next().value as string);
    await deps.clock.sleep(intervalS * 1000);
  }
}

function parseSeconds(raw: string): number {
  const m = /^(\d+)(s|m)?$/.exec(raw.trim());
  const n = m ? Number(m[1]) * (m[2] === "m" ? 60 : 1) : NaN;
  if (!(n >= 1 && n <= 3600)) fail("usage", "--interval takes 1s to 60m");
  return n;
}

/** admit's exit, keyed on whether the org ALLOWED the text (an observe-mode
 * deny is allowed: recorded, not enforced), then the decision: walked top
 * down, the first row that matches decides. */
const ADMIT_EXIT: readonly { allowed: boolean; decision?: string; exit: number; code: string }[] = [
  { allowed: true, exit: 0, code: "" },
  { allowed: false, decision: "ask", exit: 2, code: "ask" },
  { allowed: false, exit: 3, code: "denied" },
];

/** The exit row for an admit answer. */
export function admitExit(allowed: boolean, decision: string): { exit: number; code: string } {
  const row = ADMIT_EXIT.find((r) => r.allowed === allowed && (r.decision === undefined || r.decision === decision));
  return row ?? { exit: 1, code: "unexpected" };
}

async function admit(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  if (a.flags["--replay"] !== undefined) {
    const dash = t.dashboardUrl.replace(/\/+$/, "");
    fail(
      "replay_unavailable",
      `trace ${a.flags["--replay"]}: the SDK API stores no input (it is content-free), so the CLI cannot replay it`,
      `run admit "<the text>" with the input from your app, or replay stored traces on the dashboard (AI apps > Admission replay${dash ? "" : ", /trajectories/admission-replay"}; needs an admin)`,
      dash ? `${dash}/trajectories/admission-replay` : "",
    );
  }
  const body: Record<string, unknown> = { text: a.positional[0], dry_run: a.flags["--dry-run"] === "true" };
  if (a.flags["--service"]) body.service = a.flags["--service"];
  const ans = await call(deps, t, "POST", "/v1/sdk/admit", body);
  if (ans.status < 200 || ans.status > 299) {
    const e = answerError(ans);
    fail(e.code, e.message, e.next, e.link);
  }
  const b = obj(ans.body);
  const decision = str(b, "decision");
  const result = { decision, allowed: b.allowed === true, mode: str(b, "mode"), criterion: str(b, "criterion"), reason: str(b, "reason"), verdict_id: str(b, "verdict_id"), dry_run: body.dry_run };
  const lines = [
    `${decision || "no decision"}${result.criterion ? ` (${result.criterion})` : ""}${result.reason ? `: ${result.reason}` : ""}`,
    `mode: ${result.mode || "not reported"}; ${result.allowed ? "allowed" : "refused"}`,
  ];
  if (result.allowed && (decision === "deny" || decision === "ask")) lines.push(`  not enforced: the policy ${decision === "deny" ? "would deny" : "would ask about"} this text, and ${result.mode ? `in ${result.mode} mode ` : ""}the app's call goes ahead`);
  const row = admitExit(result.allowed, decision);
  if (row.code) return { result, lines, exit: row.exit, error: { code: row.code, message: lines.join("; "), next: "", link: "" } };
  return { result, lines };
}

async function cost(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const b = await getOK(deps, t, `/v1/sdk/traces/${enc(a.positional[0])}/cost`);
  return { result: b, lines: [`trace ${a.positional[0]}: ${money(b.total_usd)}${str(b, "source") ? ` (${str(b, "source")})` : ""}`] };
}

/** How many of the newest model traces budget looks through for a call. */
export const BUDGET_TRACES = 5;

/** budget's words when it found no AI gateway call: it read only the newest
 * model traces of 7 days, and a call made without a trace is in none. */
export function noCallLine(modelTraces: number): string {
  if (modelTraces === 0) return "no model call with a trace in the last 7 days, so no AI gateway call to show (a call sent without a trace is not listed)";
  return `none of the ${modelTraces} newest model trace${modelTraces === 1 ? "" : "s"} went through the AI gateway (a call sent without a trace is not listed)`;
}

async function budget(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  if (a.flags["--customer"] !== undefined && a.flags["--end-user"] !== undefined) fail("usage", "name one of --customer and --end-user");
  // The newest call: the newest model traces in turn, until one went through
  // the AI gateway (a model trace whose call went straight to the provider
  // has no gateway call to show).
  const list = await getOK(deps, t, `/v1/sdk/traces?has_model=true&limit=${BUDGET_TRACES}`);
  const traces = Array.isArray(list.traces) ? (list.traces as unknown[]).map(obj) : [];
  let lastCall: Record<string, unknown> | null = null;
  const lines: string[] = [];
  for (const tr of traces) {
    const r = await getOK(deps, t, `/v1/sdk/requests/${enc(str(tr, "trace_id"))}`).catch((err) => {
      if (err instanceof Fail && err.err.code === "not_found") return null;
      throw err;
    });
    if (r) {
      lastCall = {
        request_id: str(r, "request_id"),
        trace_id: str(r, "trace_id"),
        reserved_usd: r.reserved_usd ?? 0,
        settled_usd: r.settled_usd ?? 0,
        settled: r.settled === true,
        budget_warning: str(r, "budget_warning"),
        skip_reason: str(r, "downgrade_skipped"),
      };
      lines.push(`last AI gateway call ${lastCall.request_id}: reserved ${money(lastCall.reserved_usd)}, settled ${money(lastCall.settled_usd)}${lastCall.settled ? "" : " (not settled yet)"}`);
      if (lastCall.budget_warning) lines.push(`  over a soft cap: ${lastCall.budget_warning}`);
      lines.push(`  last skip reason: ${lastCall.skip_reason || "none"}`);
      break;
    }
  }
  if (!lastCall) lines.push(noCallLine(traces.length));
  let windows: Record<string, unknown>[] = [];
  const subject = a.flags["--customer"] !== undefined ? `customer=${enc(a.flags["--customer"])}` : a.flags["--end-user"] !== undefined ? `end_user=${enc(a.flags["--end-user"])}` : "";
  if (subject) {
    const q = await getOK(deps, t, `/v1/sdk/quota?${subject}`);
    windows = Array.isArray(q.windows) ? (q.windows as unknown[]).map(obj) : [];
    if (!windows.length) lines.push("no cap for this subject");
    for (const w of windows) {
      for (const l of Array.isArray(w.limits) ? (w.limits as unknown[]).map(obj) : []) {
        lines.push(`${str(w, "window")} cap ${l.cap} ${str(l, "unit")}: committed ${l.committed}, remaining ${l.remaining}`);
      }
    }
  } else {
    lines.push("caps: name --customer <id> or --end-user <id>");
  }
  return { result: { last_call: lastCall, windows }, lines };
}

async function prompts(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  const q = [["limit", "--limit"], ["after", "--after"]].filter(([, f]) => a.flags[f]).map(([k, f]) => `${k}=${enc(a.flags[f])}`);
  const b = await getOK(deps, t, "/v1/sdk/prompts" + (q.length ? `?${q.join("&")}` : ""));
  const list = Array.isArray(b.prompts) ? (b.prompts as unknown[]).map(obj) : [];
  const lines = [`${list.length} prompt${list.length === 1 ? "" : "s"}`, ...list.map((p) => `  ${str(p, "name")}  v${p.latest_version ?? "?"}  ${str(p, "type")}`)];
  if (str(b, "next_after")) lines.push(`more: --after ${str(b, "next_after")}`);
  return { result: { count: list.length, prompts: list, next_after: str(b, "next_after") }, lines };
}

/** One doctor check. */
export interface Check {
  id: string;
  status: "ok" | "warn" | "fail" | "skip";
  detail: string;
  next?: string;
  link?: string;
}

/** The doctor checks, in order (cli-verbs.json doctor.checks). */
export const DOCTOR_CHECKS = ["destination", "key", "gateway_key", "org", "ingest", "last_export", "last_verdict", "customer_api", "observer"] as const;

/** A refused probe's status by its error code: a scope the key lacks is not a fault, an API the admin left off is a warning. */
const PROBE_STATUS: Readonly<Record<string, Check["status"]>> = {
  insufficient_scope: "skip",
  customer_api_disabled: "warn",
  // A server before v1.49 has no trace API: nothing to check, not a fault.
  not_supported: "skip",
};

/** The prefix of an AI gateway key (aigateway.VirtualKeyPrefix): such a key
 * in SUPERBASED_API_KEY is in the wrong variable. */
export const GATEWAY_KEY_PREFIX = "sbo-vk-";

/** doctor's ingest check, from the whoami answer (null: whoami failed). */
export function ingestCheck(who: Record<string, unknown> | null): Check {
  if (!who) return { id: "ingest", status: "skip", detail: "the org did not answer whoami (see org)" };
  const app = obj(who.app);
  if (typeof app.can_send_traces !== "boolean") {
    return { id: "ingest", status: "skip", detail: "whether this key may send traces is not reported by this server (it predates v1.49); the last_export check shows what arrived" };
  }
  if (!app.can_send_traces) {
    const signals = Array.isArray(who.signals) ? (who.signals as unknown[]).filter((x) => typeof x === "string").join(", ") : "";
    return { id: "ingest", status: "fail", detail: `this key may not send traces (its signals: ${signals || "none"})`, next: "make a key that may send traces: `npx @superbased/sdk setup --online --replace`" };
  }
  return { id: "ingest", status: "ok", detail: "this key may send traces (whoami: can_send_traces); last_export shows what arrived" };
}

async function doctor(a: VerbArgs, deps: VerbDeps): Promise<Done> {
  const checks: Check[] = [];
  const add = (c: Check) => checks.push(c);
  let t: Target | null = null;
  try {
    t = resolveTarget(deps, a.flags["--org-url"] ?? "");
  } catch (err) {
    if (!(err instanceof Fail)) throw err;
    add({ id: "destination", status: err.err.code === "no_key" ? "skip" : "fail", detail: err.err.message, next: err.err.next });
    add({ id: "key", status: err.err.code === "no_key" ? "fail" : "ok", detail: err.err.code === "no_key" ? err.err.message : "a key is present", next: err.err.code === "no_key" ? err.err.next : undefined, link: err.err.link || undefined });
  }
  if (t) {
    add({ id: "destination", status: "ok", detail: `${t.destination}: ${t.orgUrl}` });
    const exp = t.expiresAt ? Date.parse(t.expiresAt) : NaN;
    const now = deps.clock.now();
    if (t.key.startsWith(GATEWAY_KEY_PREFIX)) add({ id: "key", status: "fail", detail: "SUPERBASED_API_KEY holds an AI gateway key (sbo-vk-...): it calls models, it cannot send traces or read the SDK API", next: "put it in SUPERBASED_AI_GATEWAY_KEY, and an SDK key in SUPERBASED_API_KEY (`npx @superbased/sdk setup --online`)" });
    else if (Number.isFinite(exp) && exp <= now) add({ id: "key", status: "fail", detail: `key ${t.keyId} expired ${t.expiresAt}`, next: "run `npx @superbased/sdk setup --online --replace`" });
    else if (Number.isFinite(exp) && exp - now < 14 * 86_400_000) add({ id: "key", status: "warn", detail: `key ${t.keyId} expires ${t.expiresAt}`, next: "run `npx @superbased/sdk setup --online --replace` before then" });
    else add({ id: "key", status: "ok", detail: `key ${t.keyId} from ${t.keySource === "env" ? "SUPERBASED_API_KEY" : t.file}${t.expiresAt ? `, expires ${t.expiresAt}` : ""}` });
  }
  const gw = (deps.env.SUPERBASED_AI_GATEWAY_KEY ?? "").trim();
  add(gw ? { id: "gateway_key", status: "ok", detail: "an AI gateway key is present (SUPERBASED_AI_GATEWAY_KEY)" } : { id: "gateway_key", status: "skip", detail: "no AI gateway key (only needed to send model calls through the AI gateway)" });

  let refused = false;
  if (t) {
    const target = t;
    const probe = async (id: string, fn: () => Promise<Check>) => {
      try {
        add(await fn());
      } catch (err) {
        if (!(err instanceof Fail)) throw err;
        add({ id, status: PROBE_STATUS[err.err.code] ?? "fail", detail: err.err.message, next: err.err.next || undefined, link: err.err.link || undefined });
        if (err.err.code === "unauthorized") refused = true;
      }
    };
    let who: Record<string, unknown> | null = null;
    await probe("org", async () => {
      const b = await getOK(deps, target, "/v1/sdk/whoami");
      who = b;
      const scopes = Array.isArray(b.scopes) ? (b.scopes as string[]) : [];
      return { id: "org", status: "ok", detail: `org ${str(b, "org_id")} knows key ${str(b, "key_id") || target.keyId}; scopes ${scopes.join(", ") || "(none)"}` };
    });
    // Whether this key may send traces, from whoami: the doctor
    // sends no export of its own (an empty one would count on the org's
    // ingest meters as a real request).
    add(ingestCheck(who));
    const before = checks.length;
    await probe("last_export", async () => {
      const b = await getOK(deps, target, "/v1/sdk/traces?since=7d&limit=50");
      const traces = Array.isArray(b.traces) ? (b.traces as unknown[]).map(obj) : [];
      const v = traces.find((tr) => str(obj(tr.admission), "decision"));
      add(
        traces.length
          ? { id: "last_export", status: "ok", detail: `the org's newest trace: ${str(traces[0], "trace_id")} at ${str(traces[0], "started_at")} (${str(traces[0], "service") || "no service"})` }
          : { id: "last_export", status: "warn", detail: "the org received no trace from this workspace in 7 days", next: "run the app once; `npx @superbased/sdk traces tail` shows traces as they arrive" },
      );
      const adm = v ? obj(v.admission) : {};
      return v
        ? { id: "last_verdict", status: "ok", detail: `${str(adm, "decision")}${str(adm, "criterion_id") ? ` (${str(adm, "criterion_id")})` : ""} on trace ${str(v, "trace_id")}` }
        : { id: "last_verdict", status: "skip", detail: "no admission verdict among the newest traces" };
    });
    if (checks.length === before + 1) {
      // The read was refused: one row came back for both checks.
      const c = checks[checks.length - 1];
      add({ ...c, id: "last_verdict" });
    }
    await probe("customer_api", async () => {
      await getOK(deps, target, "/v1/sdk/quota?customer=superbased-doctor");
      return { id: "customer_api", status: "ok", detail: "the customer governance API (getQuota, getUsageLedger) is on" };
    });
  } else {
    for (const id of ["org", "ingest", "last_export", "last_verdict", "customer_api"]) add({ id, status: "skip", detail: "no key" });
  }

  const nodeUrl = (a.flags["--node-url"] || deps.env.SUPERBASED_NODE_URL || DEFAULT_NODE_URL).replace(/\/+$/, "");
  let node: Check;
  try {
    const ans = await deps.http({ method: "GET", url: nodeUrl + "/api/sdk/destination", timeoutMs: 500 });
    const b = obj(ans.body);
    node = ans.status === 200 && b.api_version === 1 ? { id: "observer", status: "ok", detail: `Observer answers at ${nodeUrl}; AI Apps ${obj(b.local).enabled === false ? "off" : "on"}${b.signed_in === true ? "; signed in" : ""}` } : { id: "observer", status: "skip", detail: `${nodeUrl} is not Observer` };
  } catch {
    node = { id: "observer", status: "skip", detail: `Observer is not answering at ${nodeUrl}` };
  }
  if (node.status === "skip" && t && t.destination !== "online") node = { ...node, status: "fail", next: "start it with `observer start`" };
  add(node);

  const failed = checks.some((c) => c.status === "fail");
  const lines = checks.map((c) => `${c.status.toUpperCase().padEnd(4)}  ${c.id.padEnd(12)}  ${c.detail}${c.next ? `\n      next: ${c.next}` : ""}${c.link ? `\n      ${c.link}` : ""}`);
  return { result: { checks }, lines, exit: failed ? (refused ? 3 : 4) : 0, error: failed ? { code: refused ? "unauthorized" : "checks_failed", message: "a check failed", next: "", link: "" } : undefined };
}

const RUNNERS: Readonly<Record<string, Runner>> = {
  whoami,
  doctor,
  "traces list": tracesList,
  "traces show": tracesShow,
  "traces tail": tracesTail,
  admit,
  cost,
  budget,
  prompts,
};

/** The JSON document a verb prints under --json. */
function envelope(command: string, exit: number, result: Record<string, unknown> | null, error: VerbError | null): Record<string, unknown> {
  return { api_version: CLI_API_VERSION, command, ok: exit === 0, exit, result, error };
}

/** Run a verb. Returns the exit code; never throws. */
export async function runVerb(argv: readonly string[], deps: VerbDeps): Promise<number> {
  const json = argv.includes("--json");
  const out = new Reporter(json, deps.stdout, deps.stderr);
  const key = (deps.env.SUPERBASED_API_KEY ?? "").trim();
  out.secret(key);
  out.secret((deps.env.SUPERBASED_AI_GATEWAY_KEY ?? "").trim());
  let a: VerbArgs;
  try {
    a = parseVerbArgs(argv);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const command = argv[0] === "traces" && argv[1] ? `traces ${argv[1]}` : (argv[0] ?? "");
    if (json) deps.stdout.write(JSON.stringify(envelope(command, VERB_ERRORS.usage, null, { code: "usage", message, next: "npx @superbased/sdk --help", link: "" })) + "\n");
    out.warn(`superbased-sdk: ${message}`);
    if (!json) out.warn(VERB_USAGE);
    return VERB_ERRORS.usage;
  }
  // The file's key too, once read: registered before anything is written.
  try {
    const held = readSdkCredentialFile(deps.env, deps.home, deps.platform);
    if (held.record?.key) out.secret(held.record.key);
  } catch {
    // resolveTarget reports it
  }
  let done: Done;
  try {
    done = await RUNNERS[a.verb](a, deps, out);
  } catch (err) {
    const f = err instanceof Fail ? err : new Fail({ code: "unexpected", message: err instanceof Error ? err.message : String(err), next: "", link: "" });
    const exit = VERB_ERRORS[f.err.code] ?? 1;
    if (json) deps.stdout.write(out.redact(JSON.stringify(envelope(a.verb, exit, f.result, f.err))) + "\n");
    else {
      out.warn(`${a.verb}: ${f.err.message}`);
      if (f.err.next) out.warn(`  next: ${f.err.next}`);
      if (f.err.link) out.warn(`  ${f.err.link}`);
    }
    return exit;
  }
  const exit = done.exit ?? 0;
  if (json) {
    if (a.verb !== "traces tail") deps.stdout.write(out.redact(JSON.stringify(envelope(a.verb, exit, done.result, done.error ?? null))) + "\n");
    else deps.stdout.write(out.redact(JSON.stringify(envelope(a.verb, exit, done.result, null))) + "\n");
  } else {
    for (const l of done.lines) out.say(l);
  }
  return exit;
}
