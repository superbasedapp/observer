/**
 * Sandboxes for your app (beta; the shared cases are
 * `sdk/contract/sandbox-cases.json`).
 *
 * Run code your app or its model wrote in a sandbox, not on your machine:
 *
 * ```ts
 * import { sandbox } from "@superbased/sdk";
 * const box = await sandbox.create({ profile: "py-data", network: "none", ttl: 600 });
 * await box.writeFiles([{ path: "main.py", content: "print(6 * 7)" }]);
 * const r = await box.run(["python3", "main.py"], { env: { MODE: "test" } }); // whole result
 * for await (const ev of box.run({ code: "print(1)" }, { stream: true })) console.log(ev);
 * const st = box.run(["make"], { stream: true });
 * const done = await st.result;                             // without iterating
 * const out = await box.readFile("out.txt");
 * await box.extend({ ttl: 900 });                           // a longer life
 * await box.stop();
 * const one = await sandbox.runCode("print(42)");            // one-shot box
 * ```
 *
 * The API names no backend: a box is an id, a profile a name kept on the
 * backend, isolation one of `process`, `container`, `userspace_kernel` or
 * `hw_vm`, and the network `none` (the default) or `internet`. This
 * machine's Observer node picks the backend by capability.
 *
 * Auth: an app token (`sbat1_...`, scope `sdk:sandbox`) that a person mints
 * for this one app with `observer apps sandbox token mint <name>` (or on the
 * dashboard). The app reads it from `SUPERBASED_APP_TOKEN` or takes it as
 * `appToken`; an app never mints its own. The token is only ever sent in the
 * Authorization header, and only to this machine's node (a loopback address).
 *
 * Every refusal throws {@link SandboxError} with a closed `code` and one
 * plain sentence in `message`.
 *
 * The calls go over `node:http` (or `node:https`) straight to the loopback
 * node, never through an HTTP(S)_PROXY, and with no transport timeout of
 * their own: the SDK's timeouts sit above the node's (a create waits at
 * least {@link SANDBOX_CREATE_TIMEOUT_MS}, a run its `wallMs` plus
 * {@link SANDBOX_RUN_MARGIN_MS}), and every call takes an `AbortSignal`.
 */

import * as http from "node:http";
import * as https from "node:https";

/** The sandbox wire version. */
export const SANDBOX_API_VERSION = 1;
/** The environment variable the app token is read from. */
export const SANDBOX_APP_TOKEN_ENV = "SUPERBASED_APP_TOKEN";
/** The environment variable the node's address is read from. */
export const SANDBOX_NODE_URL_ENV = "SUPERBASED_NODE_URL";
/** The node's address when neither the option nor the environment names one. */
export const SANDBOX_DEFAULT_NODE = "http://127.0.0.1:8081";
/** The node's sandbox routes. */
export const SANDBOX_LOCAL_PREFIX = "/api/sdk/sandbox";
/** The scope an app token holds for sandboxes. */
export const SANDBOX_SCOPE = "sdk:sandbox";

/** How long a create (and a one-shot run's create) waits, in ms: above the node's 5 minutes. */
export const SANDBOX_CREATE_TIMEOUT_MS = 360_000;
/** Added to a run's wall time for the SDK's own timeout, in ms. */
export const SANDBOX_RUN_MARGIN_MS = 60_000;
/** The wall time assumed when a run names none (the node's ceiling), in ms. */
export const SANDBOX_DEFAULT_WALL_MS = 600_000;

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);

/**
 * A refused or failed sandbox call. `code` is a closed word (the node's
 * error, or one of `no_app_token`, `node_not_loopback`, `node_unreachable`,
 * `sandbox_unsupported`, `timeout`, `canceled`, `bad_request`, `bad_answer`,
 * `stream_ended` or `http_<status>`), `status` the HTTP status (0 for a client-side refusal, a
 * transport failure or a stream's error event). It never carries the app
 * token.
 */
export class SandboxError extends Error {
  /** The closed error code. */
  readonly code: string;
  /** The HTTP status, or 0. */
  readonly status: number;
  constructor(code: string, status: number, message: string) {
    super(message);
    this.name = "SandboxError";
    this.code = code;
    this.status = status;
  }
}

/** Where sandbox calls go and with which token. */
export interface SandboxClientOptions {
  /** The node's URL (default `SUPERBASED_NODE_URL`, else http://127.0.0.1:8081). It must be this machine. */
  nodeUrl?: string;
  /** The app token (default `SUPERBASED_APP_TOKEN`). */
  appToken?: string;
  /**
   * Per-call timeout in ms for calls that are neither a create nor a run
   * (default 120000). A create waits at least SANDBOX_CREATE_TIMEOUT_MS, a
   * run its wallMs (600000 when not given) plus SANDBOX_RUN_MARGIN_MS.
   */
  timeoutMs?: number;
}

/** What every call takes: a signal that cancels it (the error is `canceled`). */
export interface CallOptions {
  signal?: AbortSignal;
}

/** What a box is asked for. Every field is optional; an absent one is not sent. */
export interface SandboxCreateOptions extends CallOptions {
  /** A profile kept on the backend (default: its default profile). */
  profile?: string;
  /** The weakest isolation the app accepts: `process`, `container`, `userspace_kernel` or `hw_vm`. */
  minIsolation?: string;
  /** `none` (the default) or `internet`. */
  network?: "none" | "internet";
  /** The box's lifetime in seconds (the node's default when absent). */
  ttl?: number;
  /** The app's run (labels the box). */
  runId?: string;
}

/** How a box's life is extended. */
export interface SandboxExtendOptions extends CallOptions {
  /** Seconds to extend by (the node's default when absent). */
  ttl?: number;
}

/** A box as the node describes it. An absent field is `""`. */
export interface SandboxBoxInfo {
  id: string;
  profile: string;
  isolation: string;
  network: string;
  expiresAt: string;
  /** The box's longest life: extend() cannot go past it. */
  maxExpiresAt: string;
  runId: string;
  backend: string;
}

/** One file to write: text in `content`, or bytes. Paths are relative to the box's workspace. */
export interface SandboxFileToWrite {
  path: string;
  content?: string | Uint8Array;
  mode?: number;
}

/** A command (argv) or code in a runtime (`python`, `node`, `bash`, `sh`; the node's default `python`). */
export type RunCommand = string[] | { code: string; runtime?: string };

/** The limits an app may lower. */
export interface SandboxLimits {
  wallMs?: number;
  outputBytes?: number;
}

/** How a run goes. */
export interface RunOptions extends CallOptions {
  /** Stream the run's events as they come. */
  stream?: boolean;
  limits?: SandboxLimits;
  /** Extra environment for the command (sent only when given). */
  env?: Record<string, string>;
}

/** What a run ended with. */
export interface RunResult {
  /** The exit code; -1 when no exit status was read (the run never started). */
  exitCode: number;
  /** `ok`, `error`, `timeout`, `killed` or `refused`. */
  outcome: string;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  /** The limits the run was held to (wire names: wall_ms, output_bytes). */
  granted: Record<string, number>;
  /** What was measured (wire names). */
  used: Record<string, number>;
  execId: string;
  detail: string;
}

/** One event of a streamed run. */
export interface RunEvent {
  type: "stdout" | "stderr" | "exit";
  data: string;
  /** Set on the exit event. */
  result?: RunResult;
}

/**
 * A streamed run. The request starts at once: iterate its events (once), or
 * just await `result`, which settles with the exit whether or not anyone
 * iterates. Leaving the loop early (`break`, `return`, a throw) or calling
 * `close()` drops the request, which stops the run on the node, and
 * `result` then rejects with a SandboxError `canceled` (unless the exit came
 * first). A failure rejects `result` with the same error the loop throws.
 */
export interface RunStream extends AsyncIterable<RunEvent> {
  readonly result: Promise<RunResult>;
  /** Drops the request (stops the run) and settles `result`. */
  close(): void;
}

/**
 * What a file read gives back: the whole file. A file over the read's
 * maximum is refused with `too_large` (status 413), never cut.
 */
export interface SandboxFileContent {
  bytes: Uint8Array;
  /** The file's byte length. */
  size: number;
  /** The bytes as UTF-8 text. */
  text(): string;
}

/** The one-shot run's options. */
export interface SandboxRunCodeOptions extends SandboxCreateOptions {
  runtime?: string;
  files?: SandboxFileToWrite[];
  limits?: SandboxLimits;
  /** Extra environment for the code (sent only when given). */
  env?: Record<string, string>;
}

type Json = Record<string, unknown>;

const env = (k: string): string => ((typeof process !== "undefined" ? process.env[k] : undefined) ?? "").trim();
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const num = (v: unknown): number => (typeof v === "number" ? v : 0);
const numMap = (v: unknown): Record<string, number> => {
  const out: Record<string, number> = {};
  if (v && typeof v === "object") for (const [k, x] of Object.entries(v as Json)) if (typeof x === "number") out[k] = x;
  return out;
};

/** The wire body of one file. */
function fileWire(f: SandboxFileToWrite): Json {
  const out: Json = { path: f.path };
  if (f.content instanceof Uint8Array) out.content_b64 = Buffer.from(f.content).toString("base64");
  else if (f.content !== undefined) out.content = f.content;
  if (f.mode !== undefined) out.mode = f.mode;
  return out;
}

function limitsWire(l?: SandboxLimits): Json | undefined {
  if (!l) return undefined;
  const out: Json = {};
  if (l.wallMs !== undefined) out.wall_ms = l.wallMs;
  if (l.outputBytes !== undefined) out.output_bytes = l.outputBytes;
  return Object.keys(out).length ? out : undefined;
}

/** The run's environment for the body (undefined when empty); a bad name throws `bad_request`. */
function envWire(e?: Record<string, string>): Record<string, string> | undefined {
  if (!e || Object.keys(e).length === 0) return undefined;
  for (const [k, v] of Object.entries(e)) {
    if (!k || k.includes("=") || k.includes("\0") || typeof v !== "string" || v.includes("\0")) {
      throw new SandboxError("bad_request", 0, `The environment name ${JSON.stringify(k)} is not one a command can take.`);
    }
  }
  return { ...e };
}

/** The SDK's timeout for a run, in ms: its wall time plus a margin. */
function runTimeoutMs(l?: SandboxLimits): number {
  return (l?.wallMs && l.wallMs > 0 ? l.wallMs : SANDBOX_DEFAULT_WALL_MS) + SANDBOX_RUN_MARGIN_MS;
}

function createWire(o: SandboxCreateOptions): Json {
  const out: Json = {};
  if (o.profile !== undefined) out.profile = o.profile;
  if (o.minIsolation !== undefined) out.min_isolation = o.minIsolation;
  if (o.network !== undefined) out.network = o.network;
  if (o.ttl !== undefined) out.ttl_seconds = o.ttl;
  if (o.runId !== undefined) out.run_id = o.runId;
  return out;
}

/** A run result from its wire shape (an absent field takes its zero value). */
export function sandboxParseRunResult(v: unknown): RunResult {
  const r = (v && typeof v === "object" ? v : {}) as Json;
  return {
    exitCode: typeof r.exit_code === "number" ? r.exit_code : -1,
    outcome: str(r.outcome),
    stdout: str(r.stdout),
    stderr: str(r.stderr),
    stdoutTruncated: r.stdout_truncated === true,
    stderrTruncated: r.stderr_truncated === true,
    granted: numMap(r.granted),
    used: numMap(r.used),
    execId: str(r.exec_id),
    detail: str(r.detail),
  };
}

function parseBox(v: unknown): SandboxBoxInfo {
  const b = (v && typeof v === "object" ? v : {}) as Json;
  return {
    id: str(b.id),
    profile: str(b.profile),
    isolation: str(b.isolation),
    network: str(b.network),
    expiresAt: str(b.expires_at),
    maxExpiresAt: str(b.max_expires_at),
    runId: str(b.run_id),
    backend: str(b.backend),
  };
}

/**
 * The node's base URL (no trailing slash) when it is this machine: the host
 * exactly `127.0.0.1`, `::1` (`[::1]`) or `localhost` and the scheme `http`
 * or `https`. Anything else throws {@link SandboxError} `node_not_loopback`
 * (status 0), so the app token never leaves this machine.
 */
export function sandboxCheckNode(node: string): string {
  const refused = new SandboxError(
    "node_not_loopback",
    0,
    "The sandbox node must be this machine (127.0.0.1, ::1 or localhost over http or https); set SUPERBASED_NODE_URL to this machine's Observer node.",
  );
  let u: URL;
  try {
    u = new URL(node.trim());
  } catch {
    throw refused;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw refused;
  if (!LOOPBACK_HOSTS.has(u.hostname.toLowerCase())) throw refused;
  if (u.username || u.password || u.search || u.hash) throw refused;
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}`;
}

/** The error of a non-2xx answer. */
function answerError(status: number, text: string, base: string): SandboxError {
  let b: unknown;
  try {
    b = JSON.parse(text);
  } catch {
    b = undefined;
  }
  if (b && typeof b === "object" && typeof (b as Json).error === "string") return new SandboxError((b as Json).error as string, status, str((b as Json).message));
  if (status === 404) {
    return new SandboxError("sandbox_unsupported", 404, `The node at ${base} has no sandbox routes: an older Observer or a build without the apps.sandbox component.`);
  }
  return new SandboxError(`http_${status}`, status, text.trim().slice(0, 500));
}

/** An open answer: its status, its body stream and the call's settlement. */
interface Opened {
  status: number;
  body: http.IncomingMessage;
  base: string;
  /** Classifies an error while the body is read (timeout, canceled, cut off). */
  fail: (fallback: SandboxError) => SandboxError;
  /** Ends the call: clears the timer, unhooks the signal, drops the socket. */
  done: () => void;
}

/** A dedicated agent per request: never the global one, so no env proxy and no pooled socket. */
function sendRaw(u: URL, method: string, headers: Record<string, string>, payload: string | undefined, signal: AbortSignal): Promise<http.IncomingMessage> {
  return new Promise((resolve, reject) => {
    const mod = u.protocol === "https:" ? https : http;
    const h: Record<string, string> = { ...headers };
    if (payload !== undefined) h["Content-Length"] = String(Buffer.byteLength(payload));
    const req = mod.request(u, { method, headers: h, agent: false, signal }, resolve);
    req.on("error", reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

/** Reads a body whole. */
async function readAll(body: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of body) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * A sandbox client over this machine's Observer node. The node and the
 * token are resolved on each call; a missing token or a node that is not
 * this machine is refused before any network call.
 */
export class SandboxClient {
  readonly #nodeUrl: string | undefined;
  readonly #appToken: string | undefined;
  readonly #timeoutMs: number;

  /** A client with these options (every one optional). */
  constructor(opts: SandboxClientOptions = {}) {
    this.#nodeUrl = opts.nodeUrl;
    this.#appToken = opts.appToken;
    this.#timeoutMs = opts.timeoutMs ?? 120_000;
  }

  private where(): { base: string; token: string } {
    const token = (this.#appToken ?? env(SANDBOX_APP_TOKEN_ENV)).trim();
    if (!token) {
      throw new SandboxError(
        "no_app_token",
        0,
        `This app has no app token: a person mints one with \`observer apps sandbox token mint <name>\` and the app reads it from ${SANDBOX_APP_TOKEN_ENV}.`,
      );
    }
    const node = (this.#nodeUrl ?? "").trim() || env(SANDBOX_NODE_URL_ENV) || SANDBOX_DEFAULT_NODE;
    return { base: sandboxCheckNode(node), token };
  }

  /**
   * One request, bounded by timeoutMs and the caller's signal for the whole
   * call (the body read included, until `done`). A non-2xx answer throws.
   */
  private async open(method: string, path: string, body: Json | undefined, timeoutMs: number, signal: AbortSignal | undefined, stream = false): Promise<Opened> {
    const { base, token } = this.where();
    const headers: Record<string, string> = { Accept: stream ? "application/x-ndjson, application/json" : "application/json", Authorization: `Bearer ${token}` };
    let payload: string | undefined;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    const ctl = new AbortController();
    let why: "" | "timeout" | "canceled" = "";
    const stop = (w: "timeout" | "canceled") => {
      if (!why) why = w;
      ctl.abort();
    };
    const timer = setTimeout(() => stop("timeout"), timeoutMs);
    const onAbort = () => stop("canceled");
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });
    let resp: http.IncomingMessage | undefined;
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      resp?.destroy();
    };
    const fail = (fallback: SandboxError): SandboxError => {
      if (why === "timeout") return new SandboxError("timeout", 0, `The Observer node at ${base} did not finish the call within the SDK's ${timeoutMs} ms timeout.`);
      if (why === "canceled") return new SandboxError("canceled", 0, "The sandbox call was cancelled.");
      return fallback;
    };
    try {
      // Never follow a redirect: node:http does not, so the token goes only to the node named.
      resp = await sendRaw(new URL(base + SANDBOX_LOCAL_PREFIX + path), method, headers, payload, ctl.signal);
    } catch {
      done();
      throw fail(new SandboxError("node_unreachable", 0, `Observer's node at ${base} did not answer. Start Observer with \`observer start\`.`));
    }
    const status = resp.statusCode ?? 0;
    if (status < 200 || status >= 300) {
      let text = "";
      try {
        text = await readAll(resp);
      } catch {
        text = "";
      }
      done();
      throw answerError(status, text, base);
    }
    return { status, body: resp, base, fail, done };
  }

  private async json(method: string, path: string, body: Json | undefined, timeoutMs: number, signal?: AbortSignal): Promise<Json> {
    const a = await this.open(method, path, body, timeoutMs, signal);
    let text: string;
    try {
      text = await readAll(a.body);
    } catch {
      throw a.fail(new SandboxError("node_unreachable", 0, `Observer's node at ${a.base} stopped answering. Start Observer with \`observer start\`.`));
    } finally {
      a.done();
    }
    let out: unknown;
    try {
      out = JSON.parse(text || "{}");
    } catch {
      throw new SandboxError("bad_answer", a.status, "The sandbox answer is not JSON.");
    }
    return out && typeof out === "object" && !Array.isArray(out) ? (out as Json) : {};
  }

  private static boxPath(id: string, rest = ""): string {
    return `/boxes/${encodeURIComponent(id)}${rest}`;
  }

  /** Where this app stands on the node: its status, backend, quota and lifetime (the node's answer). */
  async status(opts: CallOptions = {}): Promise<Record<string, unknown>> {
    return this.json("GET", "/status", undefined, this.#timeoutMs, opts.signal);
  }

  /** Creates a box. An option not passed is not sent (the node's default applies). */
  async create(opts: SandboxCreateOptions = {}): Promise<SandboxBox> {
    const b = await this.json("POST", "/boxes", createWire(opts), Math.max(SANDBOX_CREATE_TIMEOUT_MS, this.#timeoutMs), opts.signal);
    return new SandboxBox(this, parseBox(b.box));
  }

  /** A handle on a box created earlier (by id); no call is made. */
  box(id: string): SandboxBox {
    return new SandboxBox(this, { id, profile: "", isolation: "", network: "", expiresAt: "", maxExpiresAt: "", runId: "", backend: "" });
  }

  /** Runs one piece of code in a one-shot box (the node creates, uses and deletes it). */
  async runCode(code: string, opts: SandboxRunCodeOptions = {}): Promise<RunResult> {
    const body: Json = { code };
    if (opts.runtime !== undefined) body.runtime = opts.runtime;
    Object.assign(body, createWire(opts));
    if (opts.files?.length) body.files = opts.files.map(fileWire);
    const lim = limitsWire(opts.limits);
    if (lim) body.limits = lim;
    const e = envWire(opts.env);
    if (e) body.env = e;
    const b = await this.json("POST", "/run", body, SANDBOX_CREATE_TIMEOUT_MS + runTimeoutMs(opts.limits), opts.signal);
    return sandboxParseRunResult(b.result);
  }

  /** @internal */
  async _writeFiles(id: string, files: SandboxFileToWrite[], opts: CallOptions = {}): Promise<number> {
    const b = await this.json("PUT", SandboxClient.boxPath(id, "/files"), { files: files.map(fileWire) }, this.#timeoutMs, opts.signal);
    return num(b.written);
  }

  /** @internal */
  async _readFile(id: string, path: string, max?: number, opts: CallOptions = {}): Promise<SandboxFileContent> {
    const q = new URLSearchParams({ path });
    if (max !== undefined) q.set("max", String(max));
    const b = await this.json("GET", SandboxClient.boxPath(id, `/files?${q.toString()}`), undefined, this.#timeoutMs, opts.signal);
    const bytes = new Uint8Array(Buffer.from(str(b.content_b64), "base64"));
    return { bytes, size: typeof b.size === "number" ? b.size : bytes.length, text: () => new TextDecoder().decode(bytes) };
  }

  /** @internal */
  async _extend(id: string, opts: SandboxExtendOptions): Promise<SandboxBoxInfo> {
    const body: Json = opts.ttl !== undefined ? { ttl_seconds: opts.ttl } : {};
    const b = await this.json("POST", SandboxClient.boxPath(id, "/extend"), body, this.#timeoutMs, opts.signal);
    return parseBox(b.box);
  }

  /** @internal */
  async _stop(id: string, opts: CallOptions = {}): Promise<boolean> {
    const b = await this.json("DELETE", SandboxClient.boxPath(id), undefined, this.#timeoutMs, opts.signal);
    return b.deleted === true;
  }

  /** @internal */
  _execBody(cmd: RunCommand, opts: RunOptions): Json {
    const body: Json = Array.isArray(cmd) ? { argv: cmd } : { code: cmd.code, ...(cmd.runtime !== undefined ? { runtime: cmd.runtime } : {}) };
    const e = envWire(opts.env);
    if (e) body.env = e;
    if (opts.stream) body.stream = true;
    const lim = limitsWire(opts.limits);
    if (lim) body.limits = lim;
    return body;
  }

  /** @internal */
  async _runWhole(id: string, cmd: RunCommand, opts: RunOptions): Promise<RunResult> {
    const b = await this.json("POST", SandboxClient.boxPath(id, "/exec"), this._execBody(cmd, opts), runTimeoutMs(opts.limits), opts.signal);
    return sandboxParseRunResult(b.result);
  }

  /** @internal */
  _runStream(id: string, cmd: RunCommand, opts: RunOptions): RunStream {
    return new StreamedRun((signal) => {
      const body = this._execBody(cmd, { ...opts, stream: true });
      return this.open("POST", SandboxClient.boxPath(id, "/exec"), body, runTimeoutMs(opts.limits), signal, true);
    }, opts.signal);
  }
}

/** The error a stream ends with when its reader leaves before the exit. */
const closedEarly = () => new SandboxError("canceled", 0, "The run's stream was closed before its exit, so the run was stopped.");

/**
 * A streamed run: one pump reads the stream from the start and queues the
 * events; the iterator drains the queue; `result` settles at the exit, an
 * error or a close, whether or not anyone iterates.
 */
class StreamedRun implements RunStream {
  readonly result: Promise<RunResult>;
  #resolve!: (r: RunResult) => void;
  #reject!: (e: unknown) => void;
  #settled = false;
  #queue: RunEvent[] = [];
  #ended = false;
  #error: unknown = undefined;
  #wake: (() => void) | undefined;
  #ctl = new AbortController();
  #iterated = false;
  // The caller's signal, listened to until the pump ends, so a signal kept
  // for many runs does not collect one listener per run.
  #signal: AbortSignal | undefined;
  #onAbort = (): void => this.#ctl.abort();

  constructor(start: (signal: AbortSignal) => Promise<Opened>, signal: AbortSignal | undefined) {
    this.result = new Promise<RunResult>((res, rej) => {
      this.#resolve = res;
      this.#reject = rej;
    });
    // A run nobody awaits must not be an unhandled rejection.
    this.result.catch(() => undefined);
    if (signal?.aborted) this.#ctl.abort();
    else if (signal) {
      this.#signal = signal;
      signal.addEventListener("abort", this.#onAbort, { once: true });
    }
    void this.#pump(start);
  }

  #unlisten(): void {
    this.#signal?.removeEventListener("abort", this.#onAbort);
    this.#signal = undefined;
  }

  #settle(r: RunResult | undefined, e?: unknown): void {
    if (this.#settled) return;
    this.#settled = true;
    if (r) this.#resolve(r);
    else this.#reject(e);
  }

  #push(ev: RunEvent | undefined, end = false, err?: unknown): void {
    if (ev) this.#queue.push(ev);
    if (end) {
      this.#ended = true;
      if (err !== undefined) this.#error = err;
    }
    const w = this.#wake;
    this.#wake = undefined;
    w?.();
  }

  async #pump(start: (signal: AbortSignal) => Promise<Opened>): Promise<void> {
    let a: Opened | undefined;
    try {
      a = await start(this.#ctl.signal);
      const dec = new TextDecoder();
      let buf = "";
      let out = "";
      let err = "";
      const handle = (line: string): boolean => {
        let ev: Json;
        try {
          ev = JSON.parse(line) as Json;
        } catch {
          throw new SandboxError("bad_answer", 0, "A line of the run's stream is not JSON.");
        }
        if (!ev || typeof ev !== "object") return false;
        const type = str(ev.type);
        if (type === "stdout" || type === "stderr") {
          if (type === "stdout") out += str(ev.data);
          else err += str(ev.data);
          this.#push({ type, data: str(ev.data) });
        } else if (type === "exit") {
          const r = sandboxParseRunResult(ev.result);
          if (!r.stdout) r.stdout = out;
          if (!r.stderr) r.stderr = err;
          this.#settle(r);
          this.#push({ type: "exit", data: "", result: r }, true);
          return true;
        } else if (type === "error") {
          throw new SandboxError(str(ev.error) || "error", 0, str(ev.message));
        }
        return false;
      };
      try {
        for await (const chunk of a.body) {
          buf += dec.decode(chunk as Buffer, { stream: true });
          let nl: number;
          while ((nl = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, nl).trim();
            buf = buf.slice(nl + 1);
            if (line && handle(line)) return;
          }
        }
      } catch (e) {
        if (e instanceof SandboxError) throw e;
        throw a.fail(new SandboxError("node_unreachable", 0, `The run's stream from Observer's node at ${a.base} broke.`));
      }
      const last = buf.trim();
      if (last && handle(last)) return;
      throw new SandboxError("stream_ended", 0, "The run's stream ended before its exit.");
    } catch (e) {
      const err = this.#closed ? closedEarly() : e;
      this.#settle(undefined, err);
      this.#push(undefined, true, err);
    } finally {
      a?.done();
      this.#unlisten();
    }
  }

  #closed = false;

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#ctl.abort();
    if (!this.#settled) {
      const e = closedEarly();
      this.#settle(undefined, e);
      this.#push(undefined, true, e);
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<RunEvent> {
    if (this.#iterated) throw new TypeError("a streamed run is iterated once");
    this.#iterated = true;
    const next = async (): Promise<IteratorResult<RunEvent>> => {
      for (;;) {
        const ev = this.#queue.shift();
        if (ev) return { value: ev, done: false };
        if (this.#ended) {
          if (this.#error !== undefined && !this.#closed) throw this.#error;
          return { value: undefined, done: true };
        }
        await new Promise<void>((r) => (this.#wake = r));
      }
    };
    return {
      next,
      return: async (): Promise<IteratorResult<RunEvent>> => {
        this.close();
        return { value: undefined, done: true };
      },
    };
  }
}

/** A box: write files, run, read files, extend its life, stop. */
export class SandboxBox {
  /** The box as the node last described it (extend() updates it). */
  info: SandboxBoxInfo;
  readonly #client: SandboxClient;

  /** A handle on a box (use {@link SandboxClient.create} or {@link SandboxClient.box}). */
  constructor(client: SandboxClient, info: SandboxBoxInfo) {
    this.#client = client;
    this.info = info;
  }

  /** The box's id. */
  get id(): string {
    return this.info.id;
  }

  /** Writes files into the box's workspace (text as `content`, bytes as `content_b64`); answers how many were written. */
  writeFiles(files: SandboxFileToWrite[], opts?: CallOptions): Promise<number> {
    return this.#client._writeFiles(this.id, files, opts);
  }

  /**
   * Reads a whole file out of the box. `max` (the node's default when not
   * given: 4 MiB, also its ceiling) bounds it: a larger file is refused
   * with `too_large` (status 413), never cut.
   */
  readFile(path: string, max?: number, opts?: CallOptions): Promise<SandboxFileContent> {
    return this.#client._readFile(this.id, path, max, opts);
  }

  /**
   * Runs a command or code: the whole result, or with `stream: true` its
   * events as they come (see {@link RunStream}). A box gone in the meantime
   * is refused with `not_found` (status 404).
   */
  run(cmd: RunCommand, opts?: RunOptions & { stream?: false }): Promise<RunResult>;
  run(cmd: RunCommand, opts: RunOptions & { stream: true }): RunStream;
  run(cmd: RunCommand, opts: RunOptions = {}): Promise<RunResult> | RunStream {
    if (!opts.stream) return this.#client._runWhole(this.id, cmd, opts);
    return this.#client._runStream(this.id, cmd, opts);
  }

  /**
   * Extends the box's life by `ttl` seconds (the node's default when
   * absent), up to its longest life (`maxExpiresAt`; past it the node
   * refuses with `lifetime_cap`). Answers the new info and updates `info`.
   */
  async extend(opts: SandboxExtendOptions = {}): Promise<SandboxBoxInfo> {
    this.info = await this.#client._extend(this.id, opts);
    return this.info;
  }

  /** Stops and deletes the box; answers whether the node deleted it. */
  stop(opts?: CallOptions): Promise<boolean> {
    return this.#client._stop(this.id, opts);
  }
}

/** The default sandbox client's calls. */
export interface SandboxDefault {
  /** Creates a box (see {@link SandboxClient.create}). */
  create(opts?: SandboxCreateOptions): Promise<SandboxBox>;
  /** Runs one piece of code in a one-shot box (see {@link SandboxClient.runCode}). */
  runCode(code: string, opts?: SandboxRunCodeOptions): Promise<RunResult>;
  /** Where this app stands (see {@link SandboxClient.status}). */
  status(opts?: CallOptions): Promise<Record<string, unknown>>;
  /** A handle on a box created earlier (see {@link SandboxClient.box}). */
  box(id: string): SandboxBox;
  /** A client with other options (node, token, timeout). */
  with(opts: SandboxClientOptions): SandboxClient;
}

/**
 * The default sandbox client: this machine's node and the token from
 * `SUPERBASED_APP_TOKEN` (both read on each call). `sandbox.with({...})`
 * gives a client with other options.
 */
export const sandbox: SandboxDefault = {
  create: (opts: SandboxCreateOptions = {}) => new SandboxClient().create(opts),
  runCode: (code: string, opts: SandboxRunCodeOptions = {}) => new SandboxClient().runCode(code, opts),
  status: (opts: CallOptions = {}) => new SandboxClient().status(opts),
  box: (id: string) => new SandboxClient().box(id),
  with: (opts: SandboxClientOptions) => new SandboxClient(opts),
};
