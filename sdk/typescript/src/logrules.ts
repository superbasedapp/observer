// The log collector's rules (sdk/contract/collector-cases.json; plan
// docs/plans/sdk-on-demand-logs-and-apm-plan-2026-12-14.md section 4).
// Pure: no I/O, no clock of its own (callers pass the time), no OpenTelemetry
// import. collectors.ts walks them in the contract's order: self-loop guard,
// mode and floor, pause, duplicate check, rate cap, shaping, queue.

import { LEVEL_NAMES, SEVERITY_ERROR, type LogMode } from "./collectopts.js";

/** The mark a cut value ends with (the SDK's existing one). */
export const MARK = "…[truncated]";

// --- levels ------------------------------------------------------------------

/** console method -> severity (contract level_mapping, TypeScript rows). */
export const CONSOLE_LEVELS: Readonly<Record<string, number>> = { error: 17, warn: 13, info: 9, log: 9, debug: 5, trace: 1 };

/** pino level label -> severity. */
export const PINO_LEVELS: Readonly<Record<string, number>> = { fatal: 21, error: 17, warn: 13, info: 9, debug: 5, trace: 1 };

/** pino's numeric levels (10 trace .. 60 fatal) -> their labels. */
const PINO_NUMBERS: Readonly<Record<number, string>> = { 10: "trace", 20: "debug", 30: "info", 40: "warn", 50: "error", 60: "fatal" };

/** winston level -> severity: the npm levels, then the syslog ones. */
export const WINSTON_LEVELS: Readonly<Record<string, number>> = {
  error: 17,
  warn: 13,
  info: 9,
  http: 8,
  verbose: 6,
  debug: 5,
  silly: 1,
  emerg: 24,
  alert: 23,
  crit: 21,
  warning: 13,
  notice: 10,
};

/** A pino level (label or number) as [severity, text]. An unknown number reads by its decade. */
export function pinoLevel(level: unknown): [number, string] {
  if (typeof level === "number" && Number.isFinite(level)) {
    const label = PINO_NUMBERS[level];
    if (label) return [PINO_LEVELS[label], label];
    if (level >= 60) return [21, String(level)];
    if (level >= 50) return [17, String(level)];
    if (level >= 40) return [13, String(level)];
    if (level >= 30) return [9, String(level)];
    if (level >= 20) return [5, String(level)];
    return [1, String(level)];
  }
  const t = String(level ?? "").toLowerCase();
  return [PINO_LEVELS[t] ?? levelNumber(t), t];
}

/** A winston level as [severity, text]; an unknown level reads as INFO. */
export function winstonLevel(level: unknown): [number, string] {
  // winston colorizes the level in place; read the plain name.
  // eslint-disable-next-line no-control-regex
  const t = String(level ?? "").replace(/\u001b\[[0-9;]*m/g, "").toLowerCase();
  return [WINSTON_LEVELS[t] ?? levelNumber(t), t];
}

function levelNumber(t: string): number {
  return LEVEL_NAMES[t.toUpperCase()] ?? 9;
}

// --- selection ---------------------------------------------------------------

/** The record's span: a sampled span, an unsampled one, or none. */
export type SpanState = "sampled" | "unsampled" | "none";

/**
 * Whether a record of `severity` is selected under `mode` and `floor`
 * (contract log_modes). Severity 0 (unset) reads as INFO.
 */
export function selected(mode: LogMode, floor: number, severity: number, span: SpanState): boolean {
  if (mode === "off") return false;
  const sev = severity === 0 ? 9 : severity;
  const errFloor = Math.max(SEVERITY_ERROR, floor);
  if (mode === "errors") return sev >= errFloor;
  if (mode === "trace") return (span === "sampled" && sev >= floor) || sev >= errFloor;
  return sev >= floor;
}

// --- self-loop guard ---------------------------------------------------------

/** Messages the SDK writes itself (its warnings and notes). */
export const SELF_PREFIXES = ["@superbased/sdk:", "superbased:"] as const;

/** Whether a record is the SDK's own (dropped and counted `self`): its prefix, or written while the SDK exports. */
export function isSelf(message: string, inExport: boolean): boolean {
  if (inExport) return true;
  for (const p of SELF_PREFIXES) if (message.startsWith(p)) return true;
  return false;
}

// --- rate cap ----------------------------------------------------------------

/** Units one token is worth: the bucket refills `rate` units a millisecond, a token a minute of rate. */
export const UNITS_PER_TOKEN = 60_000;

/** The reserve is a fifth of the burst. */
export const RESERVE_DIVISOR = 5;

/**
 * The tokens kept for ERROR and above (contract rate_cap): a fifth of the
 * burst (2 x rate), rounded down, raised to 1 when the burst has room for it.
 */
export function reserveTokens(rate: number): number {
  const burst = 2 * rate;
  if (burst < 2) return 0;
  return Math.max(1, Math.floor(burst / RESERVE_DIVISOR));
}

/**
 * The token bucket: `rate` records a minute, a burst of twice that. It
 * starts full. Integer units, so no rounding drifts. A record below ERROR
 * never takes it under the reserve ({@link reserveTokens}); ERROR and above
 * may spend it.
 */
export class RateCap {
  private readonly capacity: number;
  private readonly reserve: number;
  private units: number;
  private last: number;

  constructor(
    private readonly rate: number,
    now: number,
  ) {
    this.capacity = 2 * rate * UNITS_PER_TOKEN;
    this.reserve = reserveTokens(rate) * UNITS_PER_TOKEN;
    this.units = this.capacity;
    this.last = now;
  }

  /** Take a token at `now` for a record of `severity`; false when there is none it may take. */
  take(now: number, severity: number = SEVERITY_ERROR): boolean {
    const dt = Math.max(0, now - this.last);
    // Bound the elapsed time so the product stays a safe integer.
    const refill = Math.min(dt, Math.ceil(this.capacity / this.rate)) * this.rate;
    this.units = Math.min(this.capacity, this.units + refill);
    this.last = Math.max(this.last, now);
    const need = severity >= SEVERITY_ERROR ? UNITS_PER_TOKEN : this.reserve + UNITS_PER_TOKEN;
    if (this.units >= need) {
      this.units -= UNITS_PER_TOKEN;
      return true;
    }
    return false;
  }
}

// --- duplicate check ---------------------------------------------------------

export const DEDUP_WINDOW_MS = 60_000;
export const DEDUP_MAX_KEYS = 1024;

/**
 * The duplicate key: the logger, the severity and the template, and the
 * trace id when the record is written while a sampled span is active, so
 * the same line is kept once per trace (ruling L-495, 7). Outside a trace,
 * or in an unsampled one, pass no trace id.
 */
export function dedupKey(scope: string, severity: number, template: string, traceId?: string): string {
  const key = `${scope}\u001f${severity}\u001f${template}`;
  return traceId ? `${key}\u001f${traceId}` : key;
}

/**
 * The duplicate check: a key seen within the last 60 s (from the start of
 * its window) is a duplicate. At most 1024 windows; a new key past that
 * forgets the window that started first (of windows that started in the
 * same millisecond, the one opened first).
 */
export class Dedup {
  // Insertion order is start order: a renewed window is moved to the end.
  private readonly windows = new Map<string, number>();

  constructor(
    private readonly windowMs = DEDUP_WINDOW_MS,
    private readonly maxKeys = DEDUP_MAX_KEYS,
  ) {}

  /** True when `key` at `now` is a duplicate; otherwise its window (re)starts at `now`. */
  duplicate(key: string, now: number): boolean {
    const start = this.windows.get(key);
    if (start !== undefined && now - start < this.windowMs) return true;
    if (start !== undefined) {
      this.windows.delete(key);
    } else if (this.windows.size >= this.maxKeys) {
      const oldest = this.windows.keys().next();
      if (!oldest.done) this.windows.delete(oldest.value);
    }
    this.windows.set(key, now);
    return false;
  }

  get size(): number {
    return this.windows.size;
  }
}

// --- drop counts and the summary ---------------------------------------------

/** Why records were dropped (diagnostics().logsDropped). */
export interface DropCounts {
  rateCap: number;
  duplicate: number;
  queueFull: number;
  paused: number;
  self: number;
}

export function zeroDrops(): DropCounts {
  return { rateCap: 0, duplicate: 0, queueFull: 0, paused: 0, self: 0 };
}

export const SUMMARY_INTERVAL_MS = 60_000;
export const SUMMARY_SCOPE = "superbased";
export const SUMMARY_SEVERITY = 13;
export const SUMMARY_SEVERITY_TEXT = "WARN";

/** One sentence per drop reason, in the summary's order, saying what to do. */
export const SUMMARY_REASONS: ReadonlyArray<{ readonly key: keyof DropCounts; readonly text: (n: number, logRate: number) => string }> = [
  { key: "rateCap", text: (n, r) => `Over the rate cap of ${r} a minute: ${n} (raise SUPERBASED_LOG_RATE to keep more).` },
  { key: "duplicate", text: (n) => `Repeats of a line already sent: ${n} (a line is kept once a minute, or once per trace inside a sampled trace).` },
  { key: "queueFull", text: (n) => `Send queue full: ${n} (the gateway answered too slowly or not at all).` },
  { key: "paused", text: (n) => `Logs paused by the plan's logs cap: ${n} (they resume when the cap resets).` },
];

/**
 * The drop summary's body and attributes, or null when nothing was dropped
 * (`self` is counted in diagnostics only). The body names each reason that
 * dropped something in a sentence.
 */
export function dropSummary(d: DropCounts, logRate: number): { body: string; attributes: Record<string, number>; total: number } | null {
  const total = d.rateCap + d.duplicate + d.queueFull + d.paused;
  if (total === 0) return null;
  const reasons = SUMMARY_REASONS.filter((r) => d[r.key] > 0).map((r) => r.text(d[r.key], logRate));
  return {
    total,
    body: `superbased: ${total} log records dropped in the last 60 s. ${reasons.join(" ")}`,
    attributes: {
      "sbo.logs.dropped.rate_cap": d.rateCap,
      "sbo.logs.dropped.duplicate": d.duplicate,
      "sbo.logs.dropped.queue_full": d.queueFull,
      "sbo.logs.dropped.paused": d.paused,
    },
  };
}

// --- caps --------------------------------------------------------------------

/** `s` cut to `max` code points plus the mark, or `s` when it fits. Astral characters count one. */
export function capCodePoints(s: string, max: number, mark = MARK): string {
  if (s.length <= max) return s; // UTF-16 length is at least the code point count
  let points = 0;
  let i = 0;
  while (i < s.length) {
    if (points === max) return s.slice(0, i) + mark;
    const c = s.charCodeAt(i);
    i += c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00 ? 2 : 1;
    points += 1;
  }
  return s;
}

export const STACK_MAX_LINES = 300;
export const STACK_MAX_CHARS = 16_384;
export const STACK_MARK_TAIL = "\n…[truncated]";

/**
 * A V8 stack cut to 300 lines, then 16384 code points, keeping the head (V8
 * prints the innermost frame first), with the mark after. A stack within
 * both bounds is unchanged.
 */
export function capStack(stack: string): string {
  let cut = false;
  let s = stack;
  const lines = s.split("\n");
  if (lines.length > STACK_MAX_LINES) {
    s = lines.slice(0, STACK_MAX_LINES).join("\n");
    cut = true;
  }
  const capped = capCodePoints(s, STACK_MAX_CHARS, "");
  if (capped !== s) {
    s = capped;
    cut = true;
  }
  return cut ? s + STACK_MARK_TAIL : stack;
}

// --- exceptions --------------------------------------------------------------

/** An exception as the record carries it (before shaping). */
export interface ExceptionFacts {
  /** The error's name, else its constructor's name; absent for a thrown value that is not an Error. */
  type?: string;
  message: string;
  /** V8's own rendering (error.stack), unedited. */
  stacktrace?: string;
}

function isErrorLike(v: unknown): v is { name?: unknown; message?: unknown; stack?: unknown; constructor?: unknown } {
  if (v instanceof Error) return true;
  if (!v || typeof v !== "object") return false;
  const o = v as { message?: unknown; stack?: unknown };
  return typeof o.message === "string" && typeof o.stack === "string";
}

function safeString(v: unknown): string {
  try {
    return String(v);
  } catch {
    return "";
  }
}

/** The exception attributes of a thrown value (contract exceptions, the TypeScript rule). Never throws. */
export function exceptionFacts(err: unknown): ExceptionFacts {
  try {
    if (!isErrorLike(err)) return { message: safeString(err) };
    const name = typeof err.name === "string" && err.name ? err.name : "";
    const ctor = typeof err.constructor === "function" && typeof (err.constructor as { name?: unknown }).name === "string" ? (err.constructor as { name: string }).name : "";
    const type = name || ctor || undefined;
    const out: ExceptionFacts = { message: typeof err.message === "string" ? err.message : safeString(err.message) };
    if (type) out.type = type;
    if (typeof err.stack === "string" && err.stack) out.stacktrace = err.stack;
    return out;
  } catch {
    return { message: "" };
  }
}

/** A frame line as V8 prints it ("    at fn (file:1:2)", "    at file:1:2"). */
const FRAME_LINE = /^\s+at \S/;
/** How far down the head line is looked for: the stack cap's own line count. */
const HEAD_MAX_LINES = 300;

/**
 * error.stack with every message taken out (contract content, capture_content
 * off): the type, then the frame lines that directly follow the head line
 * ("Name: message", over as many lines as the message has). The head is found
 * from the message the record knows: the whole message, or a part of it before
 * ": " or after " " (pino joins a cause's message as "outer: inner", winston a
 * logged text as "text message"). Nothing that is not provably a frame leaves:
 * a cause's part (pino's "caused by:") ends the frames, and a head the rule
 * cannot find gives the type alone, frames included in what is dropped.
 */
export function stackWithoutMessages(stack: string, type: string | undefined, message: string): string {
  const lines = stack.replace(/\r\n?/g, "\n").split("\n");
  const head = headLines(lines, message.replace(/\r\n?/g, "\n"));
  const kept: string[] = type ? [type] : [];
  if (head > 0) for (let i = head; i < lines.length && FRAME_LINE.test(lines[i]); i++) kept.push(lines[i]);
  return kept.join("\n");
}

/** The number of lines the head takes: the last place, before a frame line or the end, where the text so far is the head of this message; 0 when there is none. */
function headLines(lines: readonly string[], message: string): number {
  let found = 0;
  let head = "";
  const last = Math.min(lines.length, HEAD_MAX_LINES);
  for (let k = 1; k <= last; k++) {
    head = k === 1 ? lines[0] : head + "\n" + lines[k - 1];
    if (k < lines.length && !FRAME_LINE.test(lines[k])) continue;
    if (isHead(head, lines[0], message)) found = k;
  }
  return found;
}

function isHead(head: string, first: string, message: string): boolean {
  if (message === "") return !head.includes("\n") && !head.includes(": "); // "Name" alone
  if (head === message) return true;
  for (let i = first.indexOf(": "); i >= 0; i = first.indexOf(": ", i + 1)) {
    const said = head.slice(i + 2);
    if (said === message || message.startsWith(said + ": ") || message.endsWith(" " + said)) return true;
  }
  return false;
}

// --- shaping -----------------------------------------------------------------

/** The attributes a record may carry without log_attributes (the current and the older code spellings). */
export const ALLOWED_ATTRIBUTES: readonly string[] = [
  "exception.type",
  "exception.message",
  "exception.stacktrace",
  "code.function.name",
  "code.file.path",
  "code.line.number",
  "code.function",
  "code.filepath",
  "code.lineno",
  "code.namespace",
];
const ALLOWED = new Set(ALLOWED_ATTRIBUTES);

export const EXTRAS_MAX_KEYS = 32;
export const EXTRAS_MAX_KEY_CHARS = 128;
export const EXTRAS_MAX_VALUE_CHARS = 512;

/** What shaping needs from the settings. */
export interface ShapePolicy {
  captureContent: boolean;
  bodyMaxChars: number;
  logAttributes: boolean;
  mask?: (value: unknown, key: string) => unknown;
  /** Called when the mask throws (the value is dropped, the record kept). */
  onMaskError?: (key: string, err: unknown) => void;
}

/** A record before shaping. */
export interface RawContent {
  body?: string;
  exception?: ExceptionFacts;
  /** Code location attributes (allowed, never masked: they are not content). */
  code?: Record<string, string | number>;
  extras?: Record<string, unknown>;
}

/** What leaves: the body (absent when dropped) and the attributes. */
export interface ShapedContent {
  body?: string;
  attributes: Record<string, string | number | boolean>;
}

function stringify(v: unknown): string {
  if (typeof v === "string") return v;
  if (v === null || v === undefined || typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
  try {
    const s = JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? String(x) : x));
    return s === undefined ? safeString(v) : s;
  } catch {
    return safeString(v);
  }
}

/**
 * Apply capture_content, mask, the caps and the attribute rules (contract
 * content). capture_content off drops the body, exception.message and every
 * extra, and sends the stack without its messages (stackWithoutMessages).
 * mask runs after capture_content and before the caps; null or undefined drops
 * the value; a throw drops it and calls onMaskError.
 */
export function shapeContent(raw: RawContent, p: ShapePolicy): ShapedContent {
  const masked = (key: string, value: unknown): unknown => {
    if (!p.mask) return value;
    try {
      return p.mask(value, key);
    } catch (err) {
      p.onMaskError?.(key, err);
      return undefined;
    }
  };
  const text = (key: string, value: string | undefined, cap: (s: string) => string): string | undefined => {
    if (value === undefined) return undefined;
    const m = masked(key, value);
    if (m === null || m === undefined) return undefined;
    return cap(typeof m === "string" ? m : stringify(m));
  };
  const capBody = (s: string) => capCodePoints(s, p.bodyMaxChars);
  const out: ShapedContent = { attributes: {} };

  // extras first, so the SDK's own attributes win over a same-named extra;
  // extras are content: with capture_content off none leaves, even with
  // log_attributes on (ruling L-494)
  if (p.captureContent && p.logAttributes && raw.extras) {
    const keys = Object.keys(raw.extras)
      .filter((k) => k.length > 0 && [...k].length <= EXTRAS_MAX_KEY_CHARS && !ALLOWED.has(k) && !k.startsWith("sbo.logs.dropped."))
      .sort()
      .slice(0, EXTRAS_MAX_KEYS);
    for (const k of keys) {
      const v = raw.extras[k];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
      const m = masked(k, v);
      if (m === null || m === undefined) continue;
      out.attributes[k] = capCodePoints(stringify(m), EXTRAS_MAX_VALUE_CHARS);
    }
  }

  const body = p.captureContent ? text("log.body", raw.body, capBody) : undefined;
  if (body !== undefined) out.body = body;
  const ex = raw.exception;
  if (ex) {
    if (ex.type) out.attributes["exception.type"] = ex.type;
    const msg = p.captureContent ? text("exception.message", ex.message, capBody) : undefined;
    if (msg !== undefined) out.attributes["exception.message"] = msg;
    // content off: the stack without its messages, then mask, then the cap
    const stack = ex.stacktrace !== undefined && !p.captureContent ? stackWithoutMessages(ex.stacktrace, ex.type, ex.message) : ex.stacktrace;
    const st = text("exception.stacktrace", stack, capStack);
    if (st !== undefined) out.attributes["exception.stacktrace"] = st;
  }
  if (raw.code) {
    for (const [k, v] of Object.entries(raw.code)) if (ALLOWED.has(k) && !k.startsWith("exception.")) out.attributes[k] = v;
  }
  return out;
}

// --- export refusals ---------------------------------------------------------

export const LOGS_QUOTA_CODE = "planea_logs_quota_exceeded";
export const DEFAULT_PAUSE_MS = 3_600_000;

/** What an export's answer means for its collector. */
export type RefusalKind = "refused" | "paused" | "other";

/**
 * Read a logs or metrics export's refusal (contract export_refusals): a 403
 * refuses the signal for the life of the process; a 429 with the logs quota
 * code pauses logs for Retry-After seconds, else until quota.resets_at, else
 * one hour. Anything else is "other" (counted as a failed export). A 403 or
 * 429 that is a plan refusal is for the caller to check first.
 */
export function classifyRefusal(signal: "logs" | "metrics", status: number, body: unknown, retryAfter: string | undefined, now: number): { kind: RefusalKind; pauseMs: number } {
  if (status === 403) return { kind: "refused", pauseMs: 0 };
  if (status === 429 && signal === "logs") {
    const o = bodyObject(body);
    if (o && o.error === LOGS_QUOTA_CODE) return { kind: "paused", pauseMs: pauseFor(o, retryAfter, now) };
  }
  return { kind: "other", pauseMs: 0 };
}

function bodyObject(body: unknown): Record<string, unknown> | null {
  let b = body;
  if (b instanceof Uint8Array) b = new TextDecoder().decode(b);
  if (typeof b === "string") {
    try {
      b = JSON.parse(b);
    } catch {
      return null;
    }
  }
  return b && typeof b === "object" && !Array.isArray(b) ? (b as Record<string, unknown>) : null;
}

function pauseFor(o: Record<string, unknown>, retryAfter: string | undefined, now: number): number {
  const ra = (retryAfter ?? "").trim();
  if (/^[0-9]+$/.test(ra)) {
    const s = Number(ra);
    if (Number.isSafeInteger(s) && s > 0) return s * 1000;
  }
  const q = o.quota;
  if (q && typeof q === "object" && typeof (q as { resets_at?: unknown }).resets_at === "string") {
    const at = Date.parse((q as { resets_at: string }).resets_at);
    if (Number.isFinite(at) && at > now) return at - now;
  }
  return DEFAULT_PAUSE_MS;
}
