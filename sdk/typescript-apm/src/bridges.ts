// The pino and winston bridges. Each hands the record to the core's pipeline
// (the rules and the caps run there); nothing is queued here. Neither
// package is imported: a pino destination is any object with write(), and a
// winston transport is an object-mode Writable with log(info, callback).
//
// The record's trace and span are those active when the logger writes, so
// use the bridge directly (pino(pinoStream()), pino({}, pinoStream()) or
// pino({}, pino.multistream([...]))), not through a pino transport, which
// runs in a worker thread.

import { Writable } from "node:stream";

import { shared } from "./seam.js";

/** pino's own fields, never extras. */
const PINO_OWN = new Set(["level", "time", "msg", "pid", "hostname", "name", "err", "v"]);
/** winston's own fields, never extras. */
const WINSTON_OWN = new Set(["level", "message", "stack", "timestamp", "label", "splat"]);

/** An error as a serialized object ({type, message, stack}) or an Error. */
function errorOf(v: unknown): unknown {
  if (v instanceof Error) return v;
  if (!v || typeof v !== "object") return undefined;
  const o = v as { type?: unknown; name?: unknown; message?: unknown; stack?: unknown };
  if (typeof o.message !== "string" && typeof o.stack !== "string") return undefined;
  return {
    name: typeof o.type === "string" ? o.type : typeof o.name === "string" ? o.name : "Error",
    message: typeof o.message === "string" ? o.message : "",
    stack: typeof o.stack === "string" ? o.stack : "",
  };
}

function epochMs(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string") {
    const t = Date.parse(v);
    if (Number.isFinite(t)) return t;
  }
  return undefined;
}

/** Options for pinoStream(). */
export interface PinoStreamOptions {
  /** The scope name when the pino logger has no name (default "pino"). */
  name?: string;
  /** The key pino writes the message under (pino's messageKey; default "msg"). */
  messageKey?: string;
  /** The key pino writes the error under (pino's errorKey; default "err"). */
  errorKey?: string;
}

/** What pinoStream() returns: a pino destination. */
export interface PinoDestination {
  /**
   * Always true. pino takes a lone argument for its options unless it looks
   * like a stream, so this is what makes `pino(pinoStream())` work.
   */
  readonly writable: true;
  write(chunk: string | Uint8Array): boolean;
}

/**
 * A pino destination that sends records to superbased:
 *
 * ```ts
 * const log = pino({}, pino.multistream([{ stream: process.stdout }, { stream: pinoStream() }]));
 * ```
 *
 * A multistream goes second, after the options (`{}` for none): pino reads a
 * lone multistream as its options and writes to stdout only. `pinoStream()`
 * on its own works either way (`pino(pinoStream())`).
 *
 * The scope is the logger's `name`, else `options.name`, else "pino". The
 * level is pino's (numbers or labels). The other fields are extras, sent
 * only with logAttributes on. Records are dropped until init() turns logs on.
 */
export function pinoStream(options: PinoStreamOptions = {}): PinoDestination {
  const fallback = options.name ?? "pino";
  const msgKey = options.messageKey ?? "msg";
  const errKey = options.errorKey ?? "err";
  const own = new Set([...PINO_OWN, msgKey, errKey]);
  const decoder = new TextDecoder();
  return {
    writable: true,
    write(chunk: string | Uint8Array): boolean {
      const hub = shared().hub;
      if (!hub || !hub.logsActive()) return true;
      try {
        const text = typeof chunk === "string" ? chunk : decoder.decode(chunk);
        for (const line of text.split("\n")) {
          if (!line.trim()) continue;
          let o: Record<string, unknown>;
          try {
            o = JSON.parse(line) as Record<string, unknown>;
          } catch {
            continue;
          }
          if (!o || typeof o !== "object") continue;
          const [severity, sevText] = hub.level("pino", o.level);
          const err = errorOf(o[errKey]);
          const message = typeof o[msgKey] === "string" ? (o[msgKey] as string) : err && typeof (err as { message?: unknown }).message === "string" ? (err as { message: string }).message : "";
          const extras: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(o)) if (!own.has(k)) extras[k] = v;
          const time = epochMs(o.time);
          hub.emit({
            scope: typeof o.name === "string" && o.name ? o.name : fallback,
            severity,
            severityText: sevText,
            message,
            template: message,
            ...(err !== undefined ? { error: err } : {}),
            extras,
            ...(time !== undefined ? { time } : {}),
          });
        }
      } catch {
        // a bridge must never break the app's logging
      }
      return true;
    },
  };
}

/** Options for winstonTransport(). */
export interface WinstonTransportOptions {
  /** The scope name (default "winston"). */
  name?: string;
  /** winston's transport level filter (records below it are not handed over by winston). */
  level?: string;
}

/** A winston transport: an object-mode Writable with log(info, callback). */
export interface WinstonTransport extends Writable {
  level?: string;
  /** The logger's level table, set when winston pipes into the transport. */
  levels?: Record<string, number>;
  log(info: Record<string | symbol, unknown>, callback: () => void): void;
}

/**
 * A winston transport that sends records to superbased:
 *
 * ```ts
 * const log = winston.createLogger({ transports: [new winston.transports.Console(), winstonTransport()] });
 * ```
 *
 * The level is winston's (npm or syslog levels). An Error logged, or one in
 * the metadata, becomes the record's exception. The other metadata fields
 * are extras, sent only with logAttributes on.
 */
export function winstonTransport(options: WinstonTransportOptions = {}): WinstonTransport {
  const scope = options.name ?? "winston";
  const LEVEL = Symbol.for("level");
  let parent: { level?: unknown } | undefined;
  const t = new Writable({
    objectMode: true,
    write(info: Record<string | symbol, unknown>, _enc, cb) {
      // winston leaves the per-transport level filter to the transport (as
      // winston-transport does): a record less severe than our level is skipped.
      const level = t.level ?? (typeof parent?.level === "string" ? parent.level : undefined);
      const rank = (name: unknown) => (typeof name === "string" ? t.levels?.[name] : undefined);
      const want = rank(level);
      const got = rank(info?.[LEVEL]);
      if (want !== undefined && got !== undefined && got > want) {
        cb();
        return;
      }
      (t as WinstonTransport).log(info, cb);
    },
  }) as WinstonTransport;
  t.on("pipe", (logger: { levels?: Record<string, number>; level?: unknown }) => {
    if (logger && typeof logger === "object") {
      if (logger.levels && typeof logger.levels === "object") t.levels = logger.levels;
      parent = logger;
    }
  });
  if (options.level) t.level = options.level;
  t.log = function log(info: Record<string | symbol, unknown>, callback: () => void): void {
    try {
      const hub = shared().hub;
      if (hub && hub.logsActive() && info && typeof info === "object") {
        const [severity, sevText] = hub.level("winston", info[LEVEL] ?? info.level);
        const message = typeof info.message === "string" ? info.message : info.message === undefined ? "" : String(info.message);
        let err: unknown;
        if (info instanceof Error) err = info;
        else if (typeof info.stack === "string") err = { name: typeof info.name === "string" ? info.name : "Error", message, stack: info.stack };
        const extras: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(info)) {
          if (WINSTON_OWN.has(k)) continue;
          if (err === undefined && v instanceof Error) {
            err = v;
            continue;
          }
          extras[k] = v;
        }
        const time = epochMs(info.timestamp);
        hub.emit({
          scope,
          severity,
          severityText: sevText,
          message,
          template: message,
          ...(err !== undefined ? { error: err } : {}),
          extras,
          ...(time !== undefined ? { time } : {}),
        });
      }
    } catch {
      // a bridge must never break the app's logging
    }
    callback();
  };
  return t;
}
