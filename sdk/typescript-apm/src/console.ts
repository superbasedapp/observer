// The opt-in console capture (logConsole: true, or SUPERBASED_LOG_CONSOLE).
// Each wrapped method calls the original first, unchanged, then offers one
// record to the core's pipeline: scope "console", the method's level, the
// formatted text as the body and the format string as the duplicate key. An
// Error argument becomes the record's exception. The SDK's own lines start
// with its prefix and are dropped by the pipeline's self-loop guard.

import { format } from "node:util";

import { shared } from "./seam.js";

export const CONSOLE_METHODS = ["log", "info", "warn", "error", "debug", "trace"] as const;
type Method = (typeof CONSOLE_METHODS)[number];
type Fn = (...args: unknown[]) => void;

interface Wrapped {
  originals: Partial<Record<Method, Fn>>;
  wrappers: Partial<Record<Method, Fn>>;
}

const KEY = Symbol.for("@superbased/sdk-apm/console");

function slot(): { w: Wrapped | null } {
  const g = globalThis as unknown as Record<symbol, { w: Wrapped | null } | undefined>;
  let s = g[KEY];
  if (!s) {
    s = { w: null };
    g[KEY] = s;
  }
  return s;
}

let inside = false;

function offer(method: Method, args: unknown[]): void {
  const hub = shared().hub;
  if (!hub || inside || !hub.consoleCapture()) return;
  inside = true;
  try {
    const [severity, text] = hub.level("console", method);
    let message = "";
    try {
      message = format(...args);
    } catch {
      message = "";
    }
    const err = args.find((a) => a instanceof Error);
    hub.emit({
      scope: "console",
      severity,
      severityText: text,
      message,
      template: typeof args[0] === "string" ? args[0] : message,
      ...(err !== undefined ? { error: err } : {}),
    });
  } catch {
    // a capture must never break the app's console call
  } finally {
    inside = false;
  }
}

/** Wrap the console methods (once per process). */
export function captureConsole(): void {
  const s = slot();
  if (s.w) return;
  const w: Wrapped = { originals: {}, wrappers: {} };
  const c = console as unknown as Record<Method, Fn>;
  for (const m of CONSOLE_METHODS) {
    const original = c[m];
    if (typeof original !== "function") continue;
    const wrapper: Fn = function (this: unknown, ...args: unknown[]) {
      original.apply(this === undefined ? console : this, args);
      offer(m, args);
    };
    w.originals[m] = original;
    w.wrappers[m] = wrapper;
    c[m] = wrapper;
  }
  s.w = w;
}

/** Put the original methods back (only where the SDK's wrapper is still the installed one). */
export function releaseConsole(): void {
  const s = slot();
  const w = s.w;
  if (!w) return;
  const c = console as unknown as Record<Method, Fn>;
  for (const m of CONSOLE_METHODS) {
    if (w.wrappers[m] && c[m] === w.wrappers[m]) c[m] = w.originals[m]!;
  }
  s.w = null;
}

/** Whether the console is wrapped now (tests). */
export function consoleCaptured(): boolean {
  return slot().w !== null;
}
