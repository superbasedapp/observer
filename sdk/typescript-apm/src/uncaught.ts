// Uncaught exceptions: one process.on('uncaughtExceptionMonitor') listener.
//
// Never an 'uncaughtException' or 'unhandledRejection' listener: either
// would suppress Node's default crash. The monitor runs before Node's
// default handling and changes nothing about it (the crash, the exit code
// and the printed trace stay). Since Node 15 an unhandled rejection reaches
// it too, with origin 'unhandledRejection'.
//
// The record is queued, not flushed: the export is asynchronous and a
// crashing process ends first. It is delivered when the process survives
// (another listener handles the error); a record written just before a crash
// may not leave.

import { shared } from "./seam.js";

const KEY = Symbol.for("@superbased/sdk-apm/uncaught");
type Listener = (err: unknown, origin: string) => void;

function slot(): { listener: Listener | null } {
  const g = globalThis as unknown as Record<symbol, { listener: Listener | null } | undefined>;
  let s = g[KEY];
  if (!s) {
    s = { listener: null };
    g[KEY] = s;
  }
  return s;
}

/** Install the listener (once per process, however often init() runs). */
export function hookUncaught(): void {
  const s = slot();
  if (s.listener || typeof process === "undefined" || typeof process.on !== "function") return;
  const listener: Listener = (err, origin) => {
    try {
      shared().hub?.uncaught(err, origin);
    } catch {
      // never interfere with the crash
    }
  };
  process.on("uncaughtExceptionMonitor", listener);
  s.listener = listener;
}

/** Remove the listener. */
export function unhookUncaught(): void {
  const s = slot();
  if (!s.listener) return;
  try {
    process.removeListener("uncaughtExceptionMonitor", s.listener);
  } catch {
    // ignore
  }
  s.listener = null;
}

/** Whether the listener is installed (tests). */
export function uncaughtHooked(): boolean {
  return slot().listener !== null;
}
