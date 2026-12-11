// costFree - the wording for calls OpenCode Zen's free tier answered through
// Observer's keyless pass-through. Observer sees the connection, not the
// stream, so such a call has no token counts and costs nothing: the Cost page
// shows it as a call labelled free at $0 and never adds it to spend.
// Pure: no React, no DOM, so it runs under node --test.

/** freeCalls is the count a row or the window carries (absent, negative or fractional counts as none). */
export function freeCalls(n: number | undefined | null): number {
  return typeof n === "number" && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

/** freeCallsLabel is the short chip text: "free" when every turn of the row was free, else "N free". */
export function freeCallsLabel(free: number | undefined | null, turns: number | undefined | null): string {
  const f = freeCalls(free);
  if (f === 0) return "";
  const t = typeof turns === "number" && Number.isFinite(turns) ? turns : 0;
  return f >= t ? "free" : `${f} free`;
}

/** freeCallsSummary is the window-wide line: "3 free calls". */
export function freeCallsSummary(free: number | undefined | null): string {
  const f = freeCalls(free);
  if (f === 0) return "";
  return `${f} free call${f === 1 ? "" : "s"}`;
}

/** freeCallsTip explains the chip: what a free call is and that it is not spend. */
export function freeCallsTip(free: number | undefined | null): string {
  const f = freeCalls(free);
  if (f === 0) return "";
  return (
    `${f} call${f === 1 ? "" : "s"} OpenCode Zen's free tier answered through Observer's keyless pass-through. ` +
    "Observer sees the connection, not the tokens, so these calls have no token counts. They cost nothing and are not added to spend."
  );
}
