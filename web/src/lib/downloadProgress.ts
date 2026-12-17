// downloadProgress is the pure half of a Code security download's progress
// line (the scan engines and the vulnerability databases the Scanners tab
// starts): how many megabytes arrived of how many, and what a cancelled or
// failed download left behind. The daemon reports each download as a
// `download` object (internal/dlprogress.Progress) on the route that started
// it; a POST of {"cancel": true} to that same route stops it (the route's
// own confirm token, like the accept). Sizes are decimal MB, as on the
// "Set up scanning (N MB)" button. A cancelled or failed download never
// reads as installed. Copy rule: no em dashes.

/** One download as the daemon reports it (dlprogress.Progress). */
export type DownloadProgress = {
  id: string;
  state: "running" | "done" | "failed" | "cancelled";
  done_bytes: number;
  /** What the download comes to; absent when not known. */
  total_bytes?: number;
  /** The total is an estimate (a set of files whose sizes arrive one by one). */
  approx?: boolean;
  /** What downloads now, for a set (an ecosystem's database). */
  item?: string;
  error?: string;
  started_at: string;
  ended_at?: string;
};

/** downloadRunning reports a download in progress. */
export function downloadRunning(p: DownloadProgress | null | undefined): boolean {
  return p?.state === "running";
}

/** downloadMB is a byte count in decimal MB: whole above 10 MB, one decimal
 *  below ("0.4", "8.1", "41"). */
export function downloadMB(n: number | null | undefined): string {
  const v = Math.max(0, n ?? 0) / 1_000_000;
  if (v >= 10) return String(Math.round(v));
  return String(Math.round(v * 10) / 10);
}

/** downloadAmount is how far a download is: "41 of 162 MB", "41 of about
 *  300 MB", or "41 MB so far" when the size is not known. */
export function downloadAmount(p: DownloadProgress): string {
  const done = downloadMB(p.done_bytes);
  if (p.total_bytes && p.total_bytes > 0) return `${done} of ${p.approx ? "about " : ""}${downloadMB(p.total_bytes)} MB`;
  return `${done} MB so far`;
}

/** downloadPercent is the bar's fill (0 to 100), or null when the size is
 *  not known. */
export function downloadPercent(p: DownloadProgress): number | null {
  if (!p.total_bytes || p.total_bytes <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((p.done_bytes / p.total_bytes) * 100)));
}

/** What a stopped (cancelled or failed) download of one file kept. */
export const KEPT_ONE = "Nothing from it was installed; what was installed before is unchanged.";

/** What a stopped download of a set of databases kept: each one is swapped
 *  in whole only after its checks. */
export const KEPT_SET = "A database that finished before it stopped is installed; every other one keeps what it had.";

/** downloadLine is the one line for a download of `name` ("Opengrep",
 *  "the OSV databases"); `kept` says what a stopped download kept. */
export function downloadLine(p: DownloadProgress, name: string, kept: string = KEPT_ONE): string {
  switch (p.state) {
    case "running": {
      const now = p.item ? ` (now ${p.item})` : "";
      return `Downloading ${name}: ${downloadAmount(p)}${now}.`;
    }
    case "cancelled":
      return `The download of ${name} was cancelled after ${downloadMB(p.done_bytes)} MB. ${kept}`;
    case "failed":
      return `The download of ${name} failed: ${p.error || "no reason was given"}. ${kept}`;
    default:
      return `${name.charAt(0).toUpperCase()}${name.slice(1)} downloaded (${downloadMB(p.done_bytes)} MB) and passed its checks.`;
  }
}

/** cancelBody is the POST body that stops a download on its route (`extra`
 *  names which one when the route has several: {engine} or {os}). */
export function cancelBody(extra?: Record<string, unknown>): Record<string, unknown> {
  return { ...(extra ?? {}), cancel: true };
}
