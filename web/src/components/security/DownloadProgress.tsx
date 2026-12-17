import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/primitives";
import { securityPost } from "@/lib/codeSecurityExceptions";
import { cancelBody, downloadLine, downloadPercent, downloadRunning, KEPT_ONE, type DownloadProgress } from "@/lib/downloadProgress";

// DownloadProgress: one Code security download's line (how many megabytes
// arrived of how many), a bar while it runs, and its Cancel button. Cancel
// re-reads the download's own route for the confirm token its GET mints and
// POSTs {"cancel": true} there (the route that started it, so guard rule
// R-165 covers the cancel as it covers the accept). A cancelled or failed
// download says so and never reads as installed.
//
// Working surface: calm register, zero delight elements.

/**
 * useDownloadWatch keeps a download fresh while it runs: it reads `route`
 * every second, takes the download out of the answer with `pick`, and calls
 * `onEnded` once when it stops running. A newer answer from the caller
 * (another job, or the same job in another state) replaces what it read.
 */
export function useDownloadWatch<T>(
  route: string,
  pick: (body: T) => DownloadProgress | undefined,
  initial: DownloadProgress | undefined,
  onEnded?: () => void,
): DownloadProgress | undefined {
  const [polled, setPolled] = useState<{ key: string; p: DownloadProgress | undefined } | null>(null);
  const key = `${initial?.started_at ?? ""}|${initial?.state ?? ""}`;
  const p = polled && polled.key === key ? polled.p : initial;
  const running = downloadRunning(p);
  const pickRef = useRef(pick);
  const endRef = useRef(onEnded);
  useEffect(() => {
    pickRef.current = pick;
    endRef.current = onEnded;
  });
  useEffect(() => {
    if (!running) return;
    let stop = false;
    const tick = async () => {
      try {
        const res = await fetch(route);
        if (!res.ok || stop) return;
        const next = pickRef.current((await res.json()) as T);
        if (stop) return;
        setPolled({ key, p: next });
        if (!downloadRunning(next)) endRef.current?.();
      } catch {
        // The next tick reads again.
      }
    };
    const id = setInterval(() => void tick(), 1000);
    return () => {
      stop = true;
      clearInterval(id);
    };
  }, [running, route, key]);
  return p;
}

/** DownloadProgressLine renders one download. Nothing renders for no
 *  download, for one that finished (the caller's own line says installed),
 *  or for a failed one when `showFailed` is false (the caller shows that). */
export function DownloadProgressLine({
  progress,
  name,
  route,
  cancelExtra,
  kept = KEPT_ONE,
  showFailed = true,
  onCancelled,
  testid,
}: {
  progress: DownloadProgress | null | undefined;
  /** What downloads, in a sentence ("Opengrep", "the OSV databases"). */
  name: string;
  /** The route that started it; the cancel POSTs there. */
  route: string;
  /** Names the download when the route has several ({engine} or {os}). */
  cancelExtra?: Record<string, unknown>;
  /** What a stopped download kept (lib/downloadProgress KEPT_ONE or KEPT_SET). */
  kept?: string;
  showFailed?: boolean;
  onCancelled?: () => void;
  testid?: string;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  if (!progress || progress.state === "done" || (progress.state === "failed" && !showFailed)) return null;
  const running = downloadRunning(progress);
  const pct = running ? downloadPercent(progress) : null;
  async function cancel() {
    setBusy(true);
    setErr(null);
    try {
      const res = await fetch(route);
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const got = (await res.json()) as { confirm_token?: string };
      await securityPost(route, got.confirm_token ?? "", cancelBody(cancelExtra));
      onCancelled?.();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-1" data-testid={testid ?? `download-${progress.id}`} data-state={progress.state}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={progress.state === "failed" ? "text-danger" : running ? "text-fg-2" : "text-warn"} role={running ? "status" : undefined}>
          {downloadLine(progress, name, kept)}
        </span>
        {running ? (
          <Button size="sm" variant="secondary" onClick={() => void cancel()} disabled={busy} loading={busy} data-testid={`${testid ?? `download-${progress.id}`}-cancel`}>
            Cancel
          </Button>
        ) : null}
      </div>
      {pct != null ? (
        <div className="h-1.5 w-full max-w-[24rem] overflow-hidden rounded bg-line-1" aria-hidden="true">
          <div className="h-full bg-accent" style={{ width: `${pct}%` }} />
        </div>
      ) : null}
      {err ? <p className="m-0 text-danger">{`The cancel did not go through: ${err}`}</p> : null}
    </div>
  );
}
