import { useEffect, useRef } from "react";
import { browserEnv, LIVE_POLL_MS, startLivePoll } from "@/lib/livePoll";

// useLivePoll calls load every LIVE_POLL_MS while the component is mounted and
// the tab is visible (lib/livePoll). The caller still does its own first read.
// skip, read at each tick, holds the poll back while the person is in the
// middle of something.
export function useLivePoll(load: () => Promise<unknown> | unknown, skip?: () => boolean, everyMs: number = LIVE_POLL_MS) {
  const loadRef = useRef(load);
  loadRef.current = load;
  const skipRef = useRef(skip);
  skipRef.current = skip;
  useEffect(() => startLivePoll(browserEnv(), () => loadRef.current(), everyMs, () => skipRef.current?.() ?? false), [everyMs]);
}
