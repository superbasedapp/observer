import { useApi } from "@/lib/useApi";
import { EVAL_SCORERS_PATH } from "@/lib/cliTwins";

// EvalScorersNote - the AI Apps evals page's list of built-in scorer names:
// the web twin of `observer eval scorers` / `observer obs eval scorers`
// (T18.3). Renders nothing when the route is not served or the list is empty.

export function EvalScorersNote() {
  const scorers = useApi<{ scorers: string[] }>(EVAL_SCORERS_PATH);
  const names = scorers.data?.scorers ?? [];
  if (names.length === 0) return null;
  return (
    <p className="text-[11px] text-fg-3">
      Built-in scorers: <span className="font-mono text-fg-2">{names.join(", ")}</span>
    </p>
  );
}
