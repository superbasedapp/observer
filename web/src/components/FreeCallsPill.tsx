import { Pill } from "@/components/primitives";
import { freeCallsLabel, freeCallsSummary, freeCallsTip } from "@/lib/costFree";

// FreeCallsPill labels calls OpenCode Zen's free tier answered through the
// keyless pass-through (lib/costFree). On a row it reads "free" (every turn)
// or "N free"; with summary it reads "N free calls" for the whole window.
// Renders nothing when there were none.
export function FreeCallsPill({
  free,
  turns,
  summary,
}: {
  free: number | undefined | null;
  turns?: number | undefined | null;
  summary?: boolean;
}) {
  const text = summary ? freeCallsSummary(free) : freeCallsLabel(free, turns);
  if (!text) return null;
  return (
    <Pill variant="success" title={freeCallsTip(free)}>
      {text}
    </Pill>
  );
}
