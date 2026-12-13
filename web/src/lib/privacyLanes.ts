// privacyLanes.ts - the Privacy page's network-calls table (F7): the same
// lanes, in the same order, that `observer privacy` prints under "Every
// network lane", read from GET /api/privacy/lanes. The daemon gives the
// reading order (lanes on by default first); this file keeps it. Pure (no
// fetch, no React): node --test imports it.

export const PRIVACY_LANES_PATH = "/api/privacy/lanes";

/** One network lane as the daemon describes it. `default` is one of "on",
 *  "your tool's traffic", "after you accept", "when you ask" or "off". */
export type PrivacyLane = {
  id: string;
  name: string;
  sends: string;
  to: string;
  when: string;
  default: string;
  turn_off: string;
};

export type PrivacyLanesResponse = { lanes: PrivacyLane[] };

const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** lanesFrom returns the lanes in the daemon's order, or null when the answer
 *  is not a lane list (an older daemon answers 404 or the dashboard's own
 *  page, which reads as no answer). */
export function lanesFrom(body: unknown): PrivacyLane[] | null {
  const raw = (body as { lanes?: unknown } | null | undefined)?.lanes;
  if (!Array.isArray(raw)) return null;
  const out: PrivacyLane[] = [];
  for (const r of raw) {
    if (r == null || typeof r !== "object") continue;
    const o = r as Record<string, unknown>;
    const name = str(o.name);
    if (!name) continue;
    out.push({
      id: str(o.id) || name,
      name,
      sends: str(o.sends),
      to: str(o.to),
      when: str(o.when),
      default: str(o.default),
      turn_off: str(o.turn_off),
    });
  }
  return out;
}

const DEFAULT_WORDS: Record<string, string> = {
  on: "On by default",
  "your tool's traffic": "Your tool's own traffic",
  "after you accept": "After you accept",
  "when you ask": "When you ask",
  off: "Off",
};

/** laneDefaultLabel is the plain words for a lane's default. */
export function laneDefaultLabel(d: string): string {
  const w = DEFAULT_WORDS[d];
  if (w) return w;
  const t = d.trim();
  return t ? t[0]!.toUpperCase() + t.slice(1) : "-";
}

/** laneDefaultTone colours the default: a lane on by default stands out. */
export function laneDefaultTone(d: string): "warn" | "info" | "neutral" {
  if (d === "on") return "warn";
  if (d === "your tool's traffic") return "info";
  return "neutral";
}

/** defaultOnCount counts the lanes that run without anyone asking. */
export function defaultOnCount(lanes: PrivacyLane[]): number {
  return lanes.filter((l) => l.default === "on").length;
}
