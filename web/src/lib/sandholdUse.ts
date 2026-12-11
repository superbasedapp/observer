// sandholdUse.ts is the pure half of the SandHold card's Use SandHold and Stop
// using SandHold buttons (components/SandholdUse.tsx): the daemon's view
// (the place view's "use", cmd/observer/sandbox_sandhold_use.go), what the
// card says before and after, and the request body. No fetching here.

/** One setting Use SandHold (or its undo) changes. */
export type SandholdUseChange = {
  setting: string;
  label: string;
  from: string;
  to: string;
};

/** Where Use SandHold stands (GET /api/terminal/sandbox/sandhold, "use"). */
export type SandholdUseView = {
  in_use: boolean;
  changes: SandholdUseChange[];
  fingerprint?: string;
  can_undo: boolean;
  undo: SandholdUseChange[];
  undo_fingerprint?: string;
  kept?: string[];
  /** Why each kept setting is left alone (changed again since, or held by the organization). */
  kept_why?: Record<string, string>;
  refused?: string;
  /** What applies once the organization's settings are laid over the file, when that differs. */
  effective?: string;
  note?: string;
};

/** Which list the card is showing for consent. */
export type UseMode = "use" | "undo";

/** What the card shows: the button, the list to agree to, or an outcome. */
export type UsePhase = "idle" | "review" | "working" | "done" | "refused";

/** The card's state. */
export type UseState = { phase: UsePhase; mode: UseMode; message?: string; fix?: string };

/** The list a mode shows, and the fingerprint the click sends. */
export function useList(v: SandholdUseView, mode: UseMode): { changes: SandholdUseChange[]; fingerprint: string } {
  return mode === "use"
    ? { changes: v.changes ?? [], fingerprint: v.fingerprint ?? "" }
    : { changes: v.undo ?? [], fingerprint: v.undo_fingerprint ?? "" };
}

/** useBody is the body of both routes. */
export function useBody(fingerprint: string): string {
  return JSON.stringify({ fingerprint });
}

/**
 * offerUse reports whether the card offers Use SandHold: not in use yet and
 * nothing here forbids it.
 */
export function offerUse(v: SandholdUseView | null | undefined): boolean {
  return !!v && !v.in_use && !v.refused && (v.changes ?? []).length > 0;
}

/**
 * offerUndo reports whether the card offers Stop using SandHold: Use SandHold
 * changed something here that can still be put back. It does not depend on
 * in_use (round 2, S3): a person who changed one setting again since is no
 * longer "in use" but can still put the rest back.
 */
export function offerUndo(v: SandholdUseView | null | undefined): boolean {
  return !!v && v.can_undo && (v.undo ?? []).length > 0;
}

/** keptLines are the settings Stop using SandHold leaves alone, each with why. */
export function keptLines(v: SandholdUseView): string[] {
  return (v.kept ?? []).map((k) => {
    const why = v.kept_why?.[k];
    return why ? `${k} (${why})` : k;
  });
}

/** changeLine is one change as the card lists it. */
export function changeLine(c: SandholdUseChange): string {
  return `${c.label}: ${c.from} to ${c.to}`;
}

/** The heading over each list. */
export const USE_HEADINGS: Record<UseMode, string> = {
  use: "Use SandHold changes these settings on this machine:",
  undo: "Stop using SandHold puts these back:",
};

/** What the card says once a change is made. */
export const USE_DONE: Record<UseMode, string> = {
  use: "SandHold is in use: New Terminal starts on it once this machine is connected to a node.",
  undo: "Sandboxed terminals no longer run on SandHold by default. The connection, if any, is kept.",
};

/** The line under the list: what the change does not do. */
export const USE_FOOTNOTES: Record<UseMode, string> = {
  use: "Making these changes sends nothing off this machine: connecting to a node is the next step, and a run uploads your workspace files only after you agree once. Allowing an agent and a folder stays New Terminal's own step.",
  undo: "Settings you changed again since, and any your organization holds, are left as they are.",
};

/**
 * useRefusal reads a refused call's body (the daemon's {error, fix, code})
 * into the card's words.
 */
export function useRefusal(body: string): { message: string; fix?: string; code?: string } {
  try {
    const b = JSON.parse(body) as { error?: unknown; fix?: unknown; code?: unknown };
    if (b && typeof b.error === "string" && b.error) {
      return {
        message: b.error,
        fix: typeof b.fix === "string" && b.fix ? b.fix : undefined,
        code: typeof b.code === "string" ? b.code : undefined,
      };
    }
  } catch {
    // Not JSON: the text itself.
  }
  return { message: body.trim() || "The change could not be made." };
}
