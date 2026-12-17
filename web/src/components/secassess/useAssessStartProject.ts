import { useCallback, useEffect, useMemo, useState } from "react";
import { assessDefaultProject, assessFolderSkip, type AssessStartCandidate } from "@/lib/secAssess";

// The project a plan dialog opens on, for the three dialogs that pick one (the
// agent kinds, the LLM red team, the box assessment). It is chosen once when
// the dialog opens, from the runs as they were then (a run that appears while
// the dialog is open never moves the picker), and passes over a project whose
// folder is known not to be on this machine: the Code security status lists
// every project the node has seen, and many of the older ones have no folder
// left here, so starting on one reads "This cannot start here" before the
// person has done anything (code security audit 2026-12-14, P1-9).
//
// The folder is learned from the dialog's own plan read, which already says
// whether the project's folder is here (plan.project.on_disk): nothing extra is
// read. While the picker is still on the project it chose for itself and that
// answer says the folder is not here, the project is added to the known set and
// the picker moves to the next best one (assessDefaultProject). The set is
// remembered by the card, so a second open starts on a usable project at once.
// A project the person picked, a held run's and a retest's are never moved.
//
// Two hooks because the plan read sits between them: the first gives the
// project the read is made for, the second reads the answer.

/** useAssessMissingFolders is the folders known not to be on this machine (the card's shared set plus what this dialog learned before the card was told) and the way to add one. */
export function useAssessMissingFolders(shared?: ReadonlySet<string>, onShared?: (hash: string) => void): { missing: ReadonlySet<string>; learn: (hash: string) => void } {
  const [local, setLocal] = useState<ReadonlySet<string>>(() => new Set());
  const missing = useMemo<ReadonlySet<string>>(() => (shared && shared.size > 0 ? new Set([...shared, ...local]) : local), [shared, local]);
  const learn = useCallback(
    (hash: string) => {
      setLocal((prev) => (prev.has(hash) ? prev : new Set(prev).add(hash)));
      onShared?.(hash);
    },
    [onShared],
  );
  return { missing, learn };
}

/** useAssessStartProject is the project the picker starts on: the one the person asked to plan again from when it is usable, else assessDefaultProject over the runs as they were when the dialog opened. */
export function useAssessStartProject<P extends AssessStartCandidate>(
  options: readonly P[],
  runs: readonly { project_root_hash: string; created_at: string }[] | undefined,
  missing: ReadonlySet<string>,
  initial?: string,
): P | undefined {
  const [runsAtOpen] = useState(runs);
  const [initialAtOpen] = useState(initial);
  return useMemo(() => {
    const wanted = initialAtOpen ? options.find((p) => p.project_root_hash === initialAtOpen && !missing.has(p.project_root_hash)) : undefined;
    return wanted ?? assessDefaultProject(options, runsAtOpen, missing);
  }, [options, runsAtOpen, initialAtOpen, missing]);
}

/**
 * useAssessFolderSkip reads the plan's answer for the project the picker chose for itself: when it says the folder is not on
 * this machine and another project is left, the project is learned (so the picker moves on) and `skipping` is true for that
 * render, which the dialog treats as reading so the refusal for a project it is leaving is never shown.
 */
export function useAssessFolderSkip(o: {
  /** The picker is on the project it chose for itself: the person picked none, and no held run or retest fixed it. */
  auto: boolean;
  chosen: string | undefined;
  /** The project the latest plan read answered for. */
  answered: { project_root_hash: string; on_disk: boolean } | undefined;
  options: readonly { project_root_hash: string }[];
  missing: ReadonlySet<string>;
  learn: (hash: string) => void;
}): boolean {
  const { auto, chosen, answered, options, missing, learn } = o;
  const skip = assessFolderSkip({ auto, chosen, answered, missing, options });
  useEffect(() => {
    if (skip !== null) learn(skip);
  }, [skip, learn]);
  return skip !== null;
}
