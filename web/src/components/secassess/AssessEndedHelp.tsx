import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { type AssessRun } from "@/lib/secAssess";
import { ENDED_RUNS_HREF, endedHelp, endedSessionHref } from "@/lib/secAssessEnded";
import { toolMeta } from "@/lib/tools";
import { AssessReasonFix, FixLink, type FixButtons } from "./AssessReasonFix";

// AssessEndedHelp is what an agent run that ended without writing anything
// shows under its sentence (operator rule 2026-12-15: no dead ends). It used to
// say "Open the run's terminal session to see why" with only Delete evidence
// beside it, which sent people to a screen that shows nothing: a terminal keeps
// no screen once it has closed. The words come from the run's own facts (how it
// ended, how long it ran, whether Observer recorded a session from it:
// lib/secAssessEnded.ts) and the row carries the two ways on: "Start again",
// which opens the same assessment's plan for the same project, and, where the
// agent most likely stopped at its first-start screens, a button that opens a
// terminal for that tool. A session that was recorded is linked; the terminal
// run history is linked where it holds the exit code, the one fact kept for a
// terminal that has closed.

/** endedButtons is the buttons an ended run's row can press: Start again where the card supplies it, and a terminal for the run's tool where a terminal can be opened from here. A button that cannot be done is not supplied, so it is not drawn. */
export function endedButtons(o: { run: AssessRun; toolLabel: string; onStartAgain?: (r: AssessRun) => void; openTerminal?: (tool: string) => void }): FixButtons {
  const { run, toolLabel, onStartAgain, openTerminal } = o;
  return {
    ...(onStartAgain ? { start_again: { run: () => onStartAgain(run) } } : {}),
    ...(openTerminal ? { new_terminal: { run: () => openTerminal(run.tool), label: `Open ${toolLabel}` } } : {}),
  };
}

/** AssessEndedHelp renders the help for one ended agent run. onStartAgain absent: no Start again button. */
export function AssessEndedHelp({ run, onStartAgain }: { run: AssessRun; onStartAgain?: (r: AssessRun) => void }) {
  const dock = useOptionalLaunchDock();
  const label = toolMeta(run.tool).label;
  const help = endedHelp({
    endWhy: run.end_why,
    startedAt: run.started_at,
    endedAt: run.ended_at,
    sessionId: run.session_id,
    sessionChecked: run.session_checked,
    toolLabel: label,
  });
  const buttons = endedButtons({ run, toolLabel: label, onStartAgain, openTerminal: dock ? dock.openNewTerminalFor : undefined });
  // The run history holds the exit code of a terminal that has closed; a run that was stopped or closed at its time limit has no question for it.
  const showHistory = run.end_why !== "stopped" && run.end_why !== "time_box";
  return (
    <div className="space-y-1" data-testid="assess-run-ended" data-fix={help.fix}>
      {help.lines.map((l) => (
        <p key={l} className="m-0 break-words text-[11.5px] text-fg-2">
          {l}
        </p>
      ))}
      {(help.sessionId || showHistory) && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px]">
          {help.sessionId && <FixLink href={endedSessionHref(help.sessionId)} label="Open the recorded session" testId="assess-run-ended-session" />}
          {showHistory && <FixLink href={ENDED_RUNS_HREF} label="Open the terminal run history (it shows the exit code)" testId="assess-run-ended-history" />}
        </div>
      )}
      <AssessReasonFix fix={help.fix} buttons={buttons} compact />
    </div>
  );
}
