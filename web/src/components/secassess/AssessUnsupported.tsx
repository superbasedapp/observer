import { useContext } from "react";
import { Button } from "@/components/primitives";
import { unsupportedNext } from "@/lib/secAssessModel";
import { RUN_AGAIN_BUTTON } from "@/lib/secAssessRunAgain";
import { AssessReplayContext } from "./AssessReplay";
import { AssessRetestContext } from "./AssessRetestLabel";
import { SubHeading } from "./modelParts";

// AssessUnsupportedNext is the line a finding Observer marked "Not supported"
// carries in its open row (the log holds the attack request the finding cites,
// and its answer does not meet the condition the finding itself states). The
// finding is kept, with the answers it cites; what is left is for the reader to
// act on, so the line says which way on this run offers (run the test again, the
// Replay block below, Retest findings above) and, for a run Observer made
// itself, carries the one button. It never words the finding as clean or as
// closed, and it never leaves the state as a bare label.

/** AssessUnsupportedNext is the way on from a finding that is not supported by the log. */
export function AssessUnsupportedNext() {
  const replay = useContext(AssessReplayContext);
  const retest = useContext(AssessRetestContext);
  const next = unsupportedNext({
    observerMade: replay.maker === "observer",
    runAgain: !!replay.onRunAgain,
    replay: replay.enabled && replay.runId !== "",
    retest: retest.retestOffered === true,
  });
  return (
    <div className="space-y-1" data-testid="assess-finding-unsupported-next">
      <SubHeading>Next step</SubHeading>
      <p className="m-0 text-[11.5px] text-fg-2">{next.text}</p>
      {next.action === "run_again" && replay.onRunAgain && (
        <Button size="sm" variant="secondary" onClick={replay.onRunAgain} data-testid="assess-finding-run-again">
          {RUN_AGAIN_BUTTON}
        </Button>
      )}
    </div>
  );
}
