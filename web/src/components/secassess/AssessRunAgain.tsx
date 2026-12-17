import { Button } from "@/components/primitives";
import type { AssessRun } from "@/lib/secAssess";
import { RUN_AGAIN_BUTTON, RUN_AGAIN_WORDS } from "@/lib/secAssessRunAgain";

// AssessRunAgain stands where an agent's run offers "Retest findings": a run
// Observer made itself sent its own requests, so there is no stored claim to
// replay. One button opens the plan of the same kind with the file, the address
// and the record ids of this run filled in; nothing starts until the person
// confirms the plan.
export function AssessRunAgain({ run, onRunAgain }: { run: AssessRun; onRunAgain: (run: AssessRun) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-2 border border-line-2 bg-bg-2 px-3 py-2" data-testid="assess-run-again">
      <p className="m-0 min-w-0 flex-1 basis-64 text-[11.5px] text-fg-2">{RUN_AGAIN_WORDS}</p>
      <Button size="sm" variant="secondary" onClick={() => onRunAgain(run)} data-testid="assess-run-again-button">
        {RUN_AGAIN_BUTTON}
      </Button>
    </div>
  );
}
