import { importFixShown, type ImportResult } from "@/lib/secAssessImportAsk";
import { AssessReasonFix, type FixButtons } from "./AssessReasonFix";

// AssessImportResult is what "Import this run's findings" says once it has been
// pressed in the close block of a finding in the model window (operator rule
// 2026-12-15: no dead ends). Every outcome that did not import is a sentence
// beside the row of the table of fixes that moves it on, so a press never looks
// dead: with the SARIF import off it says so and offers "Turn on SARIF import";
// with a model that has to be checked first it offers "Check the model again".
// An import that ran to its end says how many findings it took, and when the
// finding on screen is still not tracked it says why. The words and the row are
// chosen by lib/secAssessImportAsk.ts; this draws them.

/** AssessImportResult draws one result. stillNotTracked: the finding on screen is still not in findings after the import. */
export function AssessImportResult({ result, stillNotTracked, buttons }: { result: ImportResult; stillNotTracked: boolean; buttons: FixButtons }) {
  const fix = importFixShown(result, stillNotTracked);
  return (
    <>
      <p
        role={result.done ? "status" : "alert"}
        className="m-0 break-words text-[11.5px] text-fg-2"
        data-testid="assess-close-import"
        data-outcome={result.outcome}
        data-done={result.done ? "true" : "false"}
      >
        {result.words}
      </p>
      {fix && <AssessReasonFix fix={fix} buttons={buttons} />}
    </>
  );
}
