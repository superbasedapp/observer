// secAssessImportAsk: what the button "Import this run's findings" shows after
// it was pressed in the close block of a finding in the model window (operator
// rule 2026-12-15: no dead ends). The import route answers 200 for every
// outcome it can reach, and puts the outcome on the run it answers with
// (run.import: imported, no_findings, failed or unavailable, and a reason), so a
// press that read only the status looked dead whenever the import had not
// happened: with the SARIF import off nothing at all showed. The functions below
// read the answer, or the refusal, into one result: whether the import ran to
// its end (so the section reads the run again), the sentence that says what
// happened (the same words the run list uses), and the row of the table of fixes
// (lib/secAssessFixes.ts, ui_import_<outcome or reason>) whose button moves it
// on. One test case per outcome and per reason (secAssessImportAsk.test.ts).
//
// Pure: no React, no fetch.

import { ASSESS_IMPORT_REASONS, assessImportConflict, assessImportLine, assessRefusalCode, type AssessImport } from "./secAssess.ts";
import { fixRowOf } from "./secAssessFixes.ts";

/** One press's result. */
export type ImportResult = {
  /** The import ran to its end: the section reads the run again. */
  done: boolean;
  /** imported, no_findings, failed, unavailable, refused (the route said no) or no_answer (it did not say). */
  outcome: string;
  /** The sentence that says what happened. */
  words: string;
  /** The row of the table of fixes to show with it ("" for none). */
  fix: string;
};

/** The sentence for an answer that carried no import record. */
export const IMPORT_NO_ANSWER_WORDS = "Observer did not say whether the import ran.";

/** The sentence for the import after the person turned the SARIF import on in this window and Observer still reads it as off. */
export const IMPORT_NEEDS_RESTART_WORDS = "SARIF import was turned on, but the running Observer has not picked it up yet.";

/** The sentence for a request that could not be made at all. */
export const IMPORT_REQUEST_FAILED_WORDS = "The import could not be asked for.";

/** fixFor is the row of an outcome's reason, or the row of the outcome when the reason has none. */
function fixFor(reason: string | undefined, fallback: string): string {
  const key = `ui_import_${reason ?? ""}`;
  return reason && fixRowOf(key) ? key : fallback;
}

/** importAnswerOf reads the route's answer (the run, with its import record) into one result. afterTurnOn: the person turned the import on in this window just before, so an answer that still says it is off reads as needing a restart. */
export function importAnswerOf(answer: unknown, o: { afterTurnOn?: boolean } = {}): ImportResult {
  const imp = (answer as { run?: { import?: AssessImport | null } } | null)?.run?.import;
  if (!imp || typeof imp !== "object" || typeof imp.outcome !== "string") {
    return { done: false, outcome: "no_answer", words: IMPORT_NO_ANSWER_WORDS, fix: "ui_import_no_answer" };
  }
  const words = assessImportLine(imp);
  switch (imp.outcome) {
    case "imported":
      return { done: true, outcome: "imported", words, fix: "" };
    case "no_findings":
      return { done: false, outcome: "no_findings", words, fix: "ui_import_no_findings" };
    case "failed":
      return { done: false, outcome: "failed", words, fix: fixFor(imp.reason, "ui_import_failed") };
    case "unavailable":
      if (o.afterTurnOn && imp.reason === "component_not_selected") {
        return { done: false, outcome: "unavailable", words: IMPORT_NEEDS_RESTART_WORDS, fix: "ui_import_needs_restart" };
      }
      return { done: false, outcome: "unavailable", words, fix: fixFor(imp.reason, "ui_import_unavailable") };
    default:
      return { done: false, outcome: "no_answer", words: IMPORT_NO_ANSWER_WORDS, fix: "ui_import_no_answer" };
  }
}

/** importRefusalOf reads a refused request into one result. apiWords is what the shared error reader says for it (used when the route gave no sentence of its own). A 409 is the route saying the run is not ready: the model has not been checked, the run record cannot be used, or no findings file exists yet. */
export function importRefusalOf(e: unknown, apiWords: string): ImportResult {
  const status = (e as { status?: unknown } | null)?.status;
  const body = (e as { body?: unknown } | null)?.body;
  if (status === 409) {
    const code = assessRefusalCode(e);
    const words = assessImportConflict(typeof body === "string" ? body : "");
    const fix = code === "" ? "ui_import_no_file" : code === "not_validated" ? "ui_import_not_validated" : code.startsWith("run_record_") ? "ui_import_run_record" : "ui_import_request_failed";
    return { done: false, outcome: "refused", words, fix };
  }
  return { done: false, outcome: "refused", words: apiWords.trim() !== "" ? apiWords : IMPORT_REQUEST_FAILED_WORDS, fix: "ui_import_request_failed" };
}

/** importFixShown is the row shown with a result: an import that ran to its end but did not take the finding on screen (it is still not tracked) says why in the row made for that, and one that did shows none. */
export function importFixShown(r: ImportResult, stillNotTracked: boolean): string {
  if (r.outcome === "imported") return stillNotTracked ? "ui_import_still_not_tracked" : "";
  return r.fix;
}

/** importReasonCodes is every reason of a failed or unavailable import the words know, so a test can require a row for each. */
export function importReasonCodes(): string[] {
  return Object.keys(ASSESS_IMPORT_REASONS);
}
