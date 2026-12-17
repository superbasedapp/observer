import { Button } from "@/components/primitives";
import { useComponentSwitch, type ComponentSwitchFlow } from "@/components/security/ComponentSwitch";
import { ASSESS_IMPORT_COMPONENT } from "@/lib/secAssess";

// AssessImportSwitch is the one "Turn on SARIF import" of the assessments page:
// the same preview and confirm dialog the Code security > Scanners tab's switch
// runs, so a sentence that says the import is off never ends with nowhere to go
// (operator rule 2026-12-15). The note over the run list and the "Import this
// run's findings" of a finding in the model window both use it; there is no
// second copy of the flow.

/** useAssessImportSwitch is the flow that turns the SARIF import on, with `onChanged` called once the change is applied. */
export function useAssessImportSwitch(onChanged: () => void): { flow: ComponentSwitchFlow; start: () => void } {
  const flow = useComponentSwitch({ nameOf: () => "SARIF import", onChanged, testid: "assess-import-switch" });
  return { flow, start: () => void flow.start({ id: ASSESS_IMPORT_COMPONENT, name: "SARIF import", turnOn: true }) };
}

/** AssessImportSwitchNotes is what the flow says beside the button that starts it: the applied note, a failure before the dialog opened, and the dialog. */
export function AssessImportSwitchNotes({ flow }: { flow: ComponentSwitchFlow }) {
  return (
    <>
      {flow.notice ? (
        <span className="block text-success" role="status" data-testid="assess-import-switch-notice">
          {flow.notice}
        </span>
      ) : null}
      {flow.error ? (
        <span className="block text-danger" role="alert" data-testid="assess-import-switch-error">
          {flow.error}
        </span>
      ) : null}
      {flow.dialog}
    </>
  );
}

/** AssessImportTurnOn is the "Turn on" of the note over the list. */
export function AssessImportTurnOn({ onChanged }: { onChanged: () => void }) {
  const { flow, start } = useAssessImportSwitch(onChanged);
  return (
    <span className="mt-1.5 block space-y-1">
      <Button size="sm" variant="primary" disabled={flow.busy} onClick={start} data-testid="assess-import-turn-on">
        Turn on SARIF import
      </Button>
      <AssessImportSwitchNotes flow={flow} />
    </span>
  );
}
