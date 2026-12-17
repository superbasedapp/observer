import { useState } from "react";
import { Play } from "lucide-react";
import { Pill, ConfirmButton } from "@/components/primitives";
import { apiCache } from "@/lib/useApi";
import { ApiError, apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import {
  ASSESS_LIST_PATH,
  ASSESS_SECOND_PASS_PATH,
  ASSESS_SECOND_PASS_SETTING,
  assessRefusalWords,
  assessSecondPassCanStart,
  assessSecondPassLine,
  type AssessRun,
  type AssessSecondPassPlan,
  type AssessSecondPassStart,
} from "@/lib/secAssess";
import { AssessSettingLink } from "./AssessSettingLink";

// The pen test's second pass on screen (docs/code-security.md "The second pass").
// Two small pieces: the line the confirmation shows (on or off, what it costs and
// where the setting is) and the run row's own line, which always says what the
// second pass did or why it did not run, with Run a second pass when the setting
// was off (or Observer had not started one yet) and the run is still open. The
// words are the server's; nothing here decides whether a second pass is needed.

/** AssessSecondPassPlanBlock is the plan confirmation's second pass section. */
export function AssessSecondPassPlanBlock({ plan }: { plan: AssessSecondPassPlan }) {
  const on = plan.mode === "on" && plan.available;
  return (
    <section aria-labelledby="assess-second-pass-h" className="space-y-1.5" data-testid="assess-second-pass-plan" data-second-pass-mode={plan.mode}>
      <h3 id="assess-second-pass-h" className="m-0 flex items-center gap-2 text-[12px] font-medium text-fg-2">
        Second pass
        <Pill variant={on ? "info" : "neutral"} case="none">
          {!plan.available ? "Not available" : plan.mode === "on" ? "On" : "Off"}
        </Pill>
      </h3>
      <p className="m-0 break-words text-fg-2" data-testid="assess-second-pass-words">
        {plan.words}
      </p>
      {plan.available && (
        <p className="m-0 flex flex-wrap gap-x-3 gap-y-1 text-[11.5px]" data-testid="assess-second-pass-links">
          <AssessSettingLink settingKey={plan.setting || ASSESS_SECOND_PASS_SETTING} />
          {/* The words say to lower the request budget or the time box to spend less: each setting is a link, so the sentence is not a dead end. */}
          {(plan.spend_settings ?? []).map((key) => (
            <AssessSettingLink key={key} settingKey={key} />
          ))}
        </p>
      )}
    </section>
  );
}

/** AssessSecondPassRow is the run row's line about the second pass, and the button when one can be started now. */
export function AssessSecondPassRow({ run }: { run: AssessRun }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [paste, setPaste] = useState("");
  const line = assessSecondPassLine(run);
  if (line === "" && paste === "") return null;
  const canStart = assessSecondPassCanStart(run) && paste === "";

  async function start() {
    setBusy(true);
    setErr("");
    try {
      const out = await fetchJSON<AssessSecondPassStart>(ASSESS_SECOND_PASS_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ run: run.id }),
      });
      // Observer could not type into the terminal: the task comes back to paste by hand. Nothing is hidden behind a failure.
      if (out && out.started === false && typeof out.prompt === "string") setPaste(out.prompt);
      apiCache.invalidate(ASSESS_LIST_PATH);
    } catch (e) {
      setErr(assessRefusalWords(e) ?? (e instanceof ApiError && e.status === 409 ? "A second pass cannot be started for this run now." : apiReason(e)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-1.5" data-testid="assess-run-second-pass">
      {line !== "" && (
        <div className="break-words text-[11.5px] text-fg-2" data-testid="assess-run-second-pass-words">
          {line}
        </div>
      )}
      {canStart && (
        <ConfirmButton
          variant="secondary"
          armedVariant="primary"
          size="sm"
          iconLeft={Play}
          confirmLabel="Start the second pass?"
          armedNote="Types one line into the agent's terminal that tells it to read the second pass task Observer writes into the run folder. It keeps to the run's own time box and request budget; it gets no new allowance."
          timeoutMs={8000}
          loading={busy}
          onConfirm={() => void start()}
          ariaLabel={`Run a second pass for the ${run.kind_title} run`}
        >
          Run a second pass
        </ConfirmButton>
      )}
      {err && (
        <div role="alert" className="text-[11.5px] text-danger" data-testid="assess-run-second-pass-error">
          {err}
        </div>
      )}
      {paste !== "" && (
        <div className="space-y-1" data-testid="assess-run-second-pass-paste">
          <div className="text-[11.5px] text-warn">Observer could not type into the terminal. Paste this task into the agent yourself:</div>
          <textarea
            readOnly
            value={paste}
            rows={8}
            aria-label="The second pass task to paste into the agent"
            className="w-full rounded-1 border border-line-2 bg-bg-2 p-2 font-mono text-[11px] text-fg-1"
          />
        </div>
      )}
    </div>
  );
}
