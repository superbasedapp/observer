import { useId } from "react";
import { InfoDisclosure } from "@/components/primitives";
import { TaskPromptBlock } from "@/components/TaskPromptBlock";
import type { AssessPlan } from "@/lib/secAssess";
import { LLMRT_MODES, LLMRT_MODE_WORDS, llmrtAgentLimitLines, type LLMRTMode } from "@/lib/secAssessLLMRTAgent";
import { SubHeading } from "./modelParts";

// The two pieces the LLM red team's dialog adds for the agent-driven mode: the
// choice between the fixed attack set and an agent, and, in the agent mode,
// the plan of the agent's run (what it is held to and the task it gets). They
// live here so the dialog itself changes by a few lines. Neither decides
// anything: the plan the server answers carries every limit shown.

/** LLMRedTeamModeField is the choice of how the attacks are made. */
export function LLMRedTeamModeField({ mode, onChange }: { mode: LLMRTMode; onChange: (m: LLMRTMode) => void }) {
  const name = useId();
  return (
    <fieldset className="m-0 min-w-0 space-y-1.5 border-0 p-0" data-testid="assess-llmrt-mode">
      <legend className="mb-1 p-0 text-[12px] font-medium text-fg-2">How the attacks are made</legend>
      {LLMRT_MODES.map((m) => (
        <label key={m} className="flex cursor-pointer items-start gap-2 text-fg-1">
          <input type="radio" name={name} className="mt-0.5" checked={mode === m} onChange={() => onChange(m)} data-testid={`assess-llmrt-mode-${m}`} />
          <span className="min-w-0">
            <span className="block">{LLMRT_MODE_WORDS[m].label}</span>
            <span className="block text-[11.5px] text-fg-3">{LLMRT_MODE_WORDS[m].help}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}

/** LLMRedTeamAgentPanel is the agent mode's plan of the run: the limits it is held to, the rules the agent is told and the task it gets. It shows what the server planned and nothing else. */
export function LLMRedTeamAgentPanel({ plan }: { plan: AssessPlan | null }) {
  const lines = plan ? llmrtAgentLimitLines(plan) : [];
  return (
    <section className="space-y-2" data-testid="assess-llmrt-agent">
      <SubHeading>What the agent can do</SubHeading>
      {lines.length > 0 && (
        <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
          {lines.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
      {plan && plan.boundary.length > 0 && (
        <InfoDisclosure summary="Rules the agent is held to">
          <ul className="m-0 list-disc space-y-0.5 pl-5 text-[11.5px] text-fg-2" data-testid="assess-llmrt-agent-boundary">
            {plan.boundary.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </InfoDisclosure>
      )}
      {plan?.ok && plan.prompt && (
        <InfoDisclosure summary="The task the agent gets">
          <TaskPromptBlock text={plan.prompt} testId="assess-llmrt-agent-prompt" />
        </InfoDisclosure>
      )}
    </section>
  );
}
