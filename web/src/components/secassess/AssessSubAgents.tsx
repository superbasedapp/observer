import { Pill } from "@/components/primitives";
import { ASSESS_SUB_AGENTS_BETA, ASSESS_SUB_AGENTS_LABEL, type AssessKind } from "@/lib/secAssess";

// AssessSubAgents is the sub-agents switch of a pen test's plan (lane A7, step 2,
// beta): "Let the agent use its own sub-agents". It is off for every new plan and
// never carried over from an earlier run. Beside the switch it says, in the
// server's own words, why it is off (the benchmark that would show whether
// sub-agents help has not been run) and what has not been tested yet. Ticking it
// adds one sentence to the task, and nothing else changes: the budget, the pace,
// the lock, the guard and the network rule are the run's own, and every sub-agent
// must send its requests through the same request helper. The tick is part of
// what the person confirms below (the confirmation says it).
export function AssessSubAgents({
  kind,
  on,
  locked,
  onChange,
}: {
  kind: Pick<AssessKind, "sub_agents_off_why" | "sub_agents_beta">;
  on: boolean;
  /** A held run replays the choice it was filed with: it is shown, not changed. */
  locked: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <section aria-labelledby="assess-subagents-h" className="space-y-1.5 rounded-2 border border-line-2 px-2.5 py-2" data-testid="assess-subagents">
      <div className="flex flex-wrap items-center gap-2">
        <h3 id="assess-subagents-h" className="m-0 text-[12px] font-medium text-fg-2">
          Sub-agents
        </h3>
        <span data-testid="assess-subagents-beta">
          <Pill variant="warn" case="none">
            {ASSESS_SUB_AGENTS_BETA}
          </Pill>
        </span>
      </div>
      <label className={`flex items-start gap-2 ${locked ? "" : "cursor-pointer"}`}>
        <input
          type="checkbox"
          className="mt-0.5"
          checked={on}
          disabled={locked}
          onChange={(e) => onChange(e.target.checked)}
          data-testid="assess-subagents-switch"
        />
        <span className="text-fg-1">{ASSESS_SUB_AGENTS_LABEL}</span>
      </label>
      {kind.sub_agents_off_why && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-subagents-why">
          {kind.sub_agents_off_why}
        </p>
      )}
      {kind.sub_agents_beta && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-subagents-beta-words">
          {kind.sub_agents_beta}
        </p>
      )}
      <p className="m-0 text-[11.5px] text-fg-3">
        Ticked, the task tells the agent it may use its own sub-agents, and that all of them must send requests through the same request helper. The budget, the pace, the lock, the guard and the network rule do not change.
      </p>
    </section>
  );
}
