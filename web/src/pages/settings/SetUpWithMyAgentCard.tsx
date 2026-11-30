import { Bot } from "lucide-react";
import { Button, Card } from "@/components/primitives";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { useApi } from "@/lib/useApi";
import { SETUP_AGENT_PLAN_PATH, missingTools, readyTools, setupBlock, setupTaskFor, type SetupAgentPlan } from "@/lib/assistantSetup";

// SetUpWithMyAgentCard is Settings > MCP's "Set up with my agent" (wave 4
// lane W4-ASSIST-C): your own coding agent, opened in a dashboard terminal
// on a setup task it answers with the Observer MCP tools. "Choose agent"
// opens the New terminal dialog in task mode (the "Fix with an agent" path),
// offering only the agents whose config holds the Observer MCP; adding it to
// another agent is the step above it on this page.
export function SetUpWithMyAgentCard() {
  const dock = useOptionalLaunchDock();
  const plan = useApi<SetupAgentPlan>(SETUP_AGENT_PLAN_PATH);
  const data = plan.data;
  const block = setupBlock(data, dock != null);
  const missing = data ? missingTools(data) : [];

  return (
    <Card>
      <div className="space-y-2 text-[11.5px] text-fg-2">
        <div className="flex items-center gap-2 text-[13px] font-medium text-fg-1">
          <Bot size={14} aria-hidden />
          Set up with my agent
        </div>
        <p>
          Your own coding agent looks at this machine with the Observer MCP tools and tells you, step by step, what to
          set up next. It asks before it changes any file or setting.
        </p>
        {plan.error && <p className="text-danger">{plan.error.message}</p>}
        {data && (
          <p className="text-fg-3">
            {readyTools(data).length > 0
              ? `Ready: ${readyTools(data).join(", ")}.`
              : "None of your agents has the Observer MCP yet."}
            {missing.length > 0 && ` Add the Observer MCP to ${missing.join(", ")} to use ${missing.length === 1 ? "it" : "them"} too.`}
          </p>
        )}
        <div>
          <Button
            variant="primary"
            iconLeft={Bot}
            disabled={block !== null}
            title={block ?? undefined}
            onClick={() => {
              if (data && dock && block === null) dock.openNewTerminalWithTask(setupTaskFor(data));
            }}
          >
            Choose agent
          </Button>
          {block && block !== "Loading" && <span className="ml-2 text-[11px] text-fg-3">{block}</span>}
        </div>
      </div>
    </Card>
  );
}
