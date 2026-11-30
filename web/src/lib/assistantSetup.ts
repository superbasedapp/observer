// assistantSetup is "Set up with my agent" (wave 4 lane W4-ASSIST-C, the
// setup assistant's node half): the developer's own coding agent, started in
// a dashboard terminal on a setup task it answers with the Observer MCP
// tools. It reuses the "Fix with an agent" path: the New terminal dialog's
// task mode (lib/terminalTask.ts) launching through POST
// /api/setup/agent/launch, offering only the agents whose config already
// holds the Observer MCP. Pure: no fetch, no React.

import type { NewTerminalTask, TaskLaunchResponse } from "./terminalTask.ts";

export const SETUP_AGENT_PLAN_PATH = "/api/setup/agent/plan";
export const SETUP_AGENT_LAUNCH_PATH = "/api/setup/agent/launch";

/** One tool's Observer MCP state (dashboard assistantSetupToolJS). */
export type SetupAgentTool = {
  mcp: "registered" | "not_registered" | "unsupported";
  reason?: string;
};

/** GET /api/setup/agent/plan. */
export type SetupAgentPlan = {
  confirm_token: string;
  prompt: string;
  project_root: string;
  seeds: Record<string, string>;
  tools: Record<string, SetupAgentTool>;
};

/** readyTools: the agents that can run the task (their config holds the
 *  Observer MCP), sorted. */
export function readyTools(plan: Pick<SetupAgentPlan, "tools">): string[] {
  return Object.entries(plan.tools)
    .filter(([, t]) => t.mcp === "registered")
    .map(([id]) => id)
    .sort();
}

/** missingTools: the agents that take an MCP server but do not hold the
 *  Observer MCP yet, sorted (each can be added under Settings, MCP). */
export function missingTools(plan: Pick<SetupAgentPlan, "tools">): string[] {
  return Object.entries(plan.tools)
    .filter(([, t]) => t.mcp === "not_registered")
    .map(([id]) => id)
    .sort();
}

/** setupTaskFor is the New terminal dialog's task. The folder is the
 *  server's (the home folder); the route re-derives it and the prompt. */
export function setupTaskFor(plan: SetupAgentPlan, onStarted?: (r: TaskLaunchResponse) => void): NewTerminalTask {
  return {
    title: "Set up superbased with your agent",
    summary: "Your agent looks at this machine with the Observer MCP tools and tells you what to set up next. It asks before it changes anything.",
    projectRoot: plan.project_root,
    launchPath: SETUP_AGENT_LAUNCH_PATH,
    launchBody: {},
    seeds: plan.seeds,
    confirmToken: plan.confirm_token,
    allowedTools: readyTools(plan),
    onStarted,
  };
}

/** setupBlock is why the button is disabled, or null. */
export function setupBlock(plan: SetupAgentPlan | null, dockReady: boolean): string | null {
  if (!plan) return "Loading";
  if (!dockReady) return "The terminal dock is not available on this page";
  if (readyTools(plan).length === 0) return "No agent has the Observer MCP yet: add it to one of your agents first";
  return null;
}
