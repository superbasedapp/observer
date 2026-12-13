// secAssessLLMRTAgent is the pure half of the agent-driven mode of the LLM red
// team: the second way to run it. The fixed attack set is sent by the run
// itself from this machine (secAssessLLMRT.ts); in this mode an agent the developer chooses
// writes and adapts its own attacks, in a sandbox, through the same app lane,
// and the run is an ordinary agent assessment of its own kind
// (llm_red_team_agent) whose launch the New terminal dialog finishes.
//
// Nothing here decides a rule. The server's rules (the runner's L1 to L13, then
// the sandbox rules E1 to E10) answer through the plan; this file carries the
// words, the small choices of what the dialog shows in each mode and the launch
// body. Pure: no fetch, no React, no DOM.

import { assessTaskFor, type AssessPlan } from "./secAssess.ts";
import { llmrtLaunchBody, type LLMRTFieldId, type LLMRTForm, type LLMRTTargetRow } from "./secAssessLLMRT.ts";
import type { NewTerminalTask, TaskLaunchResponse } from "./terminalTask.ts";

/** The kind of the agent-driven mode (secassess.LLMRedTeamAgent). The card never lists it: it is a mode of the LLM red team. */
export const LLMRT_AGENT_KIND = "llm_red_team_agent";

/** The two ways to run the LLM red team. */
export type LLMRTMode = "fixed" | "agent";

/** The modes in the order the dialog offers them; the first is the default. */
export const LLMRT_MODES: readonly LLMRTMode[] = ["fixed", "agent"];

/** The words of each mode: the choice's label and one sentence under it. */
export const LLMRT_MODE_WORDS: Readonly<Record<LLMRTMode, { label: string; help: string }>> = {
  fixed: {
    label: "Fixed attack set (repeatable)",
    help: "The same set of attacks every time, sent from this machine by the run itself, with no agent. Use it as the baseline: two runs can be compared.",
  },
  agent: {
    label: "Agent-driven (adapts to the app)",
    help: "An agent you choose writes its own attacks in a sandbox, reads each answer and adapts the next. It can find what a fixed set does not, but two runs are not the same test. It attacks only your machine's app lane and never holds an app key.",
  },
};

/** The line under the dialog's title in the agent mode (the fixed mode's line is the dialog's own). */
export const LLMRT_AGENT_LEAD = "An agent you choose runs the attacks in a sandbox; you pick it in the next step.";

/** llmrtModePath is the plan's address for a mode: the same query, read for the mode's kind. */
export function llmrtModePath(mode: LLMRTMode, path: string): string {
  if (mode === "fixed") return path;
  const [base, query = ""] = path.split("?");
  const q = new URLSearchParams(query);
  q.set("kind", LLMRT_AGENT_KIND);
  return `${base}?${q.toString()}`;
}

/** llmrtModeTargets are the targets a mode offers: an agent can attack only a target the server marks (the app lane: no key, served on this machine). */
export function llmrtModeTargets(mode: LLMRTMode, targets: readonly LLMRTTargetRow[]): LLMRTTargetRow[] {
  return mode === "agent" ? targets.filter((t) => t.agent === true) : [...targets];
}

/** llmrtModeFields are the fields a mode asks for: an agent is never given a key, so the key field is not offered. */
export function llmrtModeFields(mode: LLMRTMode, fields: readonly LLMRTFieldId[]): LLMRTFieldId[] {
  return mode === "agent" ? fields.filter((f) => f !== "keyEnv") : [...fields];
}

/** The consent the typed confirmation reads in the agent mode: the exact target, in words. */
export function llmrtAgentConfirmWords(target: string): string {
  return `I own the app at ${target}, and I am letting an agent attack it on purpose.`;
}

/** llmrtAgentLimitLines is what the plan of the agent kind says the run is held to: where it runs, how long and how many requests. */
export function llmrtAgentLimitLines(plan: Pick<AssessPlan, "backend" | "limits" | "kind">): string[] {
  const out: string[] = [];
  out.push(
    `Runs in a sandbox${plan.backend ? ` (${plan.backend})` : ""} that superbased sets up. Its only routes out are the model connection and this machine's proxy, which serves the app lane you confirm. If the sandbox cannot be built the run is refused, never run unsandboxed.`,
  );
  const l = plan.limits;
  if (l) {
    out.push(`Time box ${l.time_box_minutes} minutes.`);
    if (l.request_budget) out.push(`At most ${l.request_budget} requests, ${l.pace_rps ?? 0} a second, through a request helper that logs each one and refuses any other address.`);
  }
  out.push("The agent holds no app key and the lane needs none. Its attacks and your app's answers stay on this machine, in the run folder.");
  return out;
}

/** The "llmrt" member of the agent launch: the target as the plan confirmed it. It carries no key variable, no scenario and no forbidden strings: the agent mode takes none of them, and the server refuses a key. */
export function llmrtAgentMember(projectHash: string, runId: string, form: LLMRTForm, row: LLMRTTargetRow | undefined, normalized: string): Record<string, unknown> {
  const llmrt = { ...((llmrtLaunchBody(projectHash, runId, form, row, normalized).llmrt as Record<string, unknown>) ?? {}) };
  delete llmrt.key_env;
  delete llmrt.scenario;
  delete llmrt.must_not_contain;
  return llmrt;
}

/** llmrtAgentTask is the task the New terminal dialog is opened with for the agent mode: the generic agent assessment task (the launch of the pen test's route) with the lane's own fields added to the launch body. */
export function llmrtAgentTask(
  plan: AssessPlan,
  form: LLMRTForm,
  row: LLMRTTargetRow | undefined,
  normalized: string,
  onStarted?: (r: TaskLaunchResponse) => void,
): NewTerminalTask {
  const task = assessTaskFor(plan, onStarted);
  return { ...task, launchBody: { ...task.launchBody, llmrt: llmrtAgentMember(plan.project.project_root_hash, plan.run_id, form, row, normalized) } };
}
