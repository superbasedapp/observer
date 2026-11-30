import assert from "node:assert/strict";
import test from "node:test";

import { SETUP_AGENT_LAUNCH_PATH, missingTools, readyTools, setupBlock, setupTaskFor, type SetupAgentPlan } from "./assistantSetup.ts";

const plan: SetupAgentPlan = {
  confirm_token: "tok",
  prompt: "Help me set up superbased on this machine.",
  project_root: "/home/dev",
  seeds: { "claude-code": "leading_positional", codex: "trailing_positional", hermes: "none" },
  tools: {
    codex: { mcp: "registered" },
    "claude-code": { mcp: "registered" },
    hermes: { mcp: "not_registered", reason: "not in its config yet" },
    aider: { mcp: "unsupported", reason: "takes no MCP server" },
  },
};

test("only agents that hold the Observer MCP are offered", () => {
  assert.deepEqual(readyTools(plan), ["claude-code", "codex"]);
  assert.deepEqual(missingTools(plan), ["hermes"]);
});

test("the task launches through the setup route in the server's folder", () => {
  const task = setupTaskFor(plan);
  assert.equal(task.launchPath, SETUP_AGENT_LAUNCH_PATH);
  assert.deepEqual(task.launchBody, {});
  assert.equal(task.projectRoot, "/home/dev");
  assert.equal(task.confirmToken, "tok");
  assert.deepEqual(task.allowedTools, ["claude-code", "codex"]);
  assert.match(task.title, /superbased/);
  assert.doesNotMatch(task.title + task.summary, /SuperBased|Plane [AB]/);
});

test("why the button is disabled", () => {
  assert.equal(setupBlock(null, true), "Loading");
  assert.match(setupBlock(plan, false) ?? "", /terminal dock/);
  assert.match(setupBlock({ ...plan, tools: { hermes: { mcp: "not_registered" } } }, true) ?? "", /Observer MCP/);
  assert.equal(setupBlock(plan, true), null);
});
