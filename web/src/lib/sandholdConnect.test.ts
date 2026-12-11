import { test } from "node:test";
import assert from "node:assert/strict";
import {
  connectBody,
  duration,
  flowFromError,
  flowRow,
  FLOW_ROWS,
  lifetimeProblem,
  minutesLeft,
  nodeAddressProblem,
} from "./sandholdConnect.ts";

test("every state the daemon names has one row", () => {
  const daemon = ["idle", "starting", "waiting", "connected", "denied", "expired", "cancelled", "no_sign_in", "failed"];
  assert.deepEqual(
    FLOW_ROWS.map((r) => r.state),
    daemon,
  );
  for (const s of ["starting", "waiting"]) assert.equal(flowRow(s).running, true, s);
  for (const s of ["connected", "denied", "expired", "cancelled", "no_sign_in", "failed"]) assert.equal(flowRow(s).running, false, s);
  assert.equal(flowRow("waiting").showCode, true);
  assert.equal(flowRow("something new").state, "failed");
  assert.equal(flowRow(undefined).state, "idle");
});

test("connect bodies and node addresses: no default node", () => {
  assert.equal(connectBody(""), "{}");
  assert.equal(connectBody("  https://n.example "), '{"node":"https://n.example"}');
  assert.equal(nodeAddressProblem("", false), "", "a saved node is used");
  assert.match(nodeAddressProblem("", true), /your SandHold node's address/, "nothing saved: an address is required");
  assert.equal(nodeAddressProblem("https://n.example", true), "");
  assert.match(nodeAddressProblem("n.example", false), /https:\/\//);
});

test("minutes left on the code", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");
  assert.equal(minutesLeft("2026-11-28T12:10:00Z", now), 10);
  assert.equal(minutesLeft("2026-11-28T11:00:00Z", now), 0);
  assert.equal(minutesLeft(undefined, now), 0);
});

test("a refusal's body: the agent refusal, a sign-in already running, plain text", () => {
  const agent = flowFromError(
    JSON.stringify({ error: "An AI agent asked to connect this machine to SandHold. Only a person connects it.", code: "agent_initiated" }),
  );
  assert.equal(agent.code, "agent_initiated");
  assert.equal(agent.flow, null);
  const running = flowFromError(JSON.stringify({ error: "a SandHold sign-in is already running", connect: { state: "waiting", user_code: "A" } }));
  assert.equal(running.flow?.state, "waiting");
  const ended = flowFromError(JSON.stringify({ state: "no_sign_in", message: "This node has no browser sign-in.", fix: "Ask the node's operator." }));
  assert.equal(ended.flow?.state, "no_sign_in");
  assert.equal(ended.error, "This node has no browser sign-in.");
  assert.equal(flowFromError("forbidden").error, "forbidden");
});

test("the lifetime fields: the config's bounds, 0 read as the default", () => {
  const c = { template: "", box_binary: "", timeout_seconds: 0, max_lifetime_seconds: 0, allow_pause: false };
  assert.equal(lifetimeProblem(c), "");
  assert.match(lifetimeProblem({ ...c, timeout_seconds: 30 }), /60 to 86400/);
  assert.match(lifetimeProblem({ ...c, timeout_seconds: 3600, max_lifetime_seconds: 600 }), /cannot be shorter/);
  assert.match(lifetimeProblem({ ...c, max_lifetime_seconds: 31 * 86_400 }), /30 days/);
  assert.equal(lifetimeProblem({ ...c, max_lifetime_seconds: 7 * 86_400 }), "", "a longer life than a day is allowed");
  assert.equal(duration(900), "15 minutes");
  assert.equal(duration(86_400), "1 day");
  assert.equal(duration(7_200), "2 hours");
  assert.equal(duration(61), "61 seconds");
});
