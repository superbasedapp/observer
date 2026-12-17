// Component test of the sub-agents switch of a pen test's plan (lane A7, step 2,
// beta), rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM): the switch is there, off by default
// (unchecked), and beside it are the beta mark, the server's reason it is off and
// the server's sentence on what has not been tested yet. A held run shows the
// choice it was filed with and cannot change it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AssessSubAgents } from "@/components/secassess/AssessSubAgents";
import { AssessRunExtras } from "@/components/secassess/AssessRunExtras";
import { ASSESS_SUB_AGENTS_LABEL } from "@/lib/secAssess";

const KIND = {
  sub_agents_off_why: "It is off because the benchmark that would show whether sub-agents help a penetration test has not been run yet.",
  sub_agents_beta: "No run with a real model has used this yet; it has only been checked with the scripted stand-in agent.",
};
const noop = () => undefined;

test("the switch is off by default and says why, with the beta mark and what has not been tested", () => {
  const html = renderToStaticMarkup(<AssessSubAgents kind={KIND} on={false} locked={false} onChange={noop} />);
  assert.match(html, /data-testid="assess-subagents-beta"><span[^>]*>beta</);
  assert.ok(html.includes(ASSESS_SUB_AGENTS_LABEL));
  assert.match(html, /data-testid="assess-subagents-switch"/);
  assert.doesNotMatch(html, /checked=""/, "an untouched plan has the switch off");
  assert.ok(html.includes(KIND.sub_agents_off_why), "the reason it is off is on screen");
  assert.ok(html.includes(KIND.sub_agents_beta), "the sentence on what has not been tested is on screen");
});

test("a ticked switch is checked, and a held run shows its choice without letting it change", () => {
  const on = renderToStaticMarkup(<AssessSubAgents kind={KIND} on={true} locked={false} onChange={noop} />);
  assert.match(on, /checked=""/);
  assert.doesNotMatch(on, /disabled=""/);
  const held = renderToStaticMarkup(<AssessSubAgents kind={KIND} on={true} locked={true} onChange={noop} />);
  assert.match(held, /checked=""/);
  assert.match(held, /disabled=""/);
});

test("a run's details carry the sub-agents line only when the run used them", () => {
  const base = { objective: undefined, retest_of: undefined, retest_findings: undefined };
  assert.equal(AssessRunExtras({ run: base, runs: [] }), null);
  const html = renderToStaticMarkup(<AssessRunExtras run={{ ...base, sub_agents: true }} runs={[]} />);
  assert.match(html, /data-testid="assess-run-subagents"/);
  assert.match(html, /Sub-agents: allowed for this run \(beta\)/);
});
