// Component test of the several-addresses part of a pen test's plan (lane A7,
// beta), rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM): the beta mark and its sentence are
// there, every address is a named row, and the count says how close the form is
// to the server's limit. A click (the press past the limit) is in the pure
// helper's test (lib/secAssess.test.ts: assessSeveralAddOutcome).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AssessSeveralTargets } from "@/components/secassess/AssessSeveralTargets";
import { ASSESS_SEVERAL_BETA_WORDS } from "@/lib/secAssess";

const KIND = { max_targets: 3, max_targets_why: "A pen test covers up to three local addresses of one project." };
const noop = () => undefined;

test("the control carries the beta mark and the one sentence about what has not been tested yet", () => {
  const html = renderToStaticMarkup(<AssessSeveralTargets kind={KIND} start={undefined} name="" more={[]} locked={false} onApply={noop} onDirty={noop} />);
  assert.match(html, /data-testid="assess-several-beta"><span[^>]*>beta</);
  assert.ok(html.includes(ASSESS_SEVERAL_BETA_WORDS), "the beta sentence is on screen");
  assert.match(html, /1 of 3 addresses/);
  assert.match(html, /data-testid="assess-several-add"/);
});

test("each further address is a row with its own name, address and start choice, and the count follows", () => {
  const more = [
    { name: "api", url: "http://localhost:3010/", start: "" },
    { name: "admin", url: "http://localhost:3020/", start: "none" },
  ];
  const html = renderToStaticMarkup(
    <AssessSeveralTargets
      kind={KIND}
      start={{ plans: [{ command: "node api.js", choice: "node api.js" }] as never, selected_command: "", edit: "", edited: false, none_found: false }}
      name="web"
      more={more}
      locked={false}
      onApply={noop}
      onDirty={noop}
    />,
  );
  assert.match(html, /3 of 3 addresses/);
  for (const i of [1, 2]) {
    assert.match(html, new RegExp(`data-testid="assess-several-row-${i}"`));
    assert.match(html, new RegExp(`data-testid="assess-several-name-${i}"`));
    assert.match(html, new RegExp(`data-testid="assess-several-url-${i}"`));
    assert.match(html, new RegExp(`data-testid="assess-several-start-${i}"`));
  }
  assert.match(html, /value="api"/);
  assert.match(html, /value="http:\/\/localhost:3020\/"/);
  assert.match(html, /node api\.js/);
  // The reason for the limit is shown only at the press past it, never before.
  assert.doesNotMatch(html, /data-testid="assess-several-limit"/);
});
