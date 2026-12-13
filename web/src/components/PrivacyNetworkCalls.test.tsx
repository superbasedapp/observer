// Component test of the Privacy page's network calls (F7): the lane table
// from GET /api/privacy/lanes, in the daemon's order (on by default first),
// with what each call sends, where, when, its default and how to turn it
// off; and an honest pointer to `observer privacy` when the daemon has no
// lane route. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { NetworkCallsView } from "@/components/PrivacyNetworkCalls";

const lanes = {
  lanes: [
    { id: "telemetry", name: "Usage telemetry", sends: "Content-free counts", to: "cloud.superbased.app", when: "About every 15 minutes", default: "on", turn_off: "observer telemetry consent off" },
    { id: "packages", name: "Package list downloads", sends: "Nothing about you", to: "superbased.app", when: "Every 6 hours", default: "on", turn_off: "Turn off the index download" },
    { id: "proxy", name: "AI tool proxy", sends: "Your tool's own requests", to: "Its provider", when: "While a tool is routed", default: "your tool's traffic", turn_off: "Stop routing the tool" },
    { id: "lookup", name: "Online package checks", sends: "Name hash prefixes", to: "superbased.app", when: "At each scan", default: "after you accept", turn_off: "Withdraw on Code security" },
  ],
};

function render(body: unknown, loading = false): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <NetworkCallsView lanesBody={body} loading={loading} />
    </MemoryRouter>,
  );
}

test("every lane is a row, in the daemon's order, with each column", () => {
  const html = render(lanes);
  const order = ["Usage telemetry", "Package list downloads", "AI tool proxy", "Online package checks"].map((n) => html.indexOf(n));
  assert.ok(order.every((i) => i >= 0), "every lane is listed");
  assert.deepEqual([...order].sort((a, b) => a - b), order, "the daemon's order is kept");
  for (const col of ["What it sends", "To", "When", "Default", "How to turn it off"]) assert.match(html, new RegExp(col));
  assert.match(html, /On by default/);
  assert.match(html, /After you accept/);
  assert.match(html, /observer telemetry consent off/);
  assert.match(html, /2 run by default and come first/);
});

test("an older daemon (404 or the dashboard page) points to observer privacy, never an empty table", () => {
  for (const body of [null, "<!doctype html><html></html>", {}]) {
    const html = render(body);
    assert.doesNotMatch(html, /<table/);
    assert.match(html, /observer privacy/);
    assert.match(html, /does not list its network calls here/);
  }
});

test("while reading, it says so", () => {
  assert.match(render(null, true), /Reading the list/);
});
