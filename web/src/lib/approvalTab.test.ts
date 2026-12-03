import assert from "node:assert/strict";
import test from "node:test";

import {
  approvalTabArmed,
  armApprovalTab,
  disarmApprovalTab,
  maybeOpenApproval,
  openApprovalPage,
  type ApprovalTabEnv,
} from "./approvalTab.ts";

// The connect flow's approval tab (RELAY-LT-1 bug 2): the click used to open
// an empty tab that stayed blank. Now no tab opens without the approval
// address, and at most one opens per click.

function env(active: boolean): ApprovalTabEnv & { opened: string[] } {
  const opened: string[] = [];
  return { opened, open: (url) => opened.push(url), activationActive: () => active };
}

const URL1 = "https://cloud.superbased.app/connect/req-1";

test("the click opens nothing by itself: no blank tab", () => {
  disarmApprovalTab();
  const e = env(true);
  armApprovalTab();
  // The click's own progress read carries no address yet.
  assert.equal(maybeOpenApproval(null, e), false);
  assert.deepEqual(e.opened, []);
  assert.equal(approvalTabArmed(), true);
});

test("the address opens once, as the only tab, while the click still counts", () => {
  disarmApprovalTab();
  const e = env(true);
  armApprovalTab();
  assert.equal(maybeOpenApproval(URL1, e), true);
  // Every other hook instance (top bar, panel, Settings) reads the same address.
  assert.equal(maybeOpenApproval(URL1, e), false);
  assert.equal(maybeOpenApproval(URL1, e), false);
  assert.deepEqual(e.opened, [URL1]);
});

test("past the click's gesture nothing opens; the button does it", () => {
  disarmApprovalTab();
  const e = env(false);
  armApprovalTab();
  assert.equal(maybeOpenApproval(URL1, e), false);
  assert.deepEqual(e.opened, []);
  assert.equal(approvalTabArmed(), false, "a blocked attempt is never retried");
  openApprovalPage(URL1, e);
  assert.deepEqual(e.opened, [URL1]);
});

test("a flow this page did not start never opens a tab", () => {
  disarmApprovalTab();
  const e = env(true);
  assert.equal(maybeOpenApproval(URL1, e), false);
  assert.deepEqual(e.opened, []);
});

test("the button with no address opens nothing", () => {
  const e = env(true);
  openApprovalPage(null, e);
  assert.deepEqual(e.opened, []);
});
