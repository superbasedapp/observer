import { test } from "node:test";
import assert from "node:assert/strict";
import { UPGRADE_RESULT_FIX_CODES, upgradeCanFix, upgradeFindingCleared, upgradePlanSettled, upgradePushSubject, upgradeResultFixes, upgradeResultPath, upgradeSmaller } from "./securityUpgrade.ts";
import { fixFor } from "./codeSecurityFixes.ts";

// The result offers "Fix with an agent" for the two failures the server
// hands an agent (secupgrade.FixableFailure): the upgrade broke a step, or
// the version change itself failed.
test("upgradeCanFix mirrors the server's fixable failures", () => {
  const done = (verdict: { code: string; failed_phase?: string; failed_kind?: string }) => ({
    state: "done",
    verdict: { words: "", reason: "", ...verdict },
  });
  assert.equal(upgradeCanFix(done({ code: "broke" })), true);
  assert.equal(upgradeCanFix(done({ code: "could_not_run", failed_phase: "apply", failed_kind: "apply" })), true);
  assert.equal(upgradeCanFix(done({ code: "could_not_run", failed_phase: "before", failed_kind: "install" })), false);
  assert.equal(upgradeCanFix(done({ code: "same" })), false);
  assert.equal(upgradeCanFix({ state: "running", verdict: { code: "broke", words: "", reason: "" } }), false);
  assert.equal(upgradeCanFix(null), false);
});

test("a finding cleared when the last scan no longer finds it", () => {
  assert.equal(upgradeFindingCleared("not_reproduced"), true);
  assert.equal(upgradeFindingCleared("fixed_verified"), true);
  assert.equal(upgradeFindingCleared("open"), false);
  assert.equal(upgradeFindingCleared(undefined), false);
  assert.equal(upgradeResultPath("T 1"), "/api/security/upgrade/result?id=T%201");
});

// Every result line that sends the person outside the dialog has its fix in
// the one fix table, with something to click.
test("the result's why-not lines each have a fix with an action", () => {
  for (const code of UPGRADE_RESULT_FIX_CODES) {
    const row = fixFor("result", code);
    assert.ok(row, `result:${code} has no row in the fix table`);
    assert.equal(row.who, "you");
    assert.ok(row.actions.length > 0, `result:${code} has no action`);
  }
  assert.deepEqual(
    upgradeResultFixes({ branch_code: "no_git_identity", apply_code: "folder_moved", pull_request_code: "no_github_remote" }),
    ["no_git_identity", "no_github_remote"],
  );
  assert.deepEqual(upgradeResultFixes({ apply_code: "ref_unusable", branch_code: "ref_unusable" }), []);
  assert.equal(upgradePushSubject({ push_remote: "origin" }, "upgrade/ejs-3.1.10"), "origin upgrade/ejs-3.1.10");
  assert.equal(upgradePushSubject({ push_remote: "origin" }, ""), "");
  assert.equal(upgradePushSubject({}, "upgrade/ejs-3.1.10"), "");
});

test("a failed trial offers the smaller version once, and Run waits for the picked plan", () => {
  const broke = (suggested: string, this_only?: string) => ({
    state: "done",
    verdict: { code: "broke", words: "", reason: "" },
    finding: { ecosystem: "npm", name: "lodash", version: "4.17.15", suggested, this_only },
  });
  assert.equal(upgradeSmaller(broke("4.18.1", "4.17.19")), "4.17.19");
  assert.equal(upgradeSmaller(broke("4.17.19", "4.17.19")), "");
  assert.equal(upgradeSmaller(broke("4.18.1")), "");
  assert.equal(upgradePlanSettled({ version_choice: "" }, "this_only"), false);
  assert.equal(upgradePlanSettled({ version_choice: "this_only" }, ""), false);
  assert.equal(upgradePlanSettled({ version_choice: "this_only" }, "this_only"), true);
});
