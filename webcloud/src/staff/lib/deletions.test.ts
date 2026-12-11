import { test } from "node:test";
import assert from "node:assert/strict";
import { blockReason, canResume, coolingOffText, deletionSummary, hasDryRun, offersSkipWait, passkeySummary, type DeletionRow } from "./deletions.ts";

const org = (state: string, step = "cancel_billing"): DeletionRow => ({ kind: "org", request_id: "r", org_id: "o", state, step });

test("only a blocked request is resumed", () => {
  assert.equal(canResume(org("blocked")), true);
  for (const s of ["cooling_off", "purging", "canceled", "done", "running"]) assert.equal(canResume(org(s)), false, s);
});

test("the deactivation wait is skippable only on a blocked follow-up at await_deactivate", () => {
  assert.equal(offersSkipWait({ kind: "account", request_id: "r", state: "blocked", step: "await_deactivate" }), true);
  assert.equal(offersSkipWait({ kind: "account", request_id: "r", state: "blocked", step: "delete_identity" }), false);
  assert.equal(offersSkipWait(org("blocked", "await_deactivate")), false);
});

test("the dry run is of an org deletion with its org", () => {
  assert.equal(hasDryRun(org("blocked")), true);
  assert.equal(hasDryRun({ kind: "account", request_id: "r", org_id: "o", state: "running", step: "deactivate" }), false);
  assert.equal(hasDryRun({ kind: "org", request_id: "r", state: "running", step: "fence" }), false);
});

test("reasons read in words, unknown ones as themselves", () => {
  assert.equal(blockReason("billing_seam_unwired").label, "Billing seam not wired");
  assert.equal(blockReason("brand_new").label, "brand_new");
  assert.equal(blockReason(undefined).label, "-");
});

test("summaries", () => {
  assert.equal(deletionSummary([org("blocked"), org("purging", "fence"), org("done", "done")]), "2 open, 1 blocked, 1 finished");
  assert.equal(coolingOffText(14 * 86400), "14 days");
  assert.equal(coolingOffText(86400), "1 day");
  assert.equal(coolingOffText(0), "none");
  assert.match(passkeySummary(1, 2), /^1 active of 2: register a backup/);
  assert.equal(passkeySummary(2, 3), "2 active of 3");
});
