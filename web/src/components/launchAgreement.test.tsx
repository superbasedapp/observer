// launchAgreement.test.tsx pins that the New Terminal dialog's Start button
// (lib/toolInstall.ts launchBlockedFor) and its going on by itself
// (lib/launchpad.ts continueAction) agree on a box launch whose install check
// on this machine failed (N3, v1.49.1 round 2). It is a component test only
// because toolInstall.ts imports through the @ alias.
import { test } from "node:test";
import assert from "node:assert/strict";
import { launchBlockedFor } from "@/lib/toolInstall";
import { continueAction, type ContinueInput } from "@/lib/launchpad";

const base: ContinueInput = { mode: "after_consent", allowed: true, otherBlock: false, installed: null, verdictBlocks: false, canInstall: false };

test("a box launch with a failed install check: neither Start nor continuing holds it", () => {
  assert.equal(launchBlockedFor("error", "", true, false, true), false);
  assert.equal(continueAction({ ...base, preflightError: true, boxOnly: true }), "launch");
});

test("a launch on this machine with a failed install check: both hold it", () => {
  assert.equal(launchBlockedFor("error", "", true, false, false), true);
  assert.equal(continueAction({ ...base, preflightError: true }), "stop");
});
