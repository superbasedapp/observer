import assert from "node:assert/strict";
import test from "node:test";

import { SIGN_IN_EXPIRED_HEADLINE, signInExpiry } from "./cloudSignIn.ts";
import type { CloudSignInView } from "./types.ts";

const base: CloudSignInView = {
  known: true,
  signed_in: false,
  api_token_present: true,
  workos_sign_in_present: false,
  client_id_configured: false,
  login_running: false,
  actions_available: true,
};

test("a sign-in that is not expired shows no expiry (RELAY-LT-1)", () => {
  assert.equal(signInExpiry(null), null);
  assert.equal(signInExpiry({ ...base, signed_in: true, sign_in_kind: "browser_connect", renews: "yes" }), null);
  // An unknown probe never claims an expiry.
  assert.equal(signInExpiry({ ...base, known: false, expired: true }), null);
});

test("an expired sign-in says so, with the reason", () => {
  const e = signInExpiry({
    ...base,
    expired: true,
    expired_reason: "machine_disconnected",
    expired_text: "this machine was disconnected from your superbased account",
  });
  assert.ok(e);
  assert.equal(e.headline, SIGN_IN_EXPIRED_HEADLINE);
  assert.equal(e.reason, "This machine was disconnected from your superbased account.");
});

test("an expired sign-in without a reason still says how", () => {
  const e = signInExpiry({ ...base, expired: true });
  assert.ok(e);
  assert.equal(e.reason, "The sign-in expired and cannot renew itself.");
});
