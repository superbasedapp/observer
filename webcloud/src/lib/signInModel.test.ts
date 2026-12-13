// signInModel.test.ts pins the console's signed-out entry (hosted sign-in
// fix, lane A): the start link per variant (screen_hint only for a sign-up,
// return_to only when safe), the copy, and which entry leaves by itself.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ACCEPT_AND_CREATE,
  AUTO_START_SECONDS,
  COUNTDOWN_ACTIONS,
  PROVIDER_NAME,
  SIGNED_OUT_COPY,
  SIGNED_OUT_PATH,
  SIGN_IN_COPY,
  WORKOS_START_PATH,
  autoStarts,
  countdownText,
  needsAcceptance,
  otherVariant,
  SIGNALS_TEXT,
  acceptanceText,
  signInErrorNotice,
  signOutDestination,
  signOutOutcome,
  signUpLabel,
  signedInNotice,
  signedOut,
  startUrl,
  switchAccountUrl,
  type SignInVariant,
} from "./signInModel.ts";

// [variant, return_to, want]
const START_CASES: Array<[SignInVariant, string | null, string]> = [
  ["sign-in", null, WORKOS_START_PATH],
  ["sign-up", null, `${WORKOS_START_PATH}?screen_hint=sign-up`],
  ["sign-in", "/portal/orgs/new", `${WORKOS_START_PATH}?return_to=%2Fportal%2Forgs%2Fnew`],
  ["sign-up", "/portal/orgs/new", `${WORKOS_START_PATH}?screen_hint=sign-up&return_to=%2Fportal%2Forgs%2Fnew`],
  ["sign-up", "/portal/connect/abc", `${WORKOS_START_PATH}?screen_hint=sign-up&return_to=%2Fportal%2Fconnect%2Fabc`],
  // An unsafe return path is dropped, never forwarded.
  ["sign-up", "https://evil.example/", `${WORKOS_START_PATH}?screen_hint=sign-up`],
  ["sign-in", "/portal/../x", WORKOS_START_PATH],
  ["sign-in", "/portal/orgs?x=1", WORKOS_START_PATH],
];
for (const [variant, back, want] of START_CASES) {
  test(`startUrl(${variant}, ${back}) -> ${want}`, () => {
    assert.equal(startUrl(variant, back), want);
  });
}

test("screen_hint is sent only for a sign-up", () => {
  for (const v of ["sign-in", "sign-up"] as const) {
    const q = new URLSearchParams(startUrl(v, null).split("?")[1] ?? "");
    assert.equal(q.get("screen_hint"), v === "sign-up" ? "sign-up" : null);
  }
});

test("each variant offers the other, and the sign-in page shows Create an account", () => {
  assert.equal(otherVariant("sign-in"), "sign-up");
  assert.equal(otherVariant("sign-up"), "sign-in");
  assert.equal(SIGN_IN_COPY["sign-in"].otherAction, "Create an account");
  assert.equal(SIGN_IN_COPY["sign-up"].primary, "Create an account");
  assert.equal(SIGN_IN_COPY["sign-in"].title, "Sign in to superbased");
  // The retired invisible line is gone.
  for (const v of Object.values(SIGN_IN_COPY)) {
    assert.doesNotMatch(JSON.stringify(v), /The same button creates your account/);
  }
});

test("only the create-an-account entry leaves for the provider by itself, and never when it records an acceptance", () => {
  assert.equal(autoStarts("sign-up", false), true);
  assert.equal(autoStarts("sign-in", false), false);
  // v1.49.2 lead ruling: a new account's acceptance needs a click.
  assert.equal(autoStarts("sign-up", true), false);
  assert.equal(autoStarts("sign-in", true), false);
});

test("a sign-up records an acceptance when the server names documents or the list", () => {
  const docs = [{ doc: "terms", version: "2026-12-03", title: "Terms of Service", url: "https://superbased.app/terms" }];
  assert.equal(needsAcceptance(docs, "terms:2026-12-03"), true);
  assert.equal(needsAcceptance(docs, null), true);
  assert.equal(needsAcceptance([], "terms:2026-12-03"), true);
  assert.equal(needsAcceptance([], null), false);
  assert.equal(needsAcceptance([], ""), false);
});

test("a button that starts a sign-up carrying the acceptance says the person accepts", () => {
  assert.equal(signUpLabel(true), ACCEPT_AND_CREATE);
  assert.match(signUpLabel(true), /^Accept/);
  assert.equal(signUpLabel(false), SIGN_IN_COPY["sign-up"].primary);
  assert.doesNotMatch(signUpLabel(false), /Accept/);
});

test("the sign-up entry counts down ten seconds, naming where it goes", () => {
  assert.equal(AUTO_START_SECONDS, 10);
  assert.equal(countdownText(10), "Opening the WorkOS sign-up page in 10 seconds");
  assert.equal(countdownText(1), "Opening the WorkOS sign-up page in 1 second");
  assert.equal(countdownText(0.4), "Opening the WorkOS sign-up page in 1 second");
  assert.equal(countdownText(0), "Opening the WorkOS sign-up page now");
  assert.equal(countdownText(-3), "Opening the WorkOS sign-up page now");
  assert.equal(COUNTDOWN_ACTIONS.now, "Continue now");
  assert.equal(COUNTDOWN_ACTIONS.stay, "Stay on this page");
});

test("both entries say the next page is the sign-in service's", () => {
  for (const v of Object.values(SIGN_IN_COPY)) {
    assert.match(v.provider, new RegExp(PROVIDER_NAME));
    assert.match(v.provider, /back here/);
  }
});

test("a code the callback sends back explains itself; anything else shows nothing", () => {
  for (const code of ["transaction_missing", "state_mismatch", "transaction_invalid", "code_rejected"]) {
    const n = signInErrorNotice(`?signin_error=${code}`);
    assert.equal(n?.title, "Sign in again.");
    assert.match(n?.body ?? "", /your account is ready|it is ready/);
  }
  assert.equal(signInErrorNotice("?signin_error=provider_error")?.title, "Sign-in was cancelled.");
  // S3: a step-up on a session that ended meanwhile lands here.
  assert.equal(signInErrorNotice("?signin_error=session_ended")?.title, "Your session ended.");
  assert.match(signInErrorNotice("?signin_error=session_ended")?.body ?? "", /nothing was changed/);
  assert.equal(signInErrorNotice(""), null);
  assert.equal(signInErrorNotice("?signin_error=internal"), null);
  assert.equal(signInErrorNotice("?signin_error=toString"), null);
  assert.equal(signInErrorNotice("?return_to=%2Fportal%2Fx"), null);
});

test("a sign-up start carries the accepted documents' list; a sign-in never does", () => {
  const accept = "terms:2026-12-03,privacy:4";
  assert.equal(
    startUrl("sign-up", null, accept),
    `${WORKOS_START_PATH}?screen_hint=sign-up&accept=terms%3A2026-12-03%2Cprivacy%3A4`,
  );
  assert.equal(startUrl("sign-in", null, accept), WORKOS_START_PATH);
  assert.equal(startUrl("sign-up", null, null), `${WORKOS_START_PATH}?screen_hint=sign-up`);
});

test("a sign-up start carries the page's nonce beside the list; a sign-in never does", () => {
  const accept = "terms:2026-12-03,privacy:4";
  assert.equal(
    startUrl("sign-up", null, accept, "n0nce"),
    `${WORKOS_START_PATH}?screen_hint=sign-up&accept=terms%3A2026-12-03%2Cprivacy%3A4&accept_nonce=n0nce`,
  );
  assert.equal(startUrl("sign-in", null, accept, "n0nce"), WORKOS_START_PATH);
  // No list, no nonce: the nonce only ever rides with the documents.
  assert.equal(startUrl("sign-up", null, null, "n0nce"), `${WORKOS_START_PATH}?screen_hint=sign-up`);
});

test("the acceptance line names each document with its version", () => {
  const docs = [
    { doc: "terms", version: "2026-12-03", title: "Terms of Service", url: "https://superbased.app/terms" },
    { doc: "privacy", version: "3", title: "Privacy Policy", url: "https://superbased.app/privacy" },
  ];
  assert.equal(
    acceptanceText(docs),
    "By creating an account you accept the Terms of Service (2026-12-03) and Privacy Policy (version 3).",
  );
  assert.equal(acceptanceText([]), "");
  assert.match(SIGNALS_TEXT, /network prefix/);
  // The prefix is kept and sent unhashed: the copy must not say hashed.
  assert.doesNotMatch(SIGNALS_TEXT, /hash/i);
  assert.match(SIGNALS_TEXT, /browser family/);
  assert.match(SIGNALS_TEXT, /90 days/);
  assert.match(SIGNALS_TEXT, /free-trial abuse/);
});

test("a sign-up refused for want of the acceptance explains the step", () => {
  const n = signInErrorNotice("?signin_error=acceptance_required");
  assert.match(n?.body ?? "", new RegExp(ACCEPT_AND_CREATE));
});

// --- sign-out (PORTAL-LOGOUT-1) ---------------------------------------------

test("signedOut reads signed_out=1 only", () => {
  assert.equal(signedOut("?signed_out=1"), true);
  assert.equal(signedOut("?signed_out=0"), false);
  assert.equal(signedOut(""), false);
  assert.equal(signedOut("?signin_error=state_mismatch"), false);
});

test("switching account starts a sign-in with reauth=1", () => {
  assert.equal(switchAccountUrl(null), `${WORKOS_START_PATH}?reauth=1`);
  assert.equal(switchAccountUrl("/portal/orgs/new"), `${WORKOS_START_PATH}?reauth=1&return_to=%2Fportal%2Forgs%2Fnew`);
  assert.equal(switchAccountUrl("https://evil.example/"), `${WORKOS_START_PATH}?reauth=1`);
});

// [logout_url, want]
const SIGN_OUT_CASES: Array<[string | null | undefined, string]> = [
  [
    "https://api.workos.com/user_management/sessions/logout?session_id=session_1&return_to=https%3A%2F%2Fcloud.superbased.app%2Fportal%2F%3Fsigned_out%3D1",
    "https://api.workos.com/user_management/sessions/logout?session_id=session_1&return_to=https%3A%2F%2Fcloud.superbased.app%2Fportal%2F%3Fsigned_out%3D1",
  ],
  [undefined, SIGNED_OUT_PATH],
  [null, SIGNED_OUT_PATH],
  ["", SIGNED_OUT_PATH],
  ["javascript:alert(1)", SIGNED_OUT_PATH],
  ["http://api.workos.com/user_management/sessions/logout", SIGNED_OUT_PATH],
  ["https://user:pass@api.workos.com/x", SIGNED_OUT_PATH],
  ["/relative", SIGNED_OUT_PATH],
];
for (const [logoutUrl, want] of SIGN_OUT_CASES) {
  test(`signOutDestination(${String(logoutUrl)})`, () => {
    assert.equal(signOutDestination(logoutUrl), want);
  });
}

test("the signed-out page offers a different account", () => {
  assert.equal(SIGNED_OUT_COPY.title, "Signed out");
  assert.match(SIGNED_OUT_COPY.switchAccount, /different account/);
});

test("a forced sign-in the provider did not ask for, and a different account, explain themselves (r4 S1)", () => {
  const n = signInErrorNotice("?signin_error=reauth_not_performed");
  assert.match(n?.title ?? "", new RegExp(`${PROVIDER_NAME} did not ask you to sign in again`));
  assert.match(n?.body ?? "", /Sign out/);
  assert.match(n?.body ?? "", new RegExp(`signs you out of ${PROVIDER_NAME}`));
  assert.equal(signInErrorNotice("?signin_error=reauth_mismatch")?.title, "That was a different account.");
  assert.match(signInErrorNotice("?signin_error=reauth_mismatch")?.body ?? "", /nothing was changed/);
});

test("only the codes a signed-in browser is sent back with are signed-in notices", () => {
  const n = signedInNotice("?signin_error=reauth_not_performed");
  assert.ok(n);
  assert.equal(n.signOutFirst, true);
  assert.equal(n.title, signInErrorNotice("?signin_error=reauth_not_performed")?.title);
  assert.equal(signedInNotice("?signin_error=reauth_mismatch")?.signOutFirst, false);
  for (const code of ["session_ended", "transaction_missing", "provider_error", "internal", "toString"]) {
    assert.equal(signedInNotice(`?signin_error=${code}`), null, code);
  }
  assert.equal(signedInNotice(""), null);
});

test("a forced leg the console cannot sign out of does not promise the sign-out ends it (r5 nit)", () => {
  const n = signedInNotice("?signin_error=reauth_not_performed_no_signout");
  assert.ok(n);
  // The sign-out cannot end the provider's session, so it is not the first
  // action, and the copy does not say it signs you out of the provider.
  assert.equal(n.signOutFirst, false);
  assert.match(n.title, new RegExp(`${PROVIDER_NAME} did not ask you to sign in again`));
  assert.doesNotMatch(n.body, new RegExp(`signs you out of ${PROVIDER_NAME}`));
  assert.match(n.body, /cannot end that/);
  assert.match(n.body, /close every window of this browser/);
});

test("a sign-out from a notice that failed stays, and one that worked leaves (r5 nit)", async () => {
  assert.deepEqual(await signOutOutcome(async () => null), { destination: SIGNED_OUT_PATH });
  assert.deepEqual(await signOutOutcome(async () => "https://auth.example/logout?session_id=s"), {
    destination: "https://auth.example/logout?session_id=s",
  });
  // Before the fix a failed sign-out still went to the signed-out page,
  // which says it signed out, with the provider's session untouched.
  const failed = await signOutOutcome(async () => {
    throw new Error("network down");
  });
  assert.ok("error" in failed);
  assert.match(failed.error, /network down/);
  assert.match(failed.error, /still signed in/);
});
