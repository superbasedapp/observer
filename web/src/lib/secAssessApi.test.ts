import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import {
  apiAccountsHelp,
  apiTokenWords,
  apiTokenGoes,
  changeOpsWords,
  API_TOKEN_HOME_WORDS,
  API_TOKEN_GOES,
  API_CHECK_WORDS,
  API_FORM_EMPTY,
  API_RECORD_HELP,
  API_STATE_WORDS,
  API_TICK_WORDS,
  API_TOKENS_ONLY,
  API_WILL_WORDS,
  apiAccountClearBody,
  apiAccountLine,
  apiAccountProblem,
  apiAccountSaveBody,
  apiLaunchBody,
  apiPlanPath,
  apiRunProgress,
  apiRunTally,
  apiRunWhere,
  apiStateTone,
  apiTally,
  apiTallyLine,
  type ApiAccountDraft,
} from "./secAssessApi.ts";

// The pure part of the API access test (lane A5): the launch carries no token, a
// token is put in a request only by a save, the account line reads as a label and
// "token held in the system keychain" or the file words, and no sentence reads as a clearance.

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));
const TOKEN = "sbo-test-token-0123456789abcdef";

test("the launch body and the plan path carry no token and only the typed fields", () => {
  const form = { ...API_FORM_EMPTY, file: "openapi.yaml", base: "http://127.0.0.1:8080", tick: true, records: { "GET /orders/{id}": " 7 ", empty: "  " } };
  const body = JSON.stringify(apiLaunchBody("abcd1234", "run1", form));
  assert.ok(body.includes('"records":{"GET /orders/{id}":"7"}'));
  assert.ok(body.includes('"tick":true'));
  assert.doesNotMatch(body, /token/i);
  const path = apiPlanPath("abcd1234", form, "k1");
  assert.ok(path.startsWith("/api/security/assessments/plan?"));
  assert.doesNotMatch(path, /token/i);
  assert.ok(!path.includes("empty"));
});

test("a token is in a save body and nowhere else", () => {
  const draft = { label: "alice", kind: "bearer" as const, header: "ignored", token: TOKEN };
  assert.ok(JSON.stringify(apiAccountSaveBody("p", "a", draft)).includes(TOKEN));
  assert.equal(apiAccountSaveBody("p", "a", draft).header, "");
  assert.ok(!JSON.stringify(apiAccountClearBody("p", "a")).includes(TOKEN));
  assert.ok(!apiAccountLine({ label: "alice", kind: "bearer" }).includes(TOKEN));
  assert.equal(apiAccountLine({ label: "alice", kind: "bearer", home: "keychain" }), "alice, bearer token, token held in the system keychain");
  assert.equal(apiAccountLine({ label: "svc", kind: "header", header: "X-Api-Key", home: "file" }), "svc, API key in X-Api-Key, token held in an owner-only file in Observer's data folder");
  // A record that does not say where the token is kept never claims a keychain.
  assert.equal(apiAccountLine({ label: "old", kind: "bearer" }), "old, bearer token, token held outside this record");
});

test("an account draft is refused with a reason until it can be saved", () => {
  const ok: ApiAccountDraft = { label: "alice", kind: "bearer", header: "", token: TOKEN };
  const rows: [Partial<ApiAccountDraft>, boolean][] = [
    [{}, false],
    [{ label: "" }, true],
    [{ label: "a b" }, true],
    [{ token: "" }, true],
    [{ token: "two words" }, true],
    [{ kind: "header" }, true],
    [{ kind: "header", header: "X-Api-Key" }, false],
  ];
  for (const [over, refused] of rows) assert.equal(apiAccountProblem({ ...ok, ...over }) !== "", refused, JSON.stringify(over));
});

test("the tally counts every state and never calls a check a pass", () => {
  const results = [
    { op: "a", check: "no_login", state: "found", words: "w" },
    { op: "b", check: "bola", state: "clear", words: "w" },
    { op: "c", check: "bola", state: "not_checked", words: "w" },
    { op: "d", check: "all", state: "skipped", words: "w" },
    { op: "e", check: "no_login", state: "not_applicable", words: "w" },
  ];
  const t = apiTally(results);
  assert.deepEqual(t, { found: 1, clear: 1, not_checked: 1, skipped: 1, not_applicable: 1 });
  assert.equal(apiStateTone("found"), "danger");
  assert.equal(apiStateTone("not_checked"), "warn");
  assert.equal(apiStateTone("clear"), "success");
  assert.equal(apiTallyLine(t), "1 found, 1 with no mistake in the recorded answers, 1 not checked, 1 skipped, 1 do not apply.");
});

test("no sentence of the API access test reads as a clearance, and none says verified or confirmed", () => {
  const sentences = [
    apiAccountsHelp("keychain"),
    apiAccountsHelp("file"),
    apiAccountsHelp(undefined),
    API_RECORD_HELP,
    API_TICK_WORDS,
    API_TOKENS_ONLY,
    ...Object.values(API_TOKEN_HOME_WORDS),
    ...Object.values(API_TOKEN_GOES),
    apiTokenWords(undefined),
    changeOpsWords(1),
    changeOpsWords(2),
    ...Object.values(API_CHECK_WORDS),
    ...Object.values(API_STATE_WORDS),
    ...Object.values(API_WILL_WORDS),
    apiRunWhere({ spec: "openapi.yaml", base: "http://127.0.0.1:8080", ops: 9 }),
    apiRunProgress(10, 400, true),
    apiRunProgress(10, 400, false),
    apiRunTally({ spec: "s", base: "b", ops: 1, max_requests: 400, found: 3, clear: 5, not_checked: 1 }),
  ];
  for (const s of sentences) {
    assert.doesNotMatch(s, BANNED, s);
    assert.doesNotMatch(s, /—/, s);
  }
});

test("where a token is kept is said by the store that holds it, and a file store never reads as a keychain", () => {
  assert.equal(apiTokenWords("keychain"), "token held in the system keychain");
  assert.equal(apiTokenWords("file"), "token held in an owner-only file in Observer's data folder");
  assert.doesNotMatch(apiTokenWords("file"), /keychain/);
  assert.match(apiTokenGoes("file"), /owner-only file in Observer's data folder/);
  assert.doesNotMatch(apiTokenGoes("file"), /goes into this machine's system keychain/);
  assert.match(apiAccountsHelp("file"), /^Paste a token or key for each test account\. It goes into an owner-only file/);
  assert.match(apiAccountsHelp("keychain"), /It goes into this machine's system keychain, and is never shown again/);
});

test("the operations that change data agree in number", () => {
  assert.equal(changeOpsWords(1), "1 operation in the file changes data");
  assert.equal(changeOpsWords(2), "2 operations in the file change data");
  assert.equal(changeOpsWords(0), "0 operations in the file change data");
});
