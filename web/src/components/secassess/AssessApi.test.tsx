// Component test of the API access test's accounts and checks (security gap
// closure plan, lane A5), rendered with react-dom/server under node's test
// runner (no DOM). A click cannot be simulated here; what a save and a launch
// carry is pinned in src/lib/secAssessApi.test.ts and the Go end-to-end test of
// the routes (TestSecurityAssessAPITestE2E). These prove what a saved account
// shows (a label and the keychain words, never a value), that an empty slot
// offers a form whose token field is a password field, and that no sentence of
// either part reads as a clearance.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessApiAccounts } from "@/components/secassess/AssessApiAccounts";
import { clearanceRegExp, parseClearanceList } from "@/lib/secAssessBanned";
import { type ApiAccountRow } from "@/lib/secAssessApi";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function repoFile(rel: string): string {
  for (const f of [path.resolve(process.cwd(), "..", rel), path.resolve(process.cwd(), rel)]) {
    try {
      readFileSync(f);
      return f;
    } catch {
      // try the next place
    }
  }
  throw new Error(`${rel} is not found`);
}

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(repoFile("internal/secassess/testdata/clearance_words.json"), "utf8")));

const ROWS: ApiAccountRow[] = [
  { slot: "a", title: "Account a", need: "An ordinary account.", saved: true, label: "alice", kind: "bearer", home: "keychain" },
  { slot: "b", title: "Account b", need: "A second ordinary account.", saved: false },
  { slot: "admin", title: "Admin account (optional)", need: "An admin account.", saved: true, label: "root", kind: "header", header: "X-Api-Key", home: "file" },
];

function html(): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <AssessApiAccounts project="abcd1234" rows={ROWS} onChanged={() => undefined} />
    </MemoryRouter>,
  );
}

function text(h: string): string {
  return h.replace(/<[^>]*>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
}

test("a saved account reads as its label, its kind and the keychain words, with Replace and Remove and no form", () => {
  const h = html();
  const t = text(h);
  assert.ok(t.includes("alice, bearer token, token held in the system keychain"));
  assert.ok(t.includes("root, API key in X-Api-Key, token held in an owner-only file in Observer's data folder"));
  assert.match(h, /data-testid="assess-api-account-a-replace"/);
  assert.match(h, /data-testid="assess-api-account-admin-remove"/);
  assert.doesNotMatch(h, /data-testid="assess-api-account-a-token"/);
});

test("an empty slot offers the form, and its token field is a password field the browser does not fill", () => {
  const h = html();
  assert.match(h, /data-testid="assess-api-account-b-token"/);
  const field = h.match(/<input[^>]*data-testid="assess-api-account-b-token"[^>]*>/)?.[0] ?? "";
  assert.match(field, /type="password"/);
  assert.match(field, /autoComplete="new-password"|autocomplete="new-password"/i);
  assert.doesNotMatch(field, /value="[^"]+"/);
  assert.match(h, /data-testid="assess-api-account-b-save"/);
});

test("no sentence of the accounts part reads as a clearance", () => {
  assert.doesNotMatch(text(html()), BANNED);
});

test("accounts that hold one token are refused in plain words, with a jump to the accounts", () => {
  const refusal = { code: "accounts_same_token", words: "Accounts a and b hold the same token, so the app sees one person and a check of one account against the other would prove nothing. Give each account a token of its own." };
  const h = renderToStaticMarkup(
    <MemoryRouter>
      <AssessApiAccounts project="abcd1234" rows={ROWS} onChanged={() => undefined} refusal={refusal} buttons={{ focus_accounts: { run: () => undefined } }} />
    </MemoryRouter>,
  );
  const t = text(h);
  assert.match(h, /data-testid="assess-api-accounts-refusal"/);
  assert.ok(t.includes("Accounts a and b hold the same token"));
  assert.match(h, /data-fix="api_accounts_same_token"/);
  assert.match(h, /data-button="focus_accounts"/);
  assert.doesNotMatch(t, BANNED);
});
