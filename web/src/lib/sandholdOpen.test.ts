// Tests of the Open in SandHold words and checks (lib/sandholdOpen.ts): one
// sentence per connection kind, and the new tab goes only to the connected
// node's own portal.

import { test } from "node:test";
import assert from "node:assert/strict";
import { nodeCallNote, openHelp, openTarget, replaceNote } from "./sandholdOpen.ts";

const node = "https://node.example:48000";

test("the tab goes to the node's own portal only", () => {
  const a = { url: node + "/app/#/handoff?code=sbh_x", signed_in: true, node, via: "org" };
  assert.equal(openTarget(a, node), a.url);
  assert.equal(openTarget(a, node + "/"), a.url);
  assert.equal(openTarget({ ...a, url: "https://evil.example/app/" }, node), "");
  assert.equal(openTarget({ ...a, url: node + ".evil.example/app/" }, node), "");
  assert.equal(openTarget({ ...a, url: "javascript:alert(1)" }, node), "");
  assert.equal(openTarget(a, "file:///x"), "");
  assert.equal(openTarget(null, node), "");
});

test("an org connection names no key", () => {
  for (const s of [openHelp("org"), nodeCallNote("org", node), replaceNote("org")]) {
    assert.doesNotMatch(s, /the key (Observer|it) keeps/);
    assert.doesNotMatch(s, /revokes its key/);
  }
  assert.match(openHelp("org"), /short-lived token from your org/);
  assert.match(nodeCallNote("org", node), /short-lived token from your org/);
  assert.match(replaceNote("org"), /nothing to revoke/);
});

test("a key connection and an environment key say where the key is", () => {
  assert.match(openHelp("key"), /the key it keeps/);
  assert.match(nodeCallNote("key", node), /with the key Observer keeps/);
  assert.match(replaceNote("key"), /revokes its key/);
  assert.match(openHelp("env"), /SANDHOLD_API_KEY/);
  assert.match(nodeCallNote("env", node), /SANDHOLD_API_KEY/);
  assert.match(replaceNote("env"), /SANDHOLD_URL and SANDHOLD_API_KEY/);
});

test("no sentence tells a person to use SSH or an invite", () => {
  for (const via of ["key", "org", "env"]) {
    for (const s of [openHelp(via), nodeCallNote(via, node), replaceNote(via)]) {
      assert.doesNotMatch(s, /\bssh\b|invite/i);
    }
  }
});
