import { test } from "node:test";
import assert from "node:assert/strict";
import { changeLine, keptLines, offerUndo, offerUse, useBody, useList, useRefusal, type SandholdUseView } from "./sandholdUse.ts";

const fresh: SandholdUseView = {
  in_use: false,
  changes: [
    { setting: "components: terminals.sandbox.sandhold", label: "Turn on SandHold sandboxes (the component)", from: "off", to: "on" },
    { setting: "terminal.sandbox.backends", label: "Put SandHold first in the sandbox backends, so New Terminal starts on it", from: "[bwrap]", to: "[sandhold, bwrap]" },
  ],
  fingerprint: "fp-use",
  can_undo: false,
  undo: [],
};

test("a fresh install offers Use SandHold with its list, not the undo", () => {
  assert.equal(offerUse(fresh), true);
  assert.equal(offerUndo(fresh), false);
  assert.deepEqual(useList(fresh, "use"), { changes: fresh.changes, fingerprint: "fp-use" });
  assert.equal(changeLine(fresh.changes[1]), "Put SandHold first in the sandbox backends, so New Terminal starts on it: [bwrap] to [sandhold, bwrap]");
  assert.equal(useBody("fp-use"), '{"fingerprint":"fp-use"}');
});

test("in use: the undo with its own fingerprint, no Use", () => {
  const inUse: SandholdUseView = { in_use: true, changes: [], can_undo: true, undo: [fresh.changes[0]], undo_fingerprint: "fp-undo" };
  assert.equal(offerUse(inUse), false);
  assert.equal(offerUndo(inUse), true);
  assert.equal(useList(inUse, "undo").fingerprint, "fp-undo");
  // In use but set up by hand: nothing to undo.
  assert.equal(offerUndo({ ...inUse, can_undo: false, undo: [] }), false);
});

test("an organization that sets the backends: no button", () => {
  assert.equal(offerUse({ ...fresh, refused: "Your organization sets this machine's sandbox backends" }), false);
  assert.equal(offerUse(null), false);
});

test("a refusal reads the daemon's error and fix", () => {
  assert.deepEqual(useRefusal('{"error":"An AI agent asked","fix":"Press it yourself.","code":"agent_initiated"}'), {
    message: "An AI agent asked",
    fix: "Press it yourself.",
    code: "agent_initiated",
  });
  assert.deepEqual(useRefusal("forbidden: missing token\n"), { message: "forbidden: missing token" });
  assert.deepEqual(useRefusal(""), { message: "The change could not be made." });
});

test("changed again since: no longer in use, but the rest can still be put back (S3)", () => {
  const partly: SandholdUseView = { ...fresh, can_undo: true, undo: [fresh.changes[0]], undo_fingerprint: "fp-undo" };
  assert.equal(offerUndo(partly), true);
});

test("the kept settings each say why", () => {
  const v: SandholdUseView = {
    ...fresh,
    kept: ["terminal.sandbox.default_on", "the SandHold component"],
    kept_why: { "the SandHold component": "your organization manages this machine's components, so it stays on" },
  };
  assert.deepEqual(keptLines(v), [
    "terminal.sandbox.default_on",
    "the SandHold component (your organization manages this machine's components, so it stays on)",
  ]);
  assert.deepEqual(keptLines(fresh), []);
});
