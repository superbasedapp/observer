import { test } from "node:test";
import assert from "node:assert/strict";
import { migrateChangeWords, migrateNeeded, serviceManagerMissing, type ConfigMigrateReply } from "./cliTwinsMisc.ts";

// migrateChangeWords says each config migration change as `observer config
// migrate` does (cmd/observer writeMigrateChanges), including the retired
// list value v1.49.2 removes from [components] (D2-8) and a removed section
// such as [aggregate_share] (N9), with no doubled "removed".
test("migrateChangeWords renders every change kind like the CLI", () => {
  assert.equal(
    migrateChangeWords({ kind: "rename", from: "compression.code_graph.enabled", to: "codeintel.enabled", note: "renamed to codeintel.enabled" }),
    "compression.code_graph.enabled -> codeintel.enabled (renamed to codeintel.enabled)",
  );
  assert.equal(
    migrateChangeWords({ kind: "remove", from: "aggregate_share.enabled", note: "anonymous monthly totals retired in v1.49.1" }),
    "aggregate_share.enabled removed (anonymous monthly totals retired in v1.49.1)",
  );
  assert.equal(
    migrateChangeWords({ kind: "remove-item", from: "components.add", item: "egress.aggregate-share", note: "component retired in v1.49.1" }),
    "egress.aggregate-share removed from components.add (component retired in v1.49.1)",
  );
  assert.equal(migrateChangeWords({ kind: "stamp", from: "observer.config_version", note: "config_version = 7" }), "config_version = 7");
  assert.equal(migrateChangeWords({ kind: "remove", from: "a.b" }), "a.b removed");
});

test("migrateNeeded is true only for a dry run with changes on an existing file", () => {
  const base: ConfigMigrateReply = {
    path: "/c.toml", exists: true, dry_run: true, migrated: true, skipped: false, skip_reason: "",
    from_version: 6, to_version: 7, changes: [{ kind: "stamp", note: "config_version = 7" }],
  };
  assert.equal(migrateNeeded(base), true);
  assert.equal(migrateNeeded({ ...base, exists: false }), false);
  assert.equal(migrateNeeded({ ...base, skipped: true }), false);
  assert.equal(migrateNeeded({ ...base, changes: [] }), false);
});

// v1.49.2 N5: no service manager is a 200 answer with available=false, so
// the Health card says it plainly and the browser logs no error.
test("serviceManagerMissing reads the status answer's availability", () => {
  const cap = { command: "systemctl --user status observer", output: "", exit_code: 0 };
  assert.equal(serviceManagerMissing({ ...cap, available: false, code: "no_service_manager", reason: "no supported service manager on this host" }), true);
  assert.equal(serviceManagerMissing({ ...cap, available: true }), false);
  assert.equal(serviceManagerMissing(cap), false, "an older daemon's capture has no field");
  assert.equal(serviceManagerMissing(null), false);
});
