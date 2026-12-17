// Pins the frame's Restart control (restartControl.ts, L-495): one test per
// row of RESTART_CONTROL_RULES, the ready hint by how the daemon restarts,
// and the failure report that stops the reconnect overlay.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  REMOTE_RESTART_REASON,
  RESTART_COMMAND,
  RESTART_CONTROL_RULES,
  restartBodyText,
  restartControlView,
  restartFailureSince,
  restartHint,
  restartRefusalText,
  type RestartControlInput,
} from "./restartControl.ts";

const base: RestartControlInput = { remote: false, status: { available: true }, pending: false, restarting: false };

test("every rule has a case here", () => {
  assert.deepEqual(
    RESTART_CONTROL_RULES.map((r) => r.name),
    ["restarting", "remote view", "this dashboard cannot restart the daemon", "a saved setting needs a restart", "ready"],
  );
});

test("restarting: the control says so and offers nothing", () => {
  const v = restartControlView({ ...base, restarting: true, pending: true, remote: true });
  assert.equal(v.kind, "restarting");
  assert.equal(v.label, "Restarting");
});

test("remote view: no restart, the reason and the command for the machine", () => {
  const v = restartControlView({ ...base, remote: true, status: null });
  assert.equal(v.kind, "unavailable");
  assert.equal(v.reason, REMOTE_RESTART_REASON);
  assert.equal(v.command, RESTART_COMMAND);
});

test("the standalone dashboard (or a refusal): the daemon's own reason and command", () => {
  const v = restartControlView({
    ...base,
    status: { available: false, unavailable_reason: "this dashboard runs on its own", unavailable_command: "observer restart" },
  });
  assert.equal(v.kind, "unavailable");
  assert.equal(v.label, "Restart");
  assert.equal(v.reason, "this dashboard runs on its own");
  assert.equal(v.command, "observer restart");
  const managed = restartControlView({
    ...base,
    pending: true,
    status: { available: false, unavailable_reason: "your organization maintains the routes", unavailable_command: "observer restart --keep-routes" },
  });
  assert.equal(managed.kind, "unavailable");
  assert.equal(managed.label, "Restart needed");
  assert.equal(managed.command, "observer restart --keep-routes");
  const bare = restartControlView({ ...base, status: { available: false } });
  assert.equal(bare.command, RESTART_COMMAND);
  assert.match(bare.reason ?? "", /cannot restart Observer/);
});

test("a saved setting waiting: Restart needed", () => {
  const v = restartControlView({ ...base, pending: true });
  assert.equal(v.kind, "needed");
  assert.equal(v.label, "Restart needed");
  assert.equal(v.reason, undefined);
});

test("ready, also before the report is read", () => {
  assert.equal(restartControlView(base).kind, "ready");
  assert.equal(restartControlView({ ...base, status: null }).kind, "ready");
  assert.equal(restartControlView(base).label, "Restart");
});

test("the ready hint follows how the daemon restarts", () => {
  assert.match(restartHint({ available: true, listener_handover: true }), /stay connected/);
  assert.match(restartHint({ available: true, self_restart: "respawn", listener_handover: false }), /starts a new copy/);
  assert.match(restartHint(null), /about a second/);
});

test("restartFailureSince: only a failure recorded since the click", () => {
  const click = Date.parse("2026-12-15T10:00:00Z");
  assert.equal(restartFailureSince({ available: true }, click), null);
  assert.equal(restartFailureSince(null, click), null);
  assert.equal(
    restartFailureSince({ available: true, last_restart_failure: { at: "2026-12-15T09:50:00Z", reason: "old" } }, click),
    null,
    "an earlier failure is not this restart's",
  );
  assert.equal(
    restartFailureSince({ available: true, last_restart_failure: { at: "2026-12-15T10:00:05Z", reason: "the new copy did not bind the proxy port" } }, click),
    "the new copy did not bind the proxy port",
  );
  assert.equal(
    restartFailureSince({ available: true, last_restart_failure: { at: "2026-12-15T09:59:59.500Z", reason: "rounded" } }, click),
    "rounded",
    "a second of rounding is allowed",
  );
  assert.equal(restartFailureSince({ available: true, last_restart_failure: { at: "garbage", reason: "x" } }, click), null);
});

test("restartRefusalText: the reason as a sentence and the command for the machine", () => {
  assert.equal(
    restartRefusalText("this daemon cannot restart itself on this platform", "observer restart"),
    "This daemon cannot restart itself on this platform. Run observer restart on the machine.",
  );
  assert.equal(
    restartRefusalText("This dashboard runs on its own (observer dashboard), not inside the daemon, so it cannot restart the daemon.", undefined),
    "This dashboard runs on its own (observer dashboard), not inside the daemon, so it cannot restart the daemon. Run observer restart on the machine.",
  );
  assert.equal(restartRefusalText(undefined, ""), "This dashboard cannot restart Observer. Run observer restart on the machine.");
});

test("restartBodyText: the daemon's 501 refusal in plain words, never the raw API line", () => {
  // The refusal of a respawning daemon whose organization maintains the routes.
  assert.equal(
    restartBodyText('{"command":"observer restart --keep-routes","error":"your organization maintains this machine\'s proxy routes; run the command below between AI turns"}'),
    "Your organization maintains this machine's proxy routes; run the command below between AI turns. Run observer restart --keep-routes on the machine.",
  );
  // The standalone dashboard's refusal (written by http.Error, a trailing newline).
  assert.match(restartBodyText('{"error":"This dashboard runs on its own (observer dashboard).","command":"observer restart"}\n') ?? "", /^This dashboard runs on its own \(observer dashboard\)\. Run observer restart on the machine\.$/);
  // Another refusal: its own words.
  assert.equal(restartBodyText('{"error":"config would not load: bad key"}'), "config would not load: bad key");
  assert.equal(restartBodyText('{"error":"x","detail":"the detail"}'), "the detail");
  // Nothing to read: the caller words it.
  assert.equal(restartBodyText("not json"), null);
  assert.equal(restartBodyText("{}"), null);
  assert.equal(restartBodyText("null"), null);
});
