// Pins the daemon-restart question's copy (restartConfirm.ts) for each probe
// outcome: what a restart does, the live proxy count, and, only when a
// session is routing through the daemon, whether it notices: with the proxy
// socket handed over (L-168) it does not; without, a request may drop and
// the dialog says how to avoid that. Also the Health card's one line
// (restartCardNote, v1.49.2 N10).
import { test } from "node:test";
import assert from "node:assert/strict";
import { probeUnsavedLive, restartCardNote, restartConfirmBody } from "./restartConfirm.ts";

test("a routed session on a daemon that hands its socket over is told it should not notice", () => {
  const body = restartConfirmBody("This applies your pending config changes.", { available: true, proxy_recent_requests: 3, listener_handover: true });
  assert.equal(body[0], "This applies your pending config changes.");
  assert.match(body[1], /shuts down gracefully and starts again in place/);
  assert.match(body[2], /3 requests in the last minute/);
  assert.match(body[2], /keeps its port open across the restart/);
  assert.match(body[2], /requests in flight finish first \(up to 30 seconds\)/);
  assert.match(body[2], /new ones wait for the new process/);
  assert.equal(body.length, 3);
  assert.ok(!/drop/.test(body.join(" ")));
});

test("a routed session on a daemon that cannot hand over gets the drop, the advice and the route note", () => {
  const body = restartConfirmBody("lead", { available: true, proxy_recent_requests: 3, listener_handover: false });
  assert.match(body[2], /3 requests in the last minute/);
  assert.match(body[2], /may drop a proxied request in flight/);
  assert.match(body[3], /restart between turns/);
  assert.match(body[3], /proxy routes it wrote come off until the new process answers and are put back then/);
  // v1.49.2 N5: a stop leaves routes the organization maintains on, and all
  // of them when the posture cannot be read (internal/service/stoproutes.go).
  assert.match(body[3], /Routes your organization maintains on this machine stay on, as do all of them when that cannot be read\./);
  // Retired claims: the dashboard restart takes routes off when it cannot
  // hand over, and the service verb restarts the same way.
  assert.ok(!body.join(" ").includes("does not take the proxy route off"));
  assert.ok(!body.join(" ").includes("route off, restart, route on"));
  // The source checkout's script is never offered: users do not have it.
  assert.ok(!body.join(" ").includes("restart-daemon.sh"));
});

test("an older daemon that does not report the hand-over gets the drop and the advice only", () => {
  const body = restartConfirmBody("lead", { available: true, proxy_recent_requests: 2 });
  assert.match(body[2], /may drop a proxied request in flight/);
  assert.equal(body[3], "To avoid that, restart between turns: the new process answers in about a second.");
  assert.equal(body.length, 4);
});

test("one request is singular", () => {
  const body = restartConfirmBody("lead", { available: true, proxy_recent_requests: 1 });
  assert.match(body[2], /\(1 request in the last minute\)/);
});

test("no traffic says no session should notice and names no command", () => {
  const body = restartConfirmBody("lead", { available: true, proxy_recent_requests: 0 });
  assert.equal(body.length, 3);
  assert.match(body[2], /no coding session should notice/);
  assert.ok(!body.join(" ").includes("observer service restart"));
});

test("an unavailable probe falls back to the generic warning", () => {
  const body = restartConfirmBody("lead", null);
  assert.equal(body.length, 3);
  assert.match(body[2], /may drop one in-flight request/);
});

test("an unsaved live change is named right after the lead", () => {
  const body = restartConfirmBody("lead", { available: true, proxy_recent_requests: 0 }, ["The admission policy was not saved."]);
  assert.equal(body[0], "lead");
  assert.equal(body[1], "The admission policy was not saved.");
  assert.match(body[2], /shuts down gracefully/);
  assert.equal(body.length, 4);
});

test("probeUnsavedLive reports only routes that say live_unsaved, and ignores failures", async () => {
  const lines = await probeUnsavedLive(async (path) => {
    assert.equal(path, "/api/obs/admission/status");
    return { live_unsaved: true };
  });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /admission policy .* was not saved, so this restart drops it/);
  assert.deepEqual(await probeUnsavedLive(async () => ({ live_unsaved: false })), []);
  assert.deepEqual(await probeUnsavedLive(async () => ({})), []);
  assert.deepEqual(
    await probeUnsavedLive(async () => {
      throw new Error("api 404");
    }),
    [],
  );
});

test("restartCardNote says what the restart does to the proxy", () => {
  assert.match(restartCardNote({ available: true, listener_handover: true }), /keeps its port open: requests in flight finish first, and new ones wait/);
  assert.match(restartCardNote({ available: true, listener_handover: false }), /cannot keep its proxy port open .* may drop/);
  assert.equal(restartCardNote(null), "Restarts in place in about a second. A proxied request in flight may drop.");
  assert.equal(restartCardNote({ available: true }), restartCardNote(null));
  for (const st of [null, { available: true, listener_handover: true }, { available: true, listener_handover: false }]) {
    // The old shorthand is gone: plain words, no "+" or "~".
    assert.ok(!/[+~]/.test(restartCardNote(st)));
  }
});

test("a daemon that restarts by starting a new copy (native Windows, L-495) says so, with the moment the port closes", () => {
  const quiet = restartConfirmBody("lead", { available: true, proxy_recent_requests: 0, self_restart: "respawn", listener_handover: false });
  assert.match(quiet[1], /starts a new copy of itself with the same settings and log/);
  assert.match(quiet[1], /if it does not, the running one keeps going/);
  assert.match(quiet[2], /no coding session should notice/);
  const busy = restartConfirmBody("lead", { available: true, proxy_recent_requests: 4, self_restart: "respawn", listener_handover: false });
  assert.match(busy[2], /4 requests in the last minute/);
  // The order is the restart's own: the new copy takes the port, then the
  // old one finishes what it was serving (lead review of L-495).
  assert.match(busy[2], /The new copy takes the proxy port, then the old one finishes the requests it was serving \(up to 30 seconds\)/);
  assert.match(busy[2], /closes for a moment while it changes hands/);
  assert.doesNotMatch(busy[2], /finish first/);
  assert.match(busy[3], /restart between turns/);
  assert.match(busy[3], /routes your organization maintains on this machine stay on/);
  assert.ok(!busy.join(" ").includes("in place"));
  assert.match(restartCardNote({ available: true, self_restart: "respawn" }), /Starts a new copy of Observer and hands over once it serves/);
});
