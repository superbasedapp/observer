// w4bHurdles.test.ts pins the fresh-machine fixes of 2026-12-02 (W4b): a
// hosted row waiting on the person's agreement is choosable, a box launch
// needs no install on this machine, the SandHold row names its node's
// tiers, and closing a running guided install's pill does not kill it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { consentChoosable, isolationOptions, rowIsolationLabel, unavailableRows } from "./sandboxIsolation.ts";
import { boxOnlyLaunch, consentRowChoosable, sandboxDisabledReason } from "./newTerminalSandbox.ts";
import { closeReapsSession, closeWords } from "./launchStatus.ts";
import type { SandboxAvailability, SandboxBackendAvail } from "./types.ts";

const sandhold = (over: Partial<SandboxBackendAvail> = {}): SandboxBackendAvail =>
  ({ id: "sandhold", label: "SandHold (your node)", class: "process", location: "remote", maturity: "beta", available: false, verdict: "consent_required", reason: "no recorded consent for this provider", ...over }) as SandboxBackendAvail;

const probe = (rows: SandboxBackendAvail[]): SandboxAvailability =>
  ({ available: false, verdict: "consent_required", backends: rows, tools: { opencode: { available: true } } }) as unknown as SandboxAvailability;

test("a consent_required hosted row is choosable and not listed as unavailable", () => {
  assert.equal(consentChoosable(sandhold()), true);
  assert.equal(consentChoosable(sandhold({ location: "local" })), false);
  assert.equal(consentChoosable(sandhold({ verdict: "credential_missing" })), false);
  const p = probe([sandhold()]);
  const row = isolationOptions(p).find((o) => o.id === "sandhold");
  assert.equal(row?.disabled, false);
  assert.equal(row?.needsConsent, true);
  assert.deepEqual(unavailableRows(p), []);
  assert.equal(consentRowChoosable(p), true);
  assert.equal(sandboxDisabledReason("opencode", p), null);
});

test("the SandHold row names the tiers its node offers, not its floor class", () => {
  assert.equal(rowIsolationLabel(sandhold()), "process sandbox");
  assert.equal(rowIsolationLabel(sandhold({ tiers: [{ tier: "shielded", title: "Shielded" }] })), "Shielded");
  assert.equal(
    rowIsolationLabel(sandhold({ tiers: [{ tier: "process", title: "Process" }, { tier: "shielded", title: "Shielded" }, { tier: "sealed", title: "Sealed" }] })),
    "Process, Shielded or Sealed (the profile chooses)",
  );
});

test("a box launch is a sandboxed launch into a hosted row", () => {
  assert.equal(boxOnlyLaunch(true, false, { location: "remote" }), true);
  assert.equal(boxOnlyLaunch(true, false, { location: "local" }), false);
  assert.equal(boxOnlyLaunch(false, false, { location: "remote" }), false);
  assert.equal(boxOnlyLaunch(true, true, { location: "remote" }), false);
});

test("closing a running guided install only hides it", () => {
  assert.equal(closeReapsSession("t1", "t1", "open"), false);
  assert.equal(closeReapsSession("t1", "t1", "reconnecting"), false);
  assert.equal(closeReapsSession("t1", "t1", "exited"), true);
  assert.equal(closeReapsSession("t1", "t2", "open"), true);
  assert.equal(closeReapsSession("t1", undefined, "open"), true);
});

test("closing a running guided install says it keeps installing, and needs no Stop? (S4)", () => {
  const hide = closeWords("opencode", "open", true);
  assert.match(hide.tip, /keeps running in the background/);
  assert.equal(hide.confirm, false);
  const stop = closeWords("opencode", "open", false);
  assert.equal(stop.tip, "Stop the running process and close");
  assert.equal(stop.confirm, true);
  assert.equal(stop.note, "Ends the running opencode process.");
  assert.deepEqual(closeWords("opencode", "exited", false), { tip: "Close", confirm: false, note: "Ends the running opencode process." });
});
