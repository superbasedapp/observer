// Pure helpers of the Terminals > Sandboxes tab (lib/sandboxesTab.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  adviseBody,
  adviseReady,
  durationText,
  findingsText,
  networkForEgress,
  nodeError,
  PLAN_MIN_GAP_MS,
  PLAN_REFRESH_MS,
  placesGroups,
  planRefreshDue,
  planRefusedSince,
  runIsolationWords,
  sandboxesTabShape,
  statusText,
  tierForClass,
  withoutHiddenSandboxesTab,
  classWord,
  isolationWord,
  tierTitle,
  PLAN_AUTO_OFF,
  PLAN_AUTO_QUERY,
  planAutoOn,
  planAutoRefusal,
  planAutoResets,
  planAutoStops,
  type SandboxRun,
} from "./sandboxesTab.ts";
import { TERMINALS_TABS } from "./nodePageTabs.ts";

test("the Sandboxes tab is a governed Terminals tab, after Settings", () => {
  assert.deepEqual([...TERMINALS_TABS.ids], ["workspace", "settings", "sandboxes", "arena"]);
  assert.equal(TERMINALS_TABS.labels.sandboxes, "Sandboxes");
});

test("isolation and network read in SandHold's words", () => {
  assert.deepEqual(
    ["process", "container", "userspace_kernel", "hw_vm", "none", ""].map(tierForClass),
    ["Shared", "Shielded", "Sealed", "Vault", "", ""],
  );
  assert.deepEqual(["none", "proxy_only", "internet"].map(networkForEgress), ["None", "Limited", "Open"]);
  assert.equal(networkForEgress(undefined), "");
  assert.equal(tierTitle("vault"), "Vault");
});

const run = (over: Partial<SandboxRun>): SandboxRun => ({
  run_id: "r1",
  tool: "claude-code",
  kind: "fresh",
  launched_at: "2026-11-11T10:00:00Z",
  state: "ended",
  backend: "bwrap",
  isolation_class: "process",
  ...over,
});

test("findings show only what was recorded", () => {
  assert.equal(findingsText(run({})), "");
  assert.equal(findingsText(run({ refused: 1 })), "1 connection refused");
  assert.equal(findingsText(run({ refused: 3, refused_may_be_more: true })), "3 connections refused, maybe more");
  assert.equal(findingsText(run({ refused_may_be_more: true })), "connections may have been refused");
});

test("status and duration", () => {
  assert.equal(statusText(run({ exit_code: 0 })), "ended, exit 0");
  assert.equal(statusText(run({ state: "running" })), "running");
  assert.equal(statusText(run({ state: "abandoned" })), "lost (no live terminal)");
  assert.deepEqual([48, 840, 7500, undefined].map(durationText), ["48 s", "14 min", "2 h 5 min", ""]);
});

test("the advisor's answers", () => {
  assert.equal(adviseReady({ runs: "agent", trust: "", reach: [] }), false);
  assert.equal(adviseReady({ runs: "agent", trust: "generated", reach: [] }), true);
  assert.deepEqual(adviseBody({ runs: "tests", trust: "generated", reach: ["pypi"] }, " GitHub.com, github.com  api.example.com"), {
    runs: "tests",
    trust: "generated",
    reach: { packages: ["pypi"], hosts: ["github.com", "api.example.com"] },
  });
  assert.deepEqual(nodeError('{"error":"trust \\"maybe\\" is not one of the answers","fix":"say own"}'), {
    error: 'trust "maybe" is not one of the answers',
    fix: "say own",
  });
  assert.deepEqual(nodeError("plain text\n"), { error: "plain text" });
  assert.deepEqual(nodeError(""), { error: "the request failed" });
});

test("a run keeps its recorded class and tier: SandHold's words on a SandHold node", () => {
  assert.deepEqual(runIsolationWords({ isolation_class: "process", egress_tier: "internet", backend: "sandhold" }), {
    isolation: "Shared",
    network: "Open",
    title: "Observer class: process",
  });
  assert.equal(runIsolationWords({ isolation_class: "odd" }).isolation, "odd");
});

test("Places lists what runs here and folds other platforms", () => {
  const rows = [
    { id: "bwrap", available: false, verdict: "disabled_by_config", when_enabled_verdict: "" },
    { id: "apple", available: false, verdict: "unsupported_platform" },
    { id: "seatbelt", available: false, verdict: "disabled_by_config", when_enabled_verdict: "unsupported_platform" },
    { id: "oci", available: false, verdict: "module_inactive" },
    { id: "jail", available: true },
  ];
  const g = placesGroups(rows, (b) => (b.verdict === "module_inactive" ? "needs_module" : "x"));
  assert.deepEqual(g.here.map((b) => b.id), ["bwrap", "jail"]);
  assert.deepEqual(g.needsModule.map((b) => b.id), ["oci"]);
  assert.deepEqual(g.other.map((b) => b.id), ["apple", "seatbelt"]);
});

test("the plan box reads the node again after a refused launch, on show and every few minutes", () => {
  const refused = run({
    backend: "sandhold",
    state: "ended",
    launched_at: "2026-11-13T06:10:00Z",
    ended_at: "2026-11-13T06:10:02Z",
    end_reason: "launch_refused",
  });
  assert.equal(planRefusedSince([refused], "2026-11-13T06:00:00Z"), true);
  assert.equal(planRefusedSince([refused], "2026-11-13T06:11:00Z"), false, "read after the refusal");
  assert.equal(planRefusedSince([refused], undefined), true);
  assert.equal(planRefusedSince([{ ...refused, backend: "bwrap" }], "2026-11-13T06:00:00Z"), false, "not a SandHold run");
  assert.equal(planRefusedSince([{ ...refused, end_reason: "child_exit" }], "2026-11-13T06:00:00Z"), false, "ran and exited");
  assert.equal(planRefreshDue(0, PLAN_MIN_GAP_MS, true), true);
  assert.equal(planRefreshDue(1_000, 1_000 + PLAN_MIN_GAP_MS - 1, true), false, "focus and visibility fire together");
  assert.equal(planRefreshDue(0, PLAN_REFRESH_MS, false), false, "never while hidden");
  assert.ok(PLAN_REFRESH_MS >= 60_000 && PLAN_REFRESH_MS <= 10 * 60_000);
});

test("the tab's shape: compiled out or absent hides it, off and blocked notice, pending waits, else on", () => {
  const shape = (compiledIn: boolean, state: string | undefined, known: boolean, failed = false) =>
    sandboxesTabShape({ compiledIn, state, known, failed });
  // Compiled out: hidden whatever the state says.
  assert.equal(shape(false, "active", true), "hidden");
  assert.equal(shape(false, undefined, false), "hidden");
  // The component is not in this binary.
  assert.equal(shape(true, "absent", true), "hidden");
  // Installed but off (a fresh developer install), or blocked.
  assert.equal(shape(true, "available", true), "off");
  assert.equal(shape(true, "blocked", true), "blocked");
  // Still reading the state: nothing yet, never a spinner on a skipped read.
  assert.equal(shape(true, undefined, false), "pending");
  // Active, or a view without the row: the tab as it was.
  assert.equal(shape(true, "active", true), "on");
  assert.equal(shape(true, undefined, true), "on");
  // A failed read fails open to the tab, and says so.
  assert.equal(shape(true, undefined, false, true), "unread");
});

test("a hidden Sandboxes tab leaves the Terminals strip; the default tab stays Workspace", () => {
  const hidden = withoutHiddenSandboxesTab(TERMINALS_TABS, "hidden");
  assert.deepEqual([...hidden.ids], ["workspace", "settings", "arena"]);
  assert.equal(hidden.ids[0], "workspace");
  for (const s of ["off", "blocked", "pending", "unread", "on"] as const) {
    assert.equal(withoutHiddenSandboxesTab(TERMINALS_TABS, s), TERMINALS_TABS);
  }
});

test("local backends and runs read in Observer's class words, SandHold runs in its tiers", () => {
  assert.deepEqual(
    ["process", "container", "userspace_kernel", "hw_vm", "none", ""].map(classWord),
    ["Process sandbox", "Container", "User-space kernel", "Virtual machine", "", ""],
  );
  assert.equal(isolationWord("process", false), "Process sandbox");
  assert.equal(isolationWord("process", true), "Shared");
  assert.equal(runIsolationWords({ isolation_class: "process", backend: "bwrap" }).isolation, "Process sandbox");
  assert.equal(runIsolationWords({ isolation_class: "container", backend: "sandhold" }).isolation, "Shielded");
});

test("automatic plan reads: only once read, never for an org connection, stopped by the org refusal", () => {
  const on = { connected: true, via: "key", hasPlan: true, token: "t", stopped: false };
  assert.equal(planAutoOn(on), true);
  assert.equal(planAutoOn({ ...on, via: "env" }), true);
  assert.equal(planAutoOn({ ...on, via: "org" }), false, "an org connection's use is the organization's");
  assert.equal(planAutoOn({ ...on, hasPlan: false }), false, "not until the person read the plan");
  assert.equal(planAutoOn({ ...on, token: "" }), false);
  assert.equal(planAutoOn({ ...on, connected: false }), false);
  assert.equal(planAutoOn({ ...on, stopped: true }), false);
  assert.deepEqual(PLAN_AUTO_QUERY, { auto: "1" });
  assert.equal(planAutoStops(planAutoRefusal(JSON.stringify({ error: "x", code: PLAN_AUTO_OFF, org: true }))), true);
  assert.equal(planAutoStops({ plan: { org: true } }), true, "an org plan reached the tab");
  assert.equal(planAutoStops({ plan: { org: false } }), false);
  assert.equal(planAutoStops(planAutoRefusal(JSON.stringify({ error: "the node is down", code: "x" }))), false);
  assert.equal(planAutoStops(planAutoRefusal("not json")), false);
});

test("automatic plan reads: a place read again as a key connection lifts an org stop", () => {
  assert.equal(planAutoResets({ connected: true, via: "key" }), true, "reconnected with a key");
  assert.equal(planAutoResets({ connected: true, via: "env" }), true, "SANDHOLD_API_KEY");
  assert.equal(planAutoResets({ connected: true }), true);
  assert.equal(planAutoResets({ connected: true, via: "org" }), false, "still the organization's");
  assert.equal(planAutoResets({ connected: true, via: "key", problem: "the key is not in the store" }), false);
  assert.equal(planAutoResets({ connected: false, via: "key" }), false);
  assert.equal(planAutoResets(undefined), false, "a reload in flight keeps the stop");
  assert.equal(planAutoResets(null), false);
});
