import { test } from "node:test";
import assert from "node:assert/strict";
import {
  APPS_ONLY_RULES,
  CODING_NAV_IDS,
  PAGE_GUIDANCE_RULES,
  appsOnlyState,
  appsOnlyStateLine,
  leaveAdmissionLines,
  linkedLineText,
  navHiddenIds,
  notInBuildStep,
  notInBuildWhy,
  pageGuidance,
  policiesSignInLine,
  servedAppPolicy,
  servedAppRoute,
  servedAppSdk,
  type PageGuidance,
  type PageGuidanceFacts,
} from "./appsSeam.ts";
import type { FirstRunApps, ServedApp } from "./firstRun.ts";

// ------------------------------------------------------------ nav

test("AI Apps shown with empty state when routes down: the nav hides nothing for the machine's own state", () => {
  // Contract 2.9: neither an inactive component nor AI Apps routes that do
  // not answer remove a page from the nav; only Messages on a node that is
  // not enrolled stays out (D-695).
  assert.deepEqual(navHiddenIds({ messagesShown: true }), []);
  assert.deepEqual(navHiddenIds({ messagesShown: false }), ["messages"]);
});

test("coding sections shown when inactive: the coding pages carry guidance, not a hide", () => {
  for (const id of CODING_NAV_IDS) {
    const g = pageGuidance({ navId: id, component: "capture.proxy", componentState: "available", appsOnly: false });
    assert.equal(g.kind, "switched_off", id);
  }
  assert.ok(!CODING_NAV_IDS.includes("overview"), "Overview is shared, never a coding-only page");
  assert.ok(!CODING_NAV_IDS.some((id) => id.startsWith("app-")), "no AI Apps page is a coding page");
});

// ------------------------------------------------------------ page guidance

const PAGE_CASES: { rule: string; facts: PageGuidanceFacts; want: PageGuidance }[] = [
  {
    rule: "AI Apps is not in this build",
    facts: { navId: "policies", component: "obs", componentState: "absent", appsOnly: false },
    want: { kind: "not_in_build", state: "apps_not_in_build" },
  },
  {
    rule: "another component is not in this build",
    facts: { navId: "routing", component: "proxy.routing", componentState: "absent", appsOnly: true },
    want: { kind: "not_in_build", state: "apps_not_in_build" },
  },
  {
    rule: "a coding page's component is off, in app-only mode",
    facts: { navId: "compression", component: "proxy.compression", componentState: "available", appsOnly: true },
    want: { kind: "switched_off", state: "coding_apps_only" },
  },
  {
    rule: "AI Apps is installed but off",
    facts: { navId: "policies", component: "obs", componentState: "available", appsOnly: false },
    want: { kind: "switched_off", state: "no_app_configured" },
  },
  {
    rule: "a component is installed but off",
    facts: { navId: "search", component: "compression.indexing", componentState: "blocked", appsOnly: false },
    want: { kind: "switched_off", state: "coding_off" },
  },
  {
    rule: "a coding page in app-only mode",
    facts: { navId: "sessions", component: "core", componentState: "active", appsOnly: true },
    want: { kind: "note", state: "coding_apps_only" },
  },
  {
    rule: "the page itself",
    facts: { navId: "sessions", component: "core", componentState: undefined, appsOnly: false },
    want: { kind: "none" },
  },
];

test("PAGE_GUIDANCE_RULES: one case per row, in table order", () => {
  assert.deepEqual(
    PAGE_CASES.map((c) => c.rule),
    PAGE_GUIDANCE_RULES.map((r) => r.name),
  );
  for (const c of PAGE_CASES) assert.deepEqual(pageGuidance(c.facts), c.want, c.rule);
});

test("a state that is still unknown shows the page (fail open)", () => {
  assert.deepEqual(pageGuidance({ navId: "routing", component: "proxy.routing", appsOnly: false }), { kind: "none" });
  assert.deepEqual(pageGuidance({ navId: "overview", component: "core", componentState: "active", appsOnly: true }), {
    kind: "none",
  });
});

test("notInBuildWhy names the missing piece", () => {
  assert.equal(notInBuildWhy("obs", "AI Apps"), undefined);
  assert.equal(notInBuildWhy("proxy.routing", "Model routing"), "Model routing isn't in this build.");
});

test("notInBuildStep: the Developer edition when it carries the component, else the editions that do", () => {
  assert.deepEqual(notInBuildStep("obs", []), {});
  assert.deepEqual(notInBuildStep("proxy.routing", ["developer", "full"]), {});
  assert.deepEqual(notInBuildStep("remote", ["full", "managed"]), {
    next: "Install an edition that includes it: full, managed.",
    command: "",
  });
  assert.equal(notInBuildStep("x", []).command, "");
});

// ------------------------------------------------------------ app-only switch

const apps = (over: Partial<FirstRunApps>): FirstRunApps =>
  ({
    in_build: true,
    component: "active",
    available: { available: true, text: "" },
    on: true,
    configured_on: true,
    hot_enable: true,
    receiver: { state: "listening" },
    latest_trace: null,
    consent: {},
    ...over,
  }) as unknown as FirstRunApps;

test("APPS_ONLY_RULES: one case per row, in table order", () => {
  const cases: [string, Partial<FirstRunApps>, string][] = [
    ["refused by the organization", { apps_only: true, apps_only_refused: "Acme requires coding-agent capture on this machine" }, "refused"],
    ["saved and in force", { apps_only: true, apps_only_effective: true }, "on"],
    ["saved, not in force yet", { apps_only: true }, "set_not_in_force"],
    ["off", { apps_only: false }, "off"],
  ];
  assert.deepEqual(
    cases.map((c) => c[0]),
    APPS_ONLY_RULES.map((r) => r.name),
  );
  for (const [name, over, want] of cases) assert.equal(appsOnlyState(apps(over)), want, name);
  assert.equal(appsOnlyState(apps({})), "off", "an older daemon reads off");
  assert.equal(appsOnlyState(null), "off");
  for (const s of ["off", "on", "set_not_in_force", "refused"] as const) assert.ok(appsOnlyStateLine(s));
});

// ------------------------------------------------------------ Policies line

test("policiesSignInLine: the contract's exact sentences", () => {
  const managed = policiesSignInLine({ signed_in: true, managed: true, org_name: "Acme", dashboard_url: "https://acme.example/" }, null);
  assert.ok(managed);
  assert.equal(
    linkedLineText(managed),
    "Signed in to Acme. Your organization sets the AI app policy on this machine: modify it online, or sign out to modify it locally.",
  );
  assert.equal(managed.link, "online");
  assert.equal(managed.href, "https://acme.example/");

  const individual = policiesSignInLine({ signed_in: true, managed: false, org_name: "Acme", dashboard_url: "https://acme.example/" }, null);
  assert.ok(individual);
  assert.equal(linkedLineText(individual), "Signed in to Acme: modify policy online, or sign out to modify it locally.");

  const copied = policiesSignInLine(
    { signed_in: false, managed: false, org_name: "", dashboard_url: "" },
    { org: "Acme", version: 12, judged_removed: ["valid_use_case"], copied_at: "2026-12-02T10:00:00Z" },
  );
  assert.ok(copied);
  assert.equal(linkedLineText(copied), "Signed out. Local policy applies: a copy of Acme's policy version 12, without its judged rules.");
  assert.equal(copied.link, "");

  assert.equal(policiesSignInLine({ signed_in: false, managed: false, org_name: "", dashboard_url: "" }, null), null);
  assert.equal(policiesSignInLine(undefined, undefined), null);
});

// ------------------------------------------------------------ Leave dialog

test("leaveAdmissionLines: the contract's exact warning, managed adds the alert line", () => {
  assert.deepEqual(leaveAdmissionLines({ org: "Acme", version: 7, judged: ["c1"], managed: true }, "Acme"), [
    "Judged rules are removed, because they need the org's judge.",
    "Local policy starts as a copy of Acme's policy version 7 without them.",
    "Your organization is alerted that this machine signed out.",
  ]);
  assert.deepEqual(leaveAdmissionLines({ org: "", version: 7, judged: [], managed: false }, "Acme team"), [
    "Judged rules are removed, because they need the org's judge.",
    "Local policy starts as a copy of Acme team's policy version 7 without them.",
  ]);
  assert.deepEqual(leaveAdmissionLines(null, "Acme"), []);
});

// ------------------------------------------------------------ served apps

test("served app cells", () => {
  const a: ServedApp = {
    service: "checkout",
    environment: "prod",
    route: "in-sdk",
    route_source: "sdk_file",
    policy_version: 11,
    org_published_version: 12,
    stale: true,
    sdk_lang: "python",
    sdk_version: "1.48.0",
    last_seen_at: "2026-12-02T10:00:00Z",
  };
  assert.equal(servedAppRoute(a), "in-sdk (sdk_file)");
  assert.equal(servedAppPolicy(a), "v11, org published v12");
  assert.equal(servedAppPolicy({ ...a, stale: false }), "v11");
  assert.equal(servedAppPolicy({ ...a, policy_version: 0, stale: false }), "none");
  assert.equal(servedAppSdk(a), "python 1.48.0");
  assert.equal(servedAppSdk({ ...a, sdk_lang: "", sdk_version: "" }), "unknown");
});
