// Pins the node page-tab tables (src/lib/nodePageTabs.ts): every page's
// ids are unique kebab-case, the first id is the default (written as the
// param's absence by useUrlTab), every id has a short label, and a cold deep
// link to each id resolves to that tab while unknown values fall back.
import { test } from "node:test";
import assert from "node:assert/strict";
import { pickEnum } from "../../../shared/lib/urlParams.ts";
import {
  AGENT_CONFIG_TABS,
  CACHE_TABS,
  CODE_SECURITY_TABS,
  ROUTING_TABS,
  REMOTE_TABS,
  COMPRESSION_TABS,
  COST_TABS,
  TERMINALS_TABS,
  TOOLS_TABS,
  terminalsHashTab,
  SECURITY_TABS,
  defaultTab,
  reportToCostSearch,
  withHiddenRiders,
  type PageTabs,
} from "./nodePageTabs.ts";
import { NODE_TAB_ROUTES, nodeTabCrumb, nodeTabJumps } from "./pageTabRoutes.ts";
import { TAB_ID_SEP, tabId, tabOfPath, withVisibleTabs } from "./tabVisibility.ts";

/** The most tabs a page may have: the design system's seven, and the one
 *  page whose eighth is argued in nodePageTabs.ts. */
const MAX_TABS: Record<string, number> = { "code-security": 8 };

const PAGES: Record<string, PageTabs<string>> = {
  security: SECURITY_TABS,
  cost: COST_TABS,
  tools: TOOLS_TABS,
  compression: COMPRESSION_TABS,
  cache: CACHE_TABS,
  routing: ROUTING_TABS,
  remote: REMOTE_TABS,
  terminals: TERMINALS_TABS,
  "agent-config": AGENT_CONFIG_TABS,
  "code-security": CODE_SECURITY_TABS,
};

for (const [page, tabs] of Object.entries(PAGES)) {
  test(`${page}: ids are unique kebab-case with a label of at most ~20 chars`, () => {
    assert.equal(new Set(tabs.ids).size, tabs.ids.length);
    const max = MAX_TABS[page] ?? 7;
    assert.ok(tabs.ids.length >= 2 && tabs.ids.length <= max, `2-${max} tabs (plan §1.1)`);
    for (const id of tabs.ids) {
      assert.match(id, /^[a-z]+(-[a-z]+)*$/, id);
      const label = tabs.labels[id];
      assert.ok(label && label.length <= 20, `${id}: ${label}`);
      assert.doesNotMatch(label, /—/, "no em dashes");
    }
  });

  test(`${page}: every ?tab= value is a cold deep link; unknown falls back`, () => {
    const def = defaultTab(tabs);
    assert.equal(def, tabs.ids[0]);
    for (const id of tabs.ids) {
      const search = id === def ? "" : `?tab=${id}`;
      assert.equal(pickEnum(new URLSearchParams(search).get("tab"), tabs.ids, def), id);
    }
    for (const s of ["?tab=nope", "?tab=", "?tab=OVERVIEW"]) {
      assert.equal(pickEnum(new URLSearchParams(s).get("tab"), tabs.ids, def), def, s);
    }
  });
}

test("security: the seven tabs of mockup M4, in order", () => {
  assert.deepEqual(
    [...SECURITY_TABS.ids],
    ["overview", "verdicts", "rules", "budgets", "prompt-guard", "mcp", "coverage"],
  );
  assert.equal(SECURITY_TABS.labels.coverage, "Coverage & evidence");
});

test("code-security: Overview is the default; the pre-redesign ids still open their tabs", () => {
  assert.deepEqual(
    [...CODE_SECURITY_TABS.ids],
    ["overview", "findings", "projects", "assessments", "coverage", "scanners", "exceptions", "baselines"],
  );
  assert.equal(CODE_SECURITY_TABS.labels.assessments, "Assessments");
  assert.equal(defaultTab(CODE_SECURITY_TABS), "overview");
  // Links written before the redesign (Findings was the default then).
  for (const id of ["findings", "exceptions", "baselines"]) {
    assert.equal(pickEnum(new URLSearchParams(`?tab=${id}`).get("tab"), CODE_SECURITY_TABS.ids, "overview"), id);
  }
});

// ---- rider tabs (a tab governed by another tab's id) ----

test("code-security: Assessments is a rider of Overview, the only rider anywhere", () => {
  assert.deepEqual(CODE_SECURITY_TABS.riders, { assessments: "overview" });
  for (const r of NODE_TAB_ROUTES) {
    if (r.navId !== "code-security") assert.equal(r.tabs.riders, undefined, `${r.navId} has riders`);
  }
});

test("every rider sits in its page's strip and is governed by a governed tab of that page", () => {
  for (const r of NODE_TAB_ROUTES) {
    const riders = r.tabs.riders ?? {};
    for (const [rider, host] of Object.entries(riders)) {
      assert.ok(r.tabs.ids.includes(rider), `${r.navId}: rider ${rider} is not in the strip`);
      assert.ok(r.tabs.labels[rider], `${r.navId}: rider ${rider} has no label`);
      assert.ok(r.tabs.ids.includes(host), `${r.navId}: ${rider}'s host ${host} is not a tab`);
      assert.ok(!(host in riders), `${r.navId}: ${rider} rides another rider (${host})`);
    }
  }
});

test("the governed code-security ids (what the org vocabulary knows) are unchanged by the rider", () => {
  // internal/policyfam/nodegov/navtabs_gen.go lists exactly these; the rider
  // is outside them, so an organization cannot hide Assessments on its own.
  const riders = CODE_SECURITY_TABS.riders ?? {};
  assert.deepEqual(
    CODE_SECURITY_TABS.ids.filter((id) => !(id in riders)),
    ["overview", "findings", "projects", "coverage", "scanners", "exceptions", "baselines"],
  );
});

test("withHiddenRiders: hiding Overview hides Assessments; anything else is the identity", () => {
  assert.equal(TAB_ID_SEP, "/", "the governance id separator nodePageTabs.ts repeats");
  const overview = tabId("code-security", "overview");
  const assessments = tabId("code-security", "assessments");
  assert.deepEqual(withHiddenRiders([overview], NODE_TAB_ROUTES), [overview, assessments]);
  for (const hidden of [[], [tabId("code-security", "findings")], [tabId("security", "overview")], ["code-security"]]) {
    assert.equal(withHiddenRiders(hidden, NODE_TAB_ROUTES), hidden, JSON.stringify(hidden));
  }
  // Already listed: never twice.
  assert.deepEqual(withHiddenRiders([overview, assessments], NODE_TAB_ROUTES), [overview, assessments]);
});

test("with Overview hidden the strip loses Assessments too, and a deep link to it is hidden", () => {
  const hidden = withHiddenRiders([tabId("code-security", "overview")], NODE_TAB_ROUTES);
  const strip = withVisibleTabs("code-security", CODE_SECURITY_TABS, hidden);
  assert.deepEqual([...strip.ids], ["findings", "projects", "coverage", "scanners", "exceptions", "baselines"]);
  assert.equal(defaultTab(strip), "findings");
  assert.ok(hidden.includes(tabOfPath("/code-security?tab=assessments", NODE_TAB_ROUTES) ?? ""));
});

test("Assessments is a palette jump and a breadcrumb like every other tab", () => {
  const jump = nodeTabJumps().find((j) => j.to === "/code-security?tab=assessments");
  assert.equal(jump?.tabLabel, "Assessments");
  assert.equal(nodeTabCrumb("/code-security", "?tab=assessments"), "Assessments");
});

test("cost: Statement absorbs /report; the old query string maps onto the tab", () => {
  assert.ok(COST_TABS.ids.includes("statement"));
  assert.equal(reportToCostSearch(""), "?tab=statement");
  assert.equal(reportToCostSearch("?month=2026-09"), "?tab=statement&month=2026-09");
  assert.equal(
    reportToCostSearch("?month=2026-09&project=%2Fhome%2Fu%2Frepo"),
    "?tab=statement&month=2026-09&project=%2Fhome%2Fu%2Frepo",
  );
  assert.equal(reportToCostSearch("?tab=x&month=2026-08"), "?tab=statement&month=2026-08");
});

test("terminals: Workspace is the default and #launch-policy opens Settings", () => {
  assert.equal(defaultTab(TERMINALS_TABS), "workspace");
  assert.equal(terminalsHashTab("#launch-policy"), "settings");
  // T-488 / T-489: the dialog's folder and remote-system links land there too.
  assert.equal(terminalsHashTab("#folder-selection"), "settings");
  assert.equal(terminalsHashTab("#remote-systems"), "settings");
  for (const h of ["", "#", "#other", "#launch-policy-x"]) assert.equal(terminalsHashTab(h), null, h);
});
