// Apps seam build contract 2.9: a page is never left out of the nav because
// its component is inactive or because the AI Apps routes do not answer;
// the page renders an empty state that says why and what to do. An
// organization's hide stays a hide. Pure checks over the real nav table, the
// same composition Sidebar.tsx runs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { Telescope } from "lucide-react";
import { APPS_NAV_IDS, NAV_GROUPS } from "@/lib/nav";
import { filterNavByComponents } from "@/lib/componentState";
import { CODING_NAV_IDS, navHiddenIds } from "@/lib/appsSeam";
import { appsRouteView, appsStartNavShown, withAppsStart } from "@/lib/planeaFirstRun";
import { GuidanceEmptyState } from "@/components/GuidanceNotice";

import { before } from "node:test";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";

// The deep links go through the visibility gate (GatedLink): answer the
// governance read as an ungoverned machine's, so they render as links.
before(() =>
  apiCache.fetch(buildUrl("/api/governance"), async () => ({
    active: false,
    state: "no_grant",
    version: 0,
    notice: {},
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
  })),
);

const ids = (groups: { items: { id: string }[] }[]) => groups.flatMap((g) => g.items.map((i) => i.id));

test("AI Apps shown with empty state when routes down", () => {
  // The routes do not answer: nothing about that hides a page.
  const shown = filterNavByComponents(NAV_GROUPS, navHiddenIds({ messagesShown: true }));
  for (const id of APPS_NAV_IDS) assert.ok(ids(shown).includes(id), `${id} stays in the nav`);
  // The stand-in item does not double the group.
  const placed = appsStartNavShown(false, false)
    ? withAppsStart(NAV_GROUPS, shown, {
        id: "apps",
        label: "AI Apps",
        items: [{ id: "apps-start", label: "AI Apps", path: "/apps", icon: Telescope }],
      })
    : shown;
  assert.equal(placed.filter((g) => g.id === "apps").length, 1);
  assert.ok(!ids(placed).includes("apps-start"), "the group itself is the way in");
  // A visit renders the first-run page, whose empty state offers Turn on.
  assert.equal(appsRouteView({ posture: "ready", hidden: false, up: false }), "first_run");
  // The organization's hide stays a hide.
  assert.equal(appsRouteView({ posture: "ready", hidden: true, up: false }), "managed");
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <GuidanceEmptyState state="no_app_configured" os="unix" />
    </MemoryRouter>,
  );
  assert.match(html, /No AI app has been configured\./);
  assert.match(html, /observer apps on/);
  assert.match(html, /href="\/apps"/);
});

test("coding sections shown when inactive", () => {
  // Every coding page's component switched off: all of them stay listed.
  const shown = filterNavByComponents(NAV_GROUPS, navHiddenIds({ messagesShown: true }));
  for (const id of CODING_NAV_IDS) assert.ok(ids(shown).includes(id), `${id} stays in the nav`);
  // Messages keeps its own rule (D-695): only on an enrolled node.
  assert.ok(!ids(filterNavByComponents(NAV_GROUPS, navHiddenIds({ messagesShown: false }))).includes("messages"));
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <GuidanceEmptyState state="coding_apps_only" os="unix" />
    </MemoryRouter>,
  );
  assert.match(html, /Coding agents are switched off: this machine runs AI Apps only\./);
  assert.match(html, /observer apps on --full/);
  assert.match(html, /href="\/settings\?section=observability"/);
});
