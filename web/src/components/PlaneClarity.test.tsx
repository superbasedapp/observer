// Component tests of the node dashboard's plane clarity (L-266 item 1): the
// plane crumb, the nav's "checking access" row, and the sticky AI apps probe
// (one failed poll keeps the AI apps group; three in a row drop it).
// Rendered with react-dom/server under node's test runner: effects do not
// run, so each step commits the probe read the way the hook's effect would
// (observeObsProbe).

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import App from "@/App";
import { LaunchDockProvider } from "@/components/LaunchDock";
import { PlaneCrumb } from "@/components/TopBar";
import { GovernanceAccessRow, Sidebar } from "@/components/Sidebar";
import { apiCache } from "@/lib/useApi";
import { buildUrl } from "@/lib/api";
import { setInactiveRoutes } from "@/lib/componentState";
import { useGovernanceVisibility } from "@/lib/governance";
import { observeObsProbe, resetObsProbeForTest, useObsRoutesUp } from "@/lib/useObsRoutesUp";
import { ThemeProvider } from "@/lib/theme";

// The shared component runner keeps module state between test files, so
// the shared probe state and the inactive routes go back to nothing
// observed when this file is done (FB-LOCAL FBL-2).
after(() => {
  resetObsProbeForTest();
  setInactiveRoutes([]);
});

const GOVERNANCE = buildUrl("/api/governance");
const PROBE = buildUrl("/api/obs/enabled");

function render(node: React.ReactNode, at = "/"): string {
  return renderToStaticMarkup(
    <ThemeProvider>
      <MemoryRouter initialEntries={[at]}>{node}</MemoryRouter>
    </ThemeProvider>,
  );
}

test("the plane crumb names the plane and links to its first page", () => {
  const agents = render(<PlaneCrumb plane="agents" />);
  assert.match(agents, /Coding agents/);
  assert.match(agents, /href="\/"/);
  assert.match(agents, /data-plane="agents"/);
  const apps = render(<PlaneCrumb plane="apps" />);
  assert.match(apps, /Your AI apps/);
  assert.match(apps, /href="\/apps"/);
});

test("the plane crumb is a breadcrumb: a labelled nav whose item is the current page (FBL-5)", () => {
  const html = render(<PlaneCrumb plane="apps" />);
  assert.match(html, /<nav[^>]*aria-label="Breadcrumb"/);
  assert.match(html, /aria-current="page"[^>]*>Your AI apps</);
});

test("the access row says the nav is waiting, and offers Retry when the read failed", () => {
  const pending = render(<GovernanceAccessRow posture="pending" waiting={37} onRetry={() => {}} />);
  assert.match(pending, /Checking access…/);
  assert.match(pending, /37 pages appear once it answers/);
  assert.doesNotMatch(pending, /nav-access-retry/);
  const failed = render(<GovernanceAccessRow posture="unavailable" waiting={1} onRetry={() => {}} />);
  assert.match(failed, /Couldn&#x27;t load access/);
  assert.match(failed, /1 page stay hidden until it loads/);
  assert.match(failed, /data-testid="nav-access-retry"/);
  assert.match(failed, />Retry</);
});

test("the sidebar shows the access row while governance is pending, not a silently short nav", () => {
  const html = render(<Sidebar />);
  assert.match(html, /data-testid="nav-access-pending"/);
  assert.match(html, /Checking access…/);
});

// findByTestId walks a rendered element tree (host elements and their
// children; no component is called) for the element with that data-testid.
function findByTestId(node: ReactNode, id: string): ReactElement<Record<string, unknown>> | null {
  if (Array.isArray(node)) {
    for (const n of node) {
      const hit = findByTestId(n, id);
      if (hit) return hit;
    }
    return null;
  }
  if (!isValidElement(node)) return null;
  const el = node as ReactElement<Record<string, unknown>>;
  if (el.props["data-testid"] === id) return el;
  return findByTestId(el.props.children as ReactNode, id);
}

test("Retry on the access row reads /api/governance again (FBL-3)", async () => {
  // The Sidebar passes the governance read's reload as onRetry; take it
  // from the same hook, then press the row's Retry button.
  let reload: (() => void) | null = null;
  function Harness() {
    reload = useGovernanceVisibility().reload;
    return null;
  }
  renderToStaticMarkup(<Harness />);
  assert.ok(reload, "the governance read offers a reload");
  const reads: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    reads.push(String(input));
    return new Response(JSON.stringify({ active: false, state: "no_grant", version: 0, notice: {} }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  try {
    const row = GovernanceAccessRow({ posture: "unavailable", waiting: 1, onRetry: reload! });
    const retry = findByTestId(row, "nav-access-retry");
    assert.ok(retry, "the failed row has a Retry button");
    (retry.props.onClick as () => void)();
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(
      reads.some((u) => u.includes("/api/governance")),
      `Retry read /api/governance again (reads: ${reads.join(", ")})`,
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

function Probe() {
  return <span data-up={String(useObsRoutesUp())} />;
}

// commit is the hook's effect: fold the cache's current read into the
// shared probe state.
function commit() {
  const s = apiCache.getSnapshot(PROBE);
  observeObsProbe({ data: s.data as { enabled?: boolean }, error: s.error, updatedAt: s.updatedAt });
}

async function probeFails() {
  await apiCache.fetch(PROBE, async () => {
    throw new TypeError("Failed to fetch");
  });
}

test("the AI apps probe is sticky, and the group stays in the nav when the routes stop answering (apps seam 2.9)", async () => {
  // The fork folds the AI apps pages into Advanced (lib/navLayout.ts): open
  // the fold the way a person who unfolded it keeps it (sb_nav_advanced).
  const g = globalThis as { localStorage?: unknown };
  const saved = g.localStorage;
  g.localStorage = {
    getItem: (k: string) => (k === "sb_nav_advanced" ? "1" : null),
    setItem: () => {},
    removeItem: () => {},
  };
  try {
    await aiAppsProbeIsSticky();
  } finally {
    g.localStorage = saved;
  }
});

async function aiAppsProbeIsSticky() {
  await apiCache.fetch(GOVERNANCE, async () => ({
    active: false,
    state: "no_grant",
    version: 0,
    notice: {},
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
  }));
  await apiCache.fetch(PROBE, async () => ({ enabled: true }));
  assert.match(render(<Probe />), /data-up="true"/);
  commit();
  const on = render(<Sidebar />);
  assert.doesNotMatch(on, /nav-access-pending/, "governance answered: no access row");
  assert.match(on, /App sessions/, "the AI apps group is in the nav");

  await probeFails();
  assert.match(render(<Probe />), /data-up="true"/, "one blip");
  commit();
  assert.match(render(<Sidebar />), /App sessions/, "one blip keeps the AI apps group");

  await probeFails();
  commit();
  assert.match(render(<Probe />), /data-up="true"/, "two blips");

  await probeFails();
  assert.match(render(<Probe />), /data-up="false"/, "the third failure in a row");
  commit();
  // Apps seam contract 2.9 (D8): the routes not answering no longer hides
  // the pages; each one renders the first-run empty state with Turn on
  // (the AI apps route guard, lib/planeaFirstRun.ts "first_run").
  const off = render(<Sidebar />);
  assert.match(off, /App sessions/, "three failures keep the group: the pages show the first-run empty state");
  assert.equal((off.match(/href="\/apps\/traces"/g) ?? []).length, 1, "no stand-in doubles the group");

  await apiCache.fetch(PROBE, async () => ({ enabled: true }));
  commit();
  assert.match(render(<Sidebar />), /App sessions/, "back when the probe answers");
}

test("AI Apps not turned on: the probe reads no, and /apps and /apps/traces show the first-run page (FBL-1)", async () => {
  // The obs component is off by default in the developer and full editions:
  // /api/components/state lists the probe in inactive_routes, so it is never
  // sent. That is a definite no, not a spinner that never ends.
  await apiCache.fetch(GOVERNANCE, async () => ({
    active: false,
    state: "no_grant",
    version: 0,
    notice: {},
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
  }));
  setInactiveRoutes(["GET /api/obs/enabled"]);
  try {
    assert.match(render(<Probe />), /data-up="false"/);
    for (const at of ["/apps", "/apps/traces"]) {
      const html = render(
        <LaunchDockProvider>
          <App />
        </LaunchDockProvider>,
        at,
      );
      assert.match(html, /data-testid="apps-start"/, `${at} shows the first-run page`);
    }
  } finally {
    setInactiveRoutes([]);
  }
});
