// Apps seam build contract 2.8, 2.9, 2.10, 2.12 and D8: the app-only switch
// (the dashboard peer of `observer apps on --app-only` / `--full`), its
// refusal guidance, the served-apps list, the Policies sign-in line and the
// not-in-this-build state. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AppsOnlySwitch, AppsSwitchView } from "@/pages/settings/AppsSwitchCard";
import { PolicySignInLine, ServedAppsList } from "@/components/apps/AppsSeamViews";
import { GuidanceEmptyState } from "@/components/GuidanceNotice";
import { APPS_PENDING_APPS_ONLY, appsRequestInit, type FirstRunApps, type ServedApp } from "@/lib/firstRun";
import { INSTALL_DEVELOPER_UNIX, INSTALL_DEVELOPER_WINDOWS } from "@/lib/unavailableGuidance";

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

const noop = () => undefined;
const render = (n: React.ReactNode) => renderToStaticMarkup(<MemoryRouter>{n}</MemoryRouter>).replaceAll("&#x27;", "'");

function apps(over: Partial<FirstRunApps>): FirstRunApps {
  return {
    in_build: true,
    component: "active",
    available: { available: true },
    on: true,
    configured_on: true,
    hot_enable: true,
    receiver: { state: "listening" },
    latest_trace: null,
    consent: { row: "not enrolled", sentence: "Stays on this machine.", shared: false, loopback_only: true, receiver_note: "" },
    ...over,
  } as FirstRunApps;
}

test("the enable call carries apps_only only when the switch sets it", () => {
  assert.deepEqual(JSON.parse(String(appsRequestInit("t").body)), { source: "dashboard" });
  assert.deepEqual(JSON.parse(String(appsRequestInit("t", true).body)), { source: "dashboard", apps_only: true });
  assert.deepEqual(JSON.parse(String(appsRequestInit("t", false).body)), { source: "dashboard", apps_only: false });
  assert.equal(APPS_PENDING_APPS_ONLY, "apps-only mode");
});

test("the app-only switch: label, timing and state", () => {
  const off = render(<AppsOnlySwitch apps={apps({ apps_only: false })} busy={false} readOnly={false} onChange={noop} />);
  assert.match(off, /Run AI Apps only on this machine/);
  assert.match(off, /Takes effect at the next start/);
  assert.match(off, /data-state="off"/);
  const on = render(<AppsOnlySwitch apps={apps({ apps_only: true, apps_only_effective: true })} busy={false} readOnly={false} onChange={noop} />);
  assert.match(on, /data-state="on"/);
  assert.match(on, /Capture coding agents again/);
});

test("a refused app-only says why, what to do and where (D8)", () => {
  const html = render(
    <AppsOnlySwitch
      apps={apps({ apps_only: true, apps_only_refused: "Acme requires coding-agent capture on this machine" })}
      busy={false}
      readOnly={false}
      onChange={noop}
    />,
  );
  assert.match(html, /data-state="refused"/);
  assert.match(html, /Your organization requires coding-agent capture on this machine, so AI Apps only is not applied\./);
  assert.match(html, /Acme requires coding-agent capture on this machine/);
  assert.match(html, /observer apps on --full/);
  assert.match(html, /href="\/settings\?section=observability"/);
});

test("the Settings switch offers the app-only control only when wired", () => {
  const withIt = render(<AppsSwitchView apps={apps({})} busy={false} readOnly={false} line={null} onEnable={noop} onDisable={noop} onAppsOnly={noop} />);
  assert.match(withIt, /settings-apps-only/);
  const without = render(<AppsSwitchView apps={apps({})} busy={false} readOnly={false} line={null} onEnable={noop} onDisable={noop} />);
  assert.ok(!without.includes("settings-apps-only"));
});

test("served apps: route, source, policy version and the stale marker", () => {
  const rows: ServedApp[] = [
    {
      service: "checkout",
      environment: "prod",
      route: "in-sdk",
      route_source: "sdk_file",
      policy_version: 11,
      org_published_version: 12,
      stale: true,
      sdk_lang: "python",
      sdk_version: "1.48.0",
      last_seen_at: "",
    },
  ];
  const html = render(<ServedAppsList apps={rows} />);
  assert.match(html, /checkout/);
  assert.match(html, /in-sdk \(sdk_file\)/);
  assert.match(html, /v11, org published v12/);
  assert.match(html, /python 1\.48\.0/);
  assert.equal(render(<ServedAppsList apps={[]} />), "");
});

test("the Policies sign-in line links 'online' to the organization's dashboard", () => {
  const html = render(
    <PolicySignInLine signIn={{ signed_in: true, managed: true, org_name: "Acme", dashboard_url: "https://acme.example/" }} copy={null} />,
  );
  assert.match(html, /Signed in to Acme\. Your organization sets the AI app policy on this machine: modify it <a[^>]*href="https:\/\/acme\.example\/"[^>]*>online<\/a>, or sign out to modify it locally\./);
  const copied = render(
    <PolicySignInLine signIn={{ signed_in: false, managed: false, org_name: "", dashboard_url: "" }} copy={{ org: "Acme", version: 4, judged_removed: [], copied_at: "" }} />,
  );
  assert.match(copied, /Signed out\. Local policy applies: a copy of Acme's policy version 4, without its judged rules\./);
});

test("AI Apps not in this build: the install command for this OS and the docs link", () => {
  const unix = render(<GuidanceEmptyState state="apps_not_in_build" os="unix" />);
  assert.match(unix, /AI Apps isn't in this build\./);
  assert.match(unix, /Install the Developer edition to add it\./);
  assert.ok(unix.includes(INSTALL_DEVELOPER_UNIX.replaceAll("&", "&amp;").replaceAll("|", "|")));
  assert.match(unix, /href="https:\/\/superbased\.app\/docs\/getting-started\/install#edition-installer"/);
  const win = render(<GuidanceEmptyState state="apps_not_in_build" os="windows" />);
  assert.ok(win.includes(INSTALL_DEVELOPER_WINDOWS));
});
