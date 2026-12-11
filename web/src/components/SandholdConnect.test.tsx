// Render tests of the SandHold card (components/SandholdConnect.tsx), one
// test per state the card shows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { NodePlace, SandholdConnect, SandholdPanel } from "@/components/SandholdConnect";
import type { SandholdPlace } from "@/lib/sandholdConnect";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

const none: SandholdPlace = {
  connected: false,
  offers: [],
  component_active: true,
  connect_command: "observer sandbox connect <node-url>",
  confirm_token: "t",
  timeout_seconds: 900,
  max_lifetime_seconds: 86400,
};

test("not connected, nothing saved: the address is asked for, no default node", () => {
  const html = renderToStaticMarkup(<SandholdConnect place={none} />);
  assert.match(html, />Connect</);
  assert.match(html, /Your SandHold node&#x27;s address/);
  assert.match(html, /observer sandbox connect &lt;node-url&gt;/);
  assert.doesNotMatch(html, />Another node</);
  assert.doesNotMatch(html, />Disconnect</);
  assert.doesNotMatch(html, /dynv6|\$\d|free/i, "no node address and no offer is shown");
});

test("waiting: the code, the approval page and Stop", () => {
  const html = renderToStaticMarkup(
    <SandholdConnect
      place={{
        ...none,
        connect: {
          state: "waiting",
          node: "https://node.example",
          user_code: "BCDF-GHJK",
          page: "https://node.example/app/#/device?code=BCDF-GHJK",
          same_node: true,
          open_page: true,
        },
      }}
    />,
  );
  assert.match(html, /data-connect-state="waiting"/);
  assert.match(html, /BCDF-GHJK<\/span>/);
  assert.match(html, /Open the approval page/);
  assert.match(html, />Stop</);
  assert.doesNotMatch(html, /not under/);
});

test("waiting on a page off the node: a warning", () => {
  const html = renderToStaticMarkup(
    <SandholdConnect
      place={{ ...none, connect: { state: "waiting", node: "https://a.example", user_code: "X", page: "https://b.example/app", same_node: false } }}
    />,
  );
  assert.match(html, /it is not under https:\/\/a\.example: open it only if it is your node/);
});

test("connected with a key: Disconnect and another node", () => {
  const html = renderToStaticMarkup(<SandholdConnect place={{ ...none, connected: true, via: "key", node: "https://n.example" }} />);
  assert.match(html, />Disconnect</);
  assert.match(html, /Connect another node/);
  assert.doesNotMatch(html, /node&#x27;s address/);
});

test("connected through SANDHOLD_API_KEY: nothing to disconnect here", () => {
  const html = renderToStaticMarkup(<SandholdConnect place={{ ...none, connected: true, via: "env", node: "https://n.example" }} />);
  assert.doesNotMatch(html, />Disconnect</);
  assert.match(html, /win over a sign-in here/);
});

test("the node's place: who, where the key is, the tiers offered", () => {
  const html = renderToStaticMarkup(
    <NodePlace
      place={{
        ...none,
        connected: true,
        via: "key",
        node: "https://n.example",
        user: "alice",
        org: "acme",
        key_store: "the OS keychain",
        expires_at: "2026-12-11T00:00:00Z",
        offers: [
          { tier: "shared", title: "Shared", means: "a jailed process", networks: ["none", "limited"], default: true },
          { tier: "vault", title: "Vault", networks: ["none"] },
        ],
      }}
    />,
  );
  assert.match(html, /Connected to <span class="font-mono">https:\/\/n\.example<\/span> as alice in acme/);
  assert.match(html, /Key kept in the OS keychain, works until 2026-12-11/);
  assert.match(html, /Shared \(a jailed process\): network none, limited \(default\)/);
  assert.match(html, /Vault: network none<\/li>/);
  // A Shared sandbox has no reattach, and the tier list says so (only there).
  assert.match(html, /\(default\); never re-attached: a daemon restart or a closed terminal ends the run and deletes its box/);
  assert.equal(html.match(/never re-attached/g)?.length, 1);
  assert.match(renderToStaticMarkup(<NodePlace place={none} />), /No node is connected/);
});

test("the template field says a template is a setup and the tool still installs", () => {
  const view = { configured: true, components: [{ id: "terminals.sandbox.sandhold", state: "active" }] } as unknown as Parameters<typeof SandholdPanel>[0]["view"];
  const html = renderToStaticMarkup(
    <SandholdPanel
      value={{ template: "", box_binary: "", timeout_seconds: 900, max_lifetime_seconds: 86400, allow_pause: false }}
      view={view}
      writable
      onChange={() => {}}
    />,
  );
  assert.ok(!/already holds the agent tool/.test(html), "a SandHold template never holds the tool (TemplateIsSetup)");
  assert.match(html, /agent tool still installs at first start/);
});

test("connected through the org: no key, the org's tokens", () => {
  const html = renderToStaticMarkup(
    <NodePlace
      place={{
        ...none,
        connected: true,
        via: "org",
        node: "https://n.example",
        user: "alice",
        org_connection: { available: true, reason: "connected", why: "connected through your Observer org" },
      }}
    />,
  );
  assert.match(html, /Through your Observer org: no key is kept here/);
  assert.doesNotMatch(html, /Key kept in/);
  assert.doesNotMatch(html, /Org connection:/);
});

test("the org connection says why it is not available", () => {
  const html = renderToStaticMarkup(
    <NodePlace
      place={{
        ...none,
        org_connection: {
          available: false,
          reason: "no_use_sandbox",
          why: "your organization refused a token for the node at the last try: your role needs use:sandbox",
          node: "https://n.example",
          required: true,
        },
      }}
    />,
  );
  assert.match(html, /No node is connected/);
  assert.match(html, /class="text-warn" data-org-reason="no_use_sandbox">Org connection: .*use:sandbox/);
  assert.match(html, /Your organization requires it/);
  const off = renderToStaticMarkup(
    <NodePlace place={{ ...none, org_connection: { available: false, reason: "not_enrolled", why: "this machine is not enrolled" } }} />,
  );
  // A machine that is not enrolled gets no org line at all (N1).
  assert.doesNotMatch(off, /data-org-reason|Org connection/);
});
