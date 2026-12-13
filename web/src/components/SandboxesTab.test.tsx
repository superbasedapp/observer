// Render tests of the Terminals > Sandboxes tab's views (react-dom/server
// under node's test runner, scripts/test-components.mjs). The views take
// their data as props.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import {
  AdvisorView,
  AppsView,
  autoPlanRead,
  PlacesView,
  PlanView,
  RunsView,
  SandboxesTab,
  SandboxesTabOff,
  UNREAD_TEXT,
} from "@/components/SandboxesTab";
import { ApiError } from "@/lib/api";
import { TabStrip } from "@/components/primitives";
import { TERMINALS_TABS } from "@/lib/nodePageTabs";
import { PLAN_AUTO_OFF, planAutoOn, planAutoResets, sandboxesTabShape, withoutHiddenSandboxesTab } from "@/lib/sandboxesTab";
import type { SandholdPlace, SandholdPlan } from "@/lib/sandholdConnect";
import type { SandboxAvailability } from "@/lib/types";
import type { ComponentsView } from "@/lib/componentState";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

const probe = {
  available: true,
  default_on: false,
  backends: [
    {
      id: "bwrap",
      label: "bubblewrap",
      class: "process",
      location: "local",
      maturity: "shipped",
      available: true,
      enabled: true,
      beta: false,
      component: "terminals.sandbox",
    },
    {
      id: "oci-runc",
      label: "Docker or Podman",
      class: "container",
      location: "local",
      maturity: "preview",
      available: false,
      verdict: "binary_missing",
      reason: "docker is not installed",
      enabled: true,
      beta: true,
      component: "terminals.sandbox.oci",
    },
    {
      id: "sandhold",
      label: "SandHold",
      class: "container",
      location: "remote",
      maturity: "preview",
      available: false,
      enabled: false,
      beta: true,
      component: "terminals.sandbox.sandhold",
    },
    {
      id: "future",
      label: "Planned row",
      class: "hw_vm",
      location: "local",
      maturity: "planned",
      available: false,
      enabled: false,
      beta: true,
      component: "x",
    },
  ],
} as unknown as SandboxAvailability;

const CREDITS =
  "SandHold sandboxes are paid from your SuperBased usage credits: $10 of credit with no card, $80 in all once a card is on file, then pay-as-you-go, billed monthly up to your spend cap. There is one bill, SuperBased's; SandHold sends none of its own.";
const BILLING = "https://cloud.superbased.app/portal/billing";

const connected: SandholdPlace = {
  connected: true,
  node: "https://sandhold.example.com",
  user: "alice",
  org: "acme",
  via: "key",
  expires_at: "2026-12-11T00:00:00Z",
  key_store: "this machine's keychain",
  offers: [
    { tier: "shared", title: "Shared", networks: ["none", "limited"] },
    { tier: "vault", title: "Vault", means: "its own kernel in a virtual machine", networks: ["none", "limited", "open"] },
  ],
  component_active: true,
  connect_command: "observer sandbox connect <node-url>",
  confirm_token: "t",
  timeout_seconds: 900,
  max_lifetime_seconds: 86400,
  credits: CREDITS,
  billing_page: BILLING,
};

const starter: SandholdPlan = {
  grant: "starter",
  credits: CREDITS,
  grant_line: "Your account is on the Starter credit (no card on file).",
  limits: "Starter limits: Shared and Shielded, 1 at once.",
  card_line: `Add a card any time on the Billing page for $80 of credit in all: ${BILLING}`,
  billing_page: BILLING,
  checked_at: "2026-12-08T10:00:00Z",
};

// Money words SandHold's own offer used, which never reach this tab.
const SANDHOLD_MONEY = /\$1\b|card check|verified month|SandHold (plan|invoice)|refunded at once/i;

test("places: this machine's rows in Observer's words, the node's in SandHold's, and how to connect", () => {
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={connected} />);
  assert.match(html, /bubblewrap/);
  // Local backends: Observer's class words, never a SandHold tier.
  assert.match(html, /title="Observer class: process">Process sandbox</);
  assert.match(html, /title="Observer class: container">Container</);
  assert.doesNotMatch(html, /title="Observer class: [a-z_]+">(Shared|Shielded|Sealed|Vault)</);
  // The node's targets keep SandHold's tiers.
  assert.match(html, /<li>Shared: network none/);
  assert.match(html, /proven/);
  assert.match(html, /Docker or Podman/);
  assert.match(html, /docker is not installed/);
  assert.doesNotMatch(html, /data-backend="sandhold"/, "the remote row is the node card's");
  assert.doesNotMatch(html, /Planned row/);
  assert.match(html, /https:\/\/sandhold\.example\.com/);
  assert.match(html, /as alice in acme/);
  assert.match(html, /observer sandbox connect &lt;node-url&gt;/);
  assert.match(html, /observer sandbox connect --org/);
  assert.match(html, />Disconnect</, "the card disconnects from here");
  assert.doesNotMatch(html, /Runs cannot go there yet/);
});

test("places: before connecting, the credits terms and the Billing page", () => {
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={{ ...connected, connected: false, offers: [] }} />);
  assert.match(html, /No node is connected/);
  assert.match(html, /paid from your SuperBased usage credits: \$10 of credit with no card, \$80 in all/);
  assert.match(html, /href="https:\/\/cloud\.superbased\.app\/portal\/billing"[^>]*>Billing page/);
  assert.doesNotMatch(html, SANDHOLD_MONEY);
});

test("places: the account's plan in credits words, a card on the Billing page", () => {
  const ok = renderToStaticMarkup(
    <PlacesView probe={probe} place={{ ...connected, plan: starter }} onRefreshPlan={() => {}} />,
  );
  assert.match(ok, /data-grant="starter"/);
  assert.match(ok, /Starter credit \(no card on file\)/);
  assert.match(ok, /Starter limits: Shared and Shielded/);
  assert.match(ok, /\$80 of credit in all/);
  assert.match(ok, />Refresh</);
  assert.doesNotMatch(ok, /p-2 border-warn/);
  assert.doesNotMatch(ok, SANDHOLD_MONEY);
  const needed = renderToStaticMarkup(
    <PlacesView
      probe={probe}
      place={{
        ...connected,
        plan: { ...starter, card_needed: true, card_line: `Your free credit has ended. Add a card on the Billing page to keep going: ${BILLING}` },
      }}
    />,
  );
  assert.match(needed, /p-2 border-warn/);
  assert.match(needed, /Your free credit has ended/);
  // A plan the tab read again wins over the one kept at connect.
  const fresh = renderToStaticMarkup(
    <PlacesView probe={probe} place={{ ...connected, plan: starter }} plan={{ ...starter, grant: "verified", grant_line: "Your account has a card on file.", card_line: "" }} />,
  );
  assert.match(fresh, /Your account has a card on file\./);
  assert.doesNotMatch(fresh, /Starter credit/);
});

test("plan: a Billing page that is not https is never linked; billing off shows no link", () => {
  const odd = renderToStaticMarkup(<PlanView plan={{ ...starter, billing_page: "javascript:alert(1)" }} />);
  assert.doesNotMatch(odd, /href=/);
  const off = renderToStaticMarkup(
    <PlanView plan={{ ...starter, billing_off: true, credits: "This node does not bill.", card_line: "" }} />,
  );
  assert.doesNotMatch(off, />Billing page</);
  assert.match(off, /This node does not bill\./);
});

test("places: connected without a plan read yet offers to read it", () => {
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={connected} onRefreshPlan={() => {}} />);
  assert.match(html, /Read where your account stands/);
  assert.match(html, /usage credits/);
});

test("places: a node whose component is off, a problem, and a build without SandHold", () => {
  const off = renderToStaticMarkup(<PlacesView probe={probe} place={{ ...connected, component_active: false }} />);
  assert.match(off, /Runs cannot go there yet/);
  const problem = renderToStaticMarkup(
    <PlacesView probe={probe} place={{ ...connected, problem: "the connection record could not be read" }} />,
  );
  assert.match(problem, /could not be read/);
  assert.doesNotMatch(problem, /Read where your account stands/);
  const missing = renderToStaticMarkup(<PlacesView probe={probe} place={null} placeMissing placeMissingInBuild />);
  assert.match(missing, /not part of this build/);
  // A dashboard without the SandHold routes names the dashboard to open
  // (never a command, v1.49.2), not that the build lacks it.
  const standalone = renderToStaticMarkup(<PlacesView probe={probe} place={null} placeMissing />);
  assert.match(standalone, /Open the dashboard the Observer daemon serves\./);
  assert.doesNotMatch(standalone, /observer start/);
  assert.doesNotMatch(standalone, /not part of this build/);
});

const ORG_LINE = /Your organization&#x27;s SandHold use is billed to your organization/;
const orgPlace: SandholdPlace = {
  ...connected,
  via: "org",
  credits: "Your organization's SandHold use is billed to your organization, never to your own usage credits.",
  billing_page: "",
};

test("places: an org connection gets the organization's line, never personal credits", () => {
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={orgPlace} onRefreshPlan={() => {}} />);
  assert.match(html, ORG_LINE);
  assert.doesNotMatch(html, /usage credits: \$10|\$80/);
  assert.doesNotMatch(html, />Billing page</);
  assert.doesNotMatch(html, /Read where your account stands/);
  assert.doesNotMatch(html, SANDHOLD_MONEY);
  // Even a place that still carried the personal terms shows only the org line.
  const stale = renderToStaticMarkup(
    <PlacesView probe={probe} place={{ ...orgPlace, credits: CREDITS, billing_page: BILLING }} onRefreshPlan={() => {}} />,
  );
  assert.match(stale, ORG_LINE);
  assert.doesNotMatch(stale, /\$80/);
  assert.doesNotMatch(stale, />Billing page</);
  // An org plan: the org's line, "This node does not bill" and the limits,
  // nothing else.
  const orgPlan: SandholdPlan = {
    org: true,
    credits: "Your organization's SandHold use is billed to your organization, never to your own usage credits.",
    charges: "This node does not bill: it keeps your organization's accounts on its free limits.",
    limits: "Starter limits: Shared and Shielded, 1 at once.",
    billing_page: "",
  };
  const planned = renderToStaticMarkup(<PlacesView probe={probe} place={{ ...orgPlace, plan: orgPlan }} onRefreshPlan={() => {}} />);
  assert.match(planned, /data-org-plan/);
  assert.match(planned, ORG_LINE);
  assert.match(planned, /This node does not bill/);
  assert.match(planned, /Starter limits/);
  assert.doesNotMatch(planned, />Refresh</);
  assert.doesNotMatch(planned, />Billing page</);
  // A personal plan that reached an org connection is still shown as the
  // org's: the org's line and the limits, never its credits terms.
  const leaked = renderToStaticMarkup(<PlacesView probe={probe} place={{ ...orgPlace, plan: starter }} />);
  assert.match(leaked, /data-org-plan/);
  assert.match(leaked, ORG_LINE);
  assert.match(leaked, /Starter limits/);
  assert.doesNotMatch(leaked, /\$10|\$80/);
  assert.doesNotMatch(leaked, /paid from your SuperBased usage credits/);
  assert.doesNotMatch(leaked, /Starter credit \(no card on file\)/);
  assert.doesNotMatch(leaked, />Billing page</);
  // A personal plan with no org place under it (the tab's plan state after
  // a read, PlanView viaOrg) is the org's too.
  const leakedView = renderToStaticMarkup(<PlanView plan={starter} viaOrg />);
  assert.match(leakedView, ORG_LINE);
  assert.doesNotMatch(leakedView, /\$10|\$80/);
});

test("automatic plan reads: the connection switched to an org one under an open tab stops them", async () => {
  // Before: a key connection with a plan read, so the tab reads it again on its own.
  const before = { connected: true, via: "key", hasPlan: true, token: "t", stopped: false };
  assert.equal(planAutoOn(before), true);
  // The daemon refuses the automatic read of an org record (before it builds
  // any credential): the reads stop.
  const body = JSON.stringify({ error: "an org connection's plan is read only when you ask", code: PLAN_AUTO_OFF, org: true });
  const refused = await autoPlanRead(() => Promise.reject(new ApiError(409, "/api/terminal/sandbox/sandhold/plan?auto=1", body)));
  assert.deepEqual(refused, { plan: null, stop: true });
  // Stopped, the tab does not read again even while its place still says "key".
  assert.equal(planAutoOn({ ...before, stopped: refused.stop }), false);
  // A daemon that answered with an org plan stops them too, and the plan shown is the org's.
  const orgAnswer = { org: true, credits: "x", billing_page: "" } as SandholdPlan;
  const answered = await autoPlanRead(() => Promise.resolve({ plan: orgAnswer }));
  assert.equal(answered.stop, true);
  assert.equal(answered.plan?.org, true);
  // Once the place is read again it says org, and the reads stay off.
  assert.equal(planAutoOn({ ...before, via: "org" }), false);
  // A key plan keeps them; any other failure keeps them too, with no box.
  assert.deepEqual(await autoPlanRead(() => Promise.resolve({ plan: starter })), { plan: starter, stop: false });
  assert.deepEqual(await autoPlanRead(() => Promise.reject(new ApiError(502, "/p", "{}"))), { plan: null, stop: false });
  assert.deepEqual(await autoPlanRead(() => Promise.reject(new Error("network"))), { plan: null, stop: false });
  // The org place the tab reads again offers no Refresh.
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={{ ...orgPlace, plan: orgAnswer }} onRefreshPlan={() => {}} />);
  assert.doesNotMatch(html, />Refresh</);
});

test("automatic plan reads: reconnecting with a key in the same open tab turns them back on", async () => {
  // A key connection reads on its own.
  const keyPlace = { connected: true, via: "key", hasPlan: true, token: "t" };
  let stopped = false;
  assert.equal(planAutoOn({ ...keyPlace, stopped }), true);
  // A terminal ran `connect --org`: the daemon refuses the automatic read and the reads stop.
  const body = JSON.stringify({ error: "an org connection's plan is read only when you ask", code: PLAN_AUTO_OFF, org: true });
  const refused = await autoPlanRead(() => Promise.reject(new ApiError(409, "/api/terminal/sandbox/sandhold/plan?auto=1", body)));
  stopped = stopped || refused.stop;
  assert.equal(stopped, true);
  // The place reloading (no answer yet), then answering as the org's, keeps the stop.
  if (planAutoResets(undefined)) stopped = false;
  if (planAutoResets({ ...orgPlace })) stopped = false;
  assert.equal(stopped, true);
  assert.equal(planAutoOn({ ...keyPlace, via: "org", stopped }), false);
  // The person reconnects with a key in the same tab: the place reads as a key
  // connection, the stop lifts without Refresh, and the reads run again.
  if (planAutoResets({ connected: true, via: "key" })) stopped = false;
  assert.equal(stopped, false);
  assert.equal(planAutoOn({ ...keyPlace, stopped }), true);
});

test("places: a key connection keeps the usage-credits terms and the plan read", () => {
  const html = renderToStaticMarkup(<PlacesView probe={probe} place={connected} onRefreshPlan={() => {}} />);
  assert.match(html, /paid from your SuperBased usage credits/);
  assert.match(html, />Billing page</);
  assert.match(html, /Read where your account stands/);
  assert.doesNotMatch(html, ORG_LINE);
  assert.doesNotMatch(html, /data-org-plan/);
});

const noop = () => {};
const advisor = (over: Partial<Parameters<typeof AdvisorView>[0]>) =>
  renderToStaticMarkup(
    <AdvisorView
      place={connected}
      questions={null}
      answers={{ runs: "", trust: "", reach: [] }}
      extraHosts=""
      advice={null}
      busy=""
      err={null}
      onAsk={noop}
      onAnswer={noop}
      onExtraHosts={noop}
      onAdvise={noop}
      {...over}
    />,
  );

test("advisor: says how to connect when no node is connected", () => {
  const html = advisor({ place: { ...connected, connected: false } });
  assert.match(html, />Connect</, "the advisor connects from here");
  assert.doesNotMatch(html, /Ask the node its questions/);
});

test("advisor: the questions, the advice and the node's refusal", () => {
  assert.match(advisor({}), /Ask the node its questions/);
  assert.match(advisor({}), /with the key this machine keeps; nothing is sent until you press/);
  const questions = [
    { id: "runs", ask: "What will run in it?", choices: [{ id: "agent", label: "An AI agent at work" }] },
    { id: "trust", ask: "How much do you trust the code?", choices: [{ id: "generated", label: "Code an AI wrote" }] },
    {
      id: "reach",
      ask: "What must it reach on the network?",
      choices: [{ id: "npm", label: "JavaScript packages (npm)", hosts: ["registry.npmjs.org"] }],
    },
  ];
  const asked = advisor({ questions, answers: { runs: "agent", trust: "", reach: ["npm"] } });
  assert.match(asked, /1\. What will run in it\?/);
  assert.match(asked, /aria-pressed="true"[^>]*>An AI agent at work/);
  assert.match(asked, /title="registry\.npmjs\.org"/);
  assert.match(asked, /Answer the first two questions/);
  const advised = advisor({
    questions,
    answers: { runs: "agent", trust: "generated", reach: [] },
    advice: {
      isolation: "shielded",
      isolationMeans: "a hardened container on the host's kernel",
      network: "limited",
      command: "sandhold create --isolation shielded --allow registry.npmjs.org",
      why: [{ about: "isolation", choice: "Shielded: a hardened container", because: "Nobody has checked this code." }],
      limits: ["Shares the host's kernel"],
    },
  });
  assert.match(advised, /Advised: Shielded, network Limited/);
  assert.match(advised, /Nobody has checked this code\./);
  assert.match(advised, /What it gives up: <\/span><span[^>]*>Shares the host&#x27;s kernel/);
  assert.match(advised, /sandhold create --isolation shielded/);
  // The node's command is SandHold's CLI, labelled so, with no copy button.
  assert.match(advised, /data-node-command[^>]*>.*in SandHold&#x27;s CLI \(not part of Observer/);
  assert.doesNotMatch(advised, /Copy: sandhold create/);
  const refused = advisor({
    err: { error: 'trust "maybe" is not one of the answers', fix: "say own, generated or unknown" },
  });
  assert.match(refused, /role="alert"/);
  assert.match(refused, /To fix: say own, generated or unknown/);
});

test("advisor: the note on asking the node names the org's token, not a key, for an org member", () => {
  const html = advisor({ place: { ...connected, via: "org" } });
  assert.match(html, /a short-lived token from your org/);
  assert.doesNotMatch(html, /the key this machine keeps/);
});

test("apps: rel's App sandbox tokens card when app sandboxes are on, else how to turn them on", () => {
  const off = renderToStaticMarkup(<AppsView view={undefined} />);
  assert.match(off, /SDK app sandboxes \(beta\) in Settings &gt; Components/);
  const view = {
    configured: true,
    base: "full",
    add: [],
    remove: [],
    binary_distro: "full",
    components_digest: "d",
    components: [{ id: "apps.sandbox", state: "active" }],
  } as unknown as ComponentsView;
  const on = renderToStaticMarkup(<AppsView view={view} />);
  assert.match(on, /App sandbox tokens/);
});

test("recent runs: backend, isolation, network, status, duration, findings", () => {
  const html = renderToStaticMarkup(
    <RunsView
      runs={[
        {
          run_id: "run-node-1",
          tool: "claude-code",
          kind: "fresh",
          launched_at: "2026-11-11T10:00:00Z",
          state: "ended",
          exit_code: 0,
          duration_seconds: 840,
          backend: "sandhold",
          isolation_class: "container",
          egress_tier: "proxy_only",
          refused: 2,
        },
        {
          run_id: "run-local-1",
          tool: "claude-code",
          kind: "fresh",
          launched_at: "2026-11-11T09:00:00Z",
          state: "running",
          backend: "bwrap",
          isolation_class: "process",
          egress_tier: "none",
        },
      ]}
    />,
  );
  assert.match(html, /SandHold node/);
  assert.match(html, /This machine \(bwrap\)/);
  assert.match(html, />Shielded</);
  assert.match(html, />Limited</);
  assert.match(html, /ended, exit 0/);
  assert.match(html, /14 min/);
  assert.match(html, /2 connections refused/);
  const local = html.slice(html.indexOf('data-run="run-local-1"'));
  assert.match(local, /<td class="px-2 py-1\.5 "><\/td>/, "a run with nothing on record shows nothing");
  assert.match(renderToStaticMarkup(<RunsView runs={[]} />), /No sandboxed runs yet/);
});

// ---------- Round 2 M1: compiled out, inactive, active ----------

const routed = (node: React.ReactNode) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);
const SPINNER_WORDS = /Reading the|has not answered|Loading/;

test("compiled out: the Terminals strip has no Sandboxes tab and the tab renders nothing", () => {
  const shape = sandboxesTabShape({ compiledIn: false, state: undefined, known: false, failed: false });
  const tabs = withoutHiddenSandboxesTab(TERMINALS_TABS, shape);
  const strip = routed(
    <TabStrip
      tabs={tabs.ids.map((id) => ({ id, label: tabs.labels[id] }))}
      value="workspace"
      onChange={() => {}}
      idPrefix="terminals"
      ariaLabel="Terminals sections"
    />,
  );
  assert.doesNotMatch(strip, />Sandboxes</);
  assert.match(strip, />Workspace</);
  assert.equal(routed(<SandboxesTab shape="hidden" />), "");
});

test("inactive: one notice that the module is off, with Turn it on, and no spinner text", () => {
  const html = routed(<SandboxesTabOff blocked={false} />);
  assert.match(html, /Sandboxes and VMs is installed but turned off on this machine/);
  assert.match(html, /data-testid="sandbox-module-turn-on"[^>]*>Turn it on</);
  assert.match(html, /href="\/settings\/components\?component=terminals\.sandbox"/);
  assert.doesNotMatch(html, SPINNER_WORDS);
  assert.doesNotMatch(html, /Ask the node|Recent sandboxed runs/);
  const blocked = routed(<SandboxesTabOff blocked />);
  assert.match(blocked, /blocked on this machine/);
  assert.doesNotMatch(blocked, /sandbox-module-turn-on/);
  // The tab takes the off shape through the same notice; pending shows nothing.
  assert.match(routed(<SandboxesTab shape="off" />), /installed but turned off on this machine/);
  assert.match(routed(<SandboxesTab shape="blocked" />), /blocked on this machine/);
  assert.equal(routed(<SandboxesTab shape="pending" />), "");
});

test("unread: the tab says the module's state could not be read, then shows its sections", () => {
  const html = routed(<SandboxesTab shape="unread" />);
  assert.match(html, /data-unread/);
  assert.ok(html.includes(UNREAD_TEXT.replace(/'/g, "&#x27;").replace(/>/g, "&gt;")), html.slice(0, 400));
  assert.match(html, /Ask the node/);
  assert.match(html, /Recent sandboxed runs/);
  // The tab's shape for a failed component read is "unread", not "on".
  assert.equal(sandboxesTabShape({ compiledIn: true, state: undefined, known: false, failed: true }), "unread");
  assert.doesNotMatch(routed(<SandboxesTab shape="on" />), /data-unread/);
});

test("active: the tab's sections render and no module-off notice", () => {
  const html = routed(<SandboxesTab shape="on" />);
  assert.match(html, /Ask the node/);
  assert.match(html, /Recent sandboxed runs/);
  assert.match(html, /Apps/);
  assert.doesNotMatch(html, /turned off on this machine|sandbox-module-off/);
});
