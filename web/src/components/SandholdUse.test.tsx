// Render tests of the SandHold card's Use SandHold and Stop using SandHold
// buttons (components/SandholdUse.tsx) and where they show, one test per
// state.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { SandholdUse } from "@/components/SandholdUse";
import { SandholdPanel } from "@/components/SandholdConnect";
import { SandboxIsolationPicker } from "@/components/SandboxIsolationPicker";
import type { SandholdUseView } from "@/lib/sandholdUse";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

const fresh: SandholdUseView = {
  in_use: false,
  changes: [
    { setting: "components: terminals.sandbox.sandhold", label: "Turn on SandHold sandboxes (the component)", from: "off", to: "on" },
    { setting: "terminal.sandbox.enabled", label: "Turn on sandboxed launches", from: "false", to: "true" },
    { setting: "terminal.sandbox.backends", label: "Put SandHold first in the sandbox backends, so New Terminal starts on it", from: "[bwrap]", to: "[sandhold, bwrap]" },
    { setting: "terminal.sandbox.default_on", label: "Start New Terminal with Run in sandbox checked", from: "false", to: "true" },
  ],
  fingerprint: "fp",
  can_undo: false,
  undo: [],
};
const inUse: SandholdUseView = {
  in_use: true,
  changes: [],
  can_undo: true,
  undo: [
    { setting: "terminal.sandbox.enabled", label: "Turn sandboxed launches back off", from: "true", to: "false" },
    {
      setting: "components: terminals.sandbox.sandhold",
      label: "Turn SandHold sandboxes (the component) back off; sandboxes for your AI apps, which run on SandHold, go off too",
      from: "on",
      to: "off",
    },
  ],
  undo_fingerprint: "fpu",
  kept: ["terminal.sandbox.default_on"],
  kept_why: { "terminal.sandbox.default_on": "you changed it again since Use SandHold" },
};

const place = (use?: SandholdUseView) => ({ confirm_token: "t", use });

test("not in use: the Use SandHold button and what it is for, no list yet", () => {
  const html = renderToStaticMarkup(<SandholdUse place={place(fresh)} />);
  assert.match(html, />Use SandHold</);
  assert.match(html, /You see every setting it changes first, and can undo it/);
  assert.doesNotMatch(html, /Make these changes/);
  assert.doesNotMatch(html, /Stop using SandHold/);
});

test("review: every setting with its old and new value before anything changes", () => {
  const html = renderToStaticMarkup(<SandholdUse place={place(fresh)} initial={{ phase: "review", mode: "use" }} />);
  assert.match(html, /Use SandHold changes these settings on this machine:/);
  assert.match(html, /Turn on SandHold sandboxes \(the component\): off to on/);
  assert.match(html, /\[bwrap\] to \[sandhold, bwrap\]/);
  assert.match(html, /terminal\.sandbox\.default_on/);
  assert.match(html, /Making these changes sends nothing off this machine/);
  assert.match(html, />Make these changes</);
  assert.match(html, />Cancel</);
});

test("done: the next step is Connect", () => {
  const html = renderToStaticMarkup(
    <SandholdUse place={place(inUse)} initial={{ phase: "done", mode: "use" }} next={<span>NEXT-CONNECT</span>} />,
  );
  assert.match(html, /SandHold is in use: New Terminal starts on it once this machine is connected to a node/);
  assert.match(html, /NEXT-CONNECT/);
});

test("refused: the daemon's reason and fix (an agent's click)", () => {
  const html = renderToStaticMarkup(
    <SandholdUse
      place={place(fresh)}
      initial={{
        phase: "refused",
        mode: "use",
        message: "An AI agent asked to turn on SandHold for this machine's sandboxed terminals. Only a person does that.",
        fix: "Press Use SandHold on the SandHold card in Terminals > Settings > Sandboxes, or in New Terminal, yourself.",
      }}
    />,
  );
  assert.match(html, /role="alert"/);
  assert.match(html, /Only a person does that\. Press Use SandHold/);
  assert.match(html, />Use SandHold</);
});

test("in use: Stop using SandHold, its list says the AI apps' sandboxes go off too, and names what it leaves alone", () => {
  assert.match(renderToStaticMarkup(<SandholdUse place={place(inUse)} />), />Stop using SandHold</);
  const html = renderToStaticMarkup(<SandholdUse place={place(inUse)} initial={{ phase: "review", mode: "undo" }} />);
  assert.match(html, /Stop using SandHold puts these back:/);
  assert.match(html, /Turn sandboxed launches back off: true to false/);
  assert.match(html, /sandboxes for your AI apps, which run on SandHold, go off too: on to off/);
  assert.match(html, /Left as they are: terminal\.sandbox\.default_on \(you changed it again since Use SandHold\)/);
  assert.match(html, />Put these back</);
  // Set up by hand: nothing to undo, no button.
  assert.equal(renderToStaticMarkup(<SandholdUse place={place({ ...inUse, can_undo: false, undo: [] })} />).includes("Stop using"), false);
});

test("changed again since (no longer in use): Stop using SandHold still puts the rest back (S3)", () => {
  const partly: SandholdUseView = { ...inUse, in_use: false, changes: fresh.changes, fingerprint: "fp" };
  const html = renderToStaticMarkup(<SandholdUse place={place(partly)} />);
  assert.match(html, />Stop using SandHold</);
});

test("a managed node after Use SandHold: the component is kept, with why, and the effective note shows", () => {
  const managed: SandholdUseView = {
    ...inUse,
    kept: ["the SandHold component"],
    kept_why: { "the SandHold component": "your organization manages this machine's components, so it stays on" },
    effective: "Your organization's sandbox backends setting applies over this machine's: New Terminal offers bwrap.",
  };
  const html = renderToStaticMarkup(<SandholdUse place={place(managed)} initial={{ phase: "review", mode: "undo" }} />);
  assert.match(html, /the SandHold component \(your organization manages this machine&#x27;s components, so it stays on\)/);
  const idle = renderToStaticMarkup(<SandholdUse place={place(managed)} />);
  assert.match(idle, /Your organization&#x27;s sandbox backends setting applies over this machine&#x27;s: New Terminal offers bwrap\./);
});

test("an organization that sets the backends: its reason, no button", () => {
  const html = renderToStaticMarkup(
    <SandholdUse place={place({ ...fresh, refused: "Your organization sets this machine's sandbox backends, so SandHold cannot be put first here." })} />,
  );
  assert.match(html, /Your organization sets/);
  assert.doesNotMatch(html, />Use SandHold</);
});

test("an older daemon with no use view renders nothing", () => {
  assert.equal(renderToStaticMarkup(<SandholdUse place={place(undefined)} />), "");
});

const config = { template: "", box_binary: "", timeout_seconds: 900, max_lifetime_seconds: 86400, allow_pause: false };
type View = Parameters<typeof SandholdPanel>[0]["view"];
const row = (state: string, compiled = true) => ({ id: "terminals.sandbox.sandhold", state, compiled, reason: "", selected: false, in_base: false });

test("the card before SandHold is selected: a SandHold card that offers Use SandHold, never the editor", () => {
  const view = { configured: true, components: [row("available")] } as unknown as View;
  const html = renderToStaticMarkup(<SandholdPanel value={config} view={view} writable onChange={() => {}} />);
  assert.match(html, /data-testid="sandhold-off"/);
  assert.match(html, /Not turned on here/);
  assert.doesNotMatch(html, /SandHold template/);
  // Not in this build, or blocked by the organization: no card at all.
  for (const v of [
    { configured: true, components: [row("absent", false)] },
    { configured: true, components: [row("blocked")] },
    { configured: true, components: [] },
  ]) {
    assert.equal(renderToStaticMarkup(<SandholdPanel value={config} view={v as unknown as View} writable onChange={() => {}} />), "");
  }
});

test("New Terminal: the SandHold row while it is off gets the Use SandHold line", () => {
  const opts = [
    { id: "none", label: "None", disabled: false, beta: false },
    { id: "sandhold", label: "SandHold (your node) - process", disabled: true, beta: true, needsModule: true },
  ];
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <SandboxIsolationPicker options={opts} value="none" disabled={false} reason={null} chip={null} onChange={() => {}} />
    </MemoryRouter>,
  );
  assert.match(html, /data-testid="isolation-sandhold-use"/);
  const on = renderToStaticMarkup(
    <MemoryRouter>
      <SandboxIsolationPicker
        options={[opts[0], { ...opts[1], needsModule: false, disabled: false }]}
        value="none"
        disabled={false}
        reason={null}
        chip={null}
        onChange={() => {}}
      />
    </MemoryRouter>,
  );
  assert.doesNotMatch(on, /isolation-sandhold-use/);
});

test("New Terminal: the SandHold row this machine has not connected to gets Connect beside its reason", () => {
  const opts = [
    { id: "none", label: "None", disabled: false, beta: false },
    { id: "sandhold", label: "SandHold (your node) - process", disabled: true, beta: true },
  ];
  const unavailable = [
    { id: "sandhold", label: "SandHold (your node)", reason: "not connected", notes: [], connect: true },
    { id: "e2b", label: "E2B", reason: "no key", notes: [] },
  ];
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <SandboxIsolationPicker options={opts} value="none" disabled={false} reason={null} chip={null} unavailable={unavailable} onChange={() => {}} />
    </MemoryRouter>,
  );
  assert.equal(html.match(/data-testid="isolation-sandhold-connect"/g)?.length, 1);
});

test("the card's Agree for a project: a project picker and what agreeing means, nothing sent before a launch", async () => {
  const { SandholdCardConsent } = await import("@/components/sandboxHosted/SandholdCardConsent");
  const html = renderToStaticMarkup(<SandholdCardConsent />);
  assert.match(html, /data-testid="sandhold-card-consent"/);
  assert.match(html, /Agree for a project/);
  assert.match(html, /Pick a project/);
  assert.match(html, /Nothing is sent until a launch/);
  // No project picked yet: no consent screen, so no Agree button.
  assert.doesNotMatch(html, />Agree</);
});
