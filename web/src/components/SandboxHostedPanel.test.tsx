// Component test of the Hosted sandboxes panel's SandHold view
// (SandboxHostedPanel.tsx): with only SandHold selected the panel still
// shows the two limits that bound SandHold's kept-alive box, and nothing
// that applies only to the time-limited rows; the limits' note shows the
// number SandHold applies (an organization pin of 1000 with nothing local is
// 1000, not the 240 the field keeps). Nothing selected renders nothing.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { SandboxHostedPanel, type SandboxHostedConfig } from "@/components/SandboxHostedPanel";
import type { ComponentsView } from "@/lib/componentState";

const provider = { region: "", template: "", box_binary: "" };
const base: SandboxHostedConfig = {
  min_session_minutes: 30,
  key_custody: "home_relay",
  memory_images: "avoid",
  checkpoint_minutes: 5,
  max_run_minutes: 60,
  daily_box_minutes: 240,
  limits_set: { max_run_minutes: false, daily_box_minutes: true },
  kept_alive_limits: { max_run_minutes: 0, daily_box_minutes: 1000 },
  e2b: provider,
  modal: provider,
  vercel: provider,
  docker: provider,
};

const view = (active: string[]) =>
  ({
    configured: true,
    components: active.map((id) => ({ id, state: "active" })),
  }) as unknown as ComponentsView;

const render = (v: ComponentsView, pinned = new Set<string>()) =>
  renderToStaticMarkup(
    <MemoryRouter>
      <SandboxHostedPanel value={base} view={v} pinned={pinned} writable onChange={() => {}} />
    </MemoryRouter>,
  );

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;|&apos;/g, "'").replace(/\s+/g, " ");

test("hosted panel: nothing selected renders nothing", () => {
  assert.equal(render(view([])), "");
});

test("hosted panel: SandHold alone shows its two limits and the number it applies", () => {
  const t = text(render(view(["terminals.sandbox.sandhold"]), new Set(["hosted.daily_box_minutes"])));
  assert.match(t, /Box timeout/);
  assert.match(t, /Box-minutes per provider per day/);
  assert.match(t, /SandHold applies 1000 min to its kept-alive box \(your organization's limit\), not the 240 min shown/);
  assert.match(t, /SandHold applies no limit here/);
  // Nothing that applies only to the time-limited rows.
  assert.doesNotMatch(t, /Minimum session/);
  assert.doesNotMatch(t, /Transcript checkpoint/);
  assert.doesNotMatch(t, /time-limited row's box is created/);
  // The leftover list (with its Delete) is drawn by the status view, which
  // this panel now renders for SandHold alone too (it reads on mount).
  assert.match(t, /Reading hosted sandbox status/);
});

test("hosted panel: with a time-limited row too, the full panel and both numbers", () => {
  const t = text(render(view(["terminals.sandbox.sandhold", "terminals.sandbox.e2b"])));
  assert.match(t, /Minimum session/);
  assert.match(t, /SandHold applies 1000 min .*the 240 min shown is what the time-limited rows use/);
});
