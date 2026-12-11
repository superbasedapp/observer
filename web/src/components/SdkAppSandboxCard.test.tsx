// Render tests of the App sandbox tokens card (components/SdkAppSandboxCard.tsx).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import {
  AppSandboxTokens,
  appsSandboxSelected,
  consentFor,
  parseProfiles,
  refusalMessage,
  type SdkAppsPlace,
} from "@/components/SdkAppSandboxCard";
import { ApiError } from "@/lib/api";
import type { ComponentsView } from "@/lib/componentState";

const place: SdkAppsPlace = {
  apps: [],
  runs: [],
  backend: "sandhold",
  node: "https://node.example.com",
  backend_problem: "",
  consent_text:
    'The app "<app>" may create sandbox boxes on SandHold (https://node.example.com). The files and code it sends leave this machine for that node.',
  quota: { boxes_at_once: 2, runs_per_minute: 30, box_minutes_per_day: 240 },
  lifetime_seconds: 900,
  max_lifetime_seconds: 86400,
  confirm_token: "t",
};

const noop = () => {};
const render = (p: SdkAppsPlace, minted: Parameters<typeof AppSandboxTokens>[0]["minted"] = null) =>
  renderToStaticMarkup(
    <AppSandboxTokens
      place={p}
      minted={minted}
      busy=""
      error=""
      onMint={noop}
      onRevoke={noop}
      onConsent={noop}
      onDismiss={noop}
    />,
  );

test("the component gate: only an active apps.sandbox shows the card", () => {
  const view = (state: string, configured = true) =>
    ({ configured, components: [{ id: "apps.sandbox", state }] }) as unknown as ComponentsView;
  assert.equal(appsSandboxSelected(undefined), false);
  assert.equal(appsSandboxSelected(view("active", false)), false);
  assert.equal(appsSandboxSelected(view("inactive")), false);
  assert.equal(appsSandboxSelected(view("active")), true);
});

test("no apps: the node, the limits, the consent text and a mint button that waits for the tick", () => {
  const html = render(place);
  assert.match(html, /data-sdk-state="backend"/);
  assert.match(html, /https:\/\/node.example.com/);
  assert.match(html, /15 min/);
  assert.match(html, /24 h/);
  assert.match(html, /The app &quot;this app&quot; may create sandbox boxes/);
  assert.match(html, /Agree and mint<\/button>/);
  assert.match(html, /<button[^>]*disabled[^>]*>Agree and mint/);
  assert.match(html, /No app tokens yet/);
});

test("no backend: said, and minting is off", () => {
  const html = render({ ...place, backend: "", node: "", backend_problem: "No sandbox backend that can hold app boxes is on." });
  assert.match(html, /data-sdk-state="no-backend"/);
  assert.match(html, /<fieldset[^>]*disabled/);
});

test("the minted token is shown once with its variable name", () => {
  const html = render(place, { app_id: "app_0123456789abcdef", name: "bot", token: "sbat1_secret", env: "SUPERBASED_APP_TOKEN", message: "" });
  assert.match(html, /data-sdk-state="minted"/);
  assert.match(html, /value="sbat1_secret"/);
  assert.match(html, /SUPERBASED_APP_TOKEN/);
});

test("apps: revoke for an active one, consent when needed, never for a revoked one", () => {
  const html = render({
    ...place,
    apps: [
      { id: "app_a", name: "one", scopes: ["sdk:sandbox"], profiles: ["(default)"], status: "active", minted_by: "cli", created_at: "2026-12-07T10:00:00Z", open_boxes: 1, box_minutes_today: 15, consent_needed: true },
      { id: "app_b", name: "two", scopes: ["sdk:sandbox"], profiles: ["python"], status: "revoked", minted_by: "dashboard", created_at: "2026-12-07T09:00:00Z", open_boxes: 0, box_minutes_today: 0, consent_needed: false },
    ],
    runs: [{ run_label: "sdk-1", app: "app_a", app_name: "one", backend: "sandhold", box_id: "box1", created_at: "2026-12-07T10:00:00Z", minutes: 15, execs: 2, last_outcome: "ok" }],
  });
  assert.match(html, /consent needed/);
  assert.match(html, /Agree for this node/);
  assert.equal((html.match(/>Revoke</g) ?? []).length, 1);
  assert.match(html, /Boxes apps made \(1\)/);
  assert.match(html, /box1/);
  assert.match(html, /open/);
});

test("helpers: profiles, consent text, refusal message", () => {
  assert.deepEqual(parseProfiles(" python, node  gpu,,"), ["python", "node", "gpu"]);
  assert.deepEqual(parseProfiles(""), []);
  assert.match(consentFor(place.consent_text, "bot"), /The app "bot" may/);
  assert.equal(
    refusalMessage(new ApiError(409, "/api/sdk/apps/mint", '{"error":"consent_required","message":"Agree first."}')),
    "Agree first.",
  );
  assert.equal(refusalMessage(new ApiError(403, "/x", "forbidden: cross-origin request")), "forbidden: cross-origin request");
});
