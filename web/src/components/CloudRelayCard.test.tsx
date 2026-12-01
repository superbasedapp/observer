// Component tests of the sealed cloud-session relay's "Add to Claude" steps
// (lane CCP-C, hardened by lane CCP-INT; Settings > Cloud Intelligence > Claude
// Code cloud sessions), rendered with react-dom/server under node's test
// runner (scripts/test-components.mjs): the three steps name the plugin and
// the marketplace, give the environment variables in paste order with the
// public key and the sender MAC secret, name the optional guard posture, and
// the network secret for the relay host; every gate reason reads as plain
// words.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { AddToClaudeSteps } from "@/pages/settings/CloudRelayCard";
import { RELAY_REASON, relayEnvLines, relayReasonText, type CloudRelayEnableResult } from "@/lib/cloudRelay";

const setup: CloudRelayEnableResult = {
  ok: true,
  key_id: "0123456789abcdef",
  public_key: "sborpk1_PUBLICKEY",
  token: "sborl_TOKEN",
  sender_mac: "sbormac1_SENDERMAC",
  relay_url: "https://relay.superbased.app",
  relay_host: "relay.superbased.app",
  env: {
    SBO_CLOUD_SESSION_RELAY_KEY: "sborpk1_PUBLICKEY",
    SBO_CLOUD_SESSION_DESTINATION: "relay",
    SBO_CLOUD_SESSION_RELAY_MAC: "sbormac1_SENDERMAC",
  },
  env_order: ["SBO_CLOUD_SESSION_DESTINATION", "SBO_CLOUD_SESSION_RELAY_KEY", "SBO_CLOUD_SESSION_RELAY_MAC"],
  optional_env: { SBO_CLOUD_SESSION_GUARD: "guard" },
  network_secret_host: "relay.superbased.app",
  network_secret_header: "Authorization",
  network_secret_value: "Bearer sborl_TOKEN",
  plugins_url: "https://claude.ai/customize/plugins",
  marketplace: "superbasedapp/plugins",
  plugin: "superbased@superbased",
  dropped_frames: 0,
};

test("AddToClaudeSteps: plugin, env lines with the sender secret in paste order, the guard option and the network secret", () => {
  const html = renderToStaticMarkup(<AddToClaudeSteps setup={setup} />);
  assert.match(html, /superbasedapp\/plugins/);
  assert.match(html, /superbased@superbased/);
  assert.match(html, /https:\/\/claude\.ai\/customize\/plugins/);
  assert.match(
    html,
    /SBO_CLOUD_SESSION_DESTINATION=relay\nSBO_CLOUD_SESSION_RELAY_KEY=sborpk1_PUBLICKEY\nSBO_CLOUD_SESSION_RELAY_MAC=sbormac1_SENDERMAC/,
  );
  assert.match(html, /never sent to the relay/);
  assert.match(html, /SBO_CLOUD_SESSION_GUARD=guard/);
  assert.match(html, /network secret for relay\.superbased\.app/);
  assert.match(html, /Bearer sborl_TOKEN/);
  assert.match(html, /Shown once/);
});

test("relayEnvLines keeps the paste order and drops an unset URL", () => {
  assert.equal(
    relayEnvLines({ SBO_CLOUD_SESSION_RELAY_KEY: "k", SBO_CLOUD_SESSION_DESTINATION: "relay", SBO_CLOUD_SESSION_RELAY_MAC: "m" }),
    "SBO_CLOUD_SESSION_DESTINATION=relay\nSBO_CLOUD_SESSION_RELAY_KEY=k\nSBO_CLOUD_SESSION_RELAY_MAC=m",
  );
});

test("every pull-gate reason has plain words", () => {
  for (const reason of [
    "not_opted_in",
    "opted_out",
    "consent_outdated",
    "no_relay_key",
    "not_registered",
    "registered_elsewhere",
    "not_signed_in",
  ]) {
    assert.ok(RELAY_REASON[reason], reason);
    assert.notEqual(relayReasonText(reason), reason);
  }
});
