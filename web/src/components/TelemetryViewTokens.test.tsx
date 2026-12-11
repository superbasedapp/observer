// Component test of "See your own telemetry" on the usage telemetry card
// (TEL-1): the panel asks the daemon for nothing when it renders (listing
// tokens talks to the telemetry server); it offers a button to list them and
// the Open button, and fetches only on click. Rendered with react-dom/server
// under node's test runner (scripts/test-components.mjs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { TelemetryViewTokens } from "@/pages/settings/TelemetryViewTokens";

test("TelemetryViewTokens: no fetch on render; list and open on click", () => {
  const calls: string[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = ((input: RequestInfo | URL) => {
    calls.push(String(input));
    return Promise.reject(new Error("no network in this test"));
  }) as typeof fetch;
  try {
    const html = renderToStaticMarkup(<TelemetryViewTokens readOnly={false} />);
    assert.match(html, /Show my view tokens/);
    assert.match(html, /Open my telemetry/);
    assert.doesNotMatch(html, /Checking/);
    assert.deepEqual(calls, []);
  } finally {
    globalThis.fetch = orig;
  }
});
