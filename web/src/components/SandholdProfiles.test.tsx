// Render tests of the SandHold Profiles section and the New Terminal
// profile picker (components/SandholdProfiles.tsx,
// components/SandholdProfilePicker.tsx). Static markup only: the reads,
// the poll and the writes run in effects and handlers, and their logic is
// lib/sandholdProfiles.ts's (sandholdProfiles.test.ts) and
// lib/livePoll.ts's (livePoll.test.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { SandholdProfiles } from "@/components/SandholdProfiles";
import { SandholdProfilePicker } from "@/components/SandholdProfilePicker";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

test("the Profiles section says it is reading before the node answers", () => {
  const html = renderToStaticMarkup(<SandholdProfiles confirmToken="t" />);
  assert.match(html, /Reading the node&#x27;s profiles/);
  assert.doesNotMatch(html, /data-testid="sandhold-secret-editor"/, "no secret editor before a person opens one");
});

test("the picker waits for the list and says where profiles are made", () => {
  const html = renderToStaticMarkup(<SandholdProfilePicker value={null} onChange={() => {}} />);
  assert.match(html, /data-testid="new-terminal-sandhold-profile"/);
  assert.match(html, /<select[^>]*disabled=""/);
  assert.match(html, /No profile: the account&#x27;s isolation and network/);
  assert.match(html, /on the SandHold card in Terminals &gt; Settings &gt; Sandboxes/);
});
