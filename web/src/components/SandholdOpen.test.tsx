// Render tests of the SandHold card's Open in SandHold button
// (components/SandholdOpen.tsx): it shows only for a node over http(s), and
// says how this machine reaches the node, one sentence per connection kind.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { SandholdOpen } from "@/components/SandholdOpen";

const node = "https://node.example:48000";

test("a connected node: the button and how it signs in", () => {
  const html = renderToStaticMarkup(<SandholdOpen node={node} via="key" token="t" />);
  assert.match(html, />Open in SandHold</);
  assert.match(html, /one-minute sign-in link with the key it keeps/);
  assert.doesNotMatch(html, /disabled=""/);
});

test("an org member: no key is named", () => {
  const html = renderToStaticMarkup(<SandholdOpen node={node} via="org" token="t" />);
  assert.match(html, /short-lived token from your org/);
  assert.doesNotMatch(html, /the key it keeps/);
});

test("no node, or a node that is not a web address: nothing", () => {
  assert.equal(renderToStaticMarkup(<SandholdOpen via="key" token="t" />), "");
  assert.equal(renderToStaticMarkup(<SandholdOpen node="javascript:alert(1)" via="key" token="t" />), "");
});

test("no confirm token yet: the button waits", () => {
  assert.match(renderToStaticMarkup(<SandholdOpen node={node} via="key" token="" />), /disabled=""/);
});
