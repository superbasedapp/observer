// Component tests of the free-call label on the Cost page (FreeCallsPill over lib/costFree).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { FreeCallsPill } from "@/components/FreeCallsPill";

test("a row of only free calls carries the label free", () => {
  const html = renderToStaticMarkup(<FreeCallsPill free={3} turns={3} />);
  assert.match(html, />free</);
  // It is focusable: the explanation (lib/costFree freeCallsTip) is its tooltip, drawn on hover or focus.
  assert.match(html, /tabindex="0"/);
});

test("a mixed row says how many of its turns were free", () => {
  const html = renderToStaticMarkup(<FreeCallsPill free={2} turns={9} />);
  assert.match(html, />2 free</);
});

test("the window summary counts calls", () => {
  assert.match(renderToStaticMarkup(<FreeCallsPill free={1} summary />), />1 free call</);
  assert.match(renderToStaticMarkup(<FreeCallsPill free={5} summary />), />5 free calls</);
});

test("nothing is drawn when no call was free", () => {
  assert.equal(renderToStaticMarkup(<FreeCallsPill free={0} turns={4} />), "");
  assert.equal(renderToStaticMarkup(<FreeCallsPill free={undefined} turns={4} />), "");
  assert.equal(renderToStaticMarkup(<FreeCallsPill free={undefined} summary />), "");
});
