// Component test of Settings > AI Apps "App this key is for" (finding AE-2):
// the dashboard form of `observer sdk sign-in --app`. The field's checks are
// pinned in src/lib/sdkDestination.test.ts; this pins the field itself.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { SdkKeyAppField } from "@/pages/settings/SdkDestinationCard";

const render = (value: string) => renderToStaticMarkup(<SdkKeyAppField value={value} disabled={false} onChange={() => {}} />);

test("the app field names the service name and one app per key", () => {
  const html = render("");
  assert.match(html, /App this key is for/);
  assert.match(html, /service name/);
  assert.match(html, /one app per key/i);
  assert.match(html, /bound to no app/);
});

test("the app field shows the app it was given", () => {
  assert.match(render("checkout"), /value="checkout"/);
});
