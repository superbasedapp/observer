import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// v1.49.2 N8 (S-NODE audit): at 390 x 844 the Settings page header squeezed
// its subtitle into a narrow column beside the Reload and help buttons. The
// header stacks its right slot below sm, as the AI apps pages do (U-32,
// appsPhoneLayout.test.ts); the live check is the subtitle at full width at
// 390 px.
const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("the Settings page header stacks its buttons below sm", () => {
  const src = read("../pages/Settings.tsx");
  assert.match(src, /<PageHeader\s+icon=\{navIcon\("settings"\)\}\s+title="Settings"[\s\S]{0,400}className="flex-col sm:flex-row"/);
});
