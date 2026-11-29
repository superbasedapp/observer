// The portal's Settings, Appearance (L-266 item 7): the theme and one
// Compact switch, which left the top bar.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { ThemeProvider } from "@shared/lib/useTheme";
import { Settings } from "../pages/Settings";
import { NAV_ITEMS } from "../lib/nav";

test("Settings, Appearance holds the theme and the Compact switch", () => {
  const html = renderToStaticMarkup(
    <ThemeProvider app="webcloud">
      <Settings />
    </ThemeProvider>,
  );
  assert.match(html, /data-testid="settings-appearance"/);
  assert.match(html, />Appearance</);
  assert.match(html, /aria-label="Theme"/);
  assert.match(html, /role="switch" aria-checked="false" aria-label="Compact"/);
  assert.ok(NAV_ITEMS.some((i) => i.to === "/settings"), "the nav reaches it");
});

test("the portal top bar has no density control", () => {
  const src = readFileSync(topBarPath(), "utf8");
  assert.doesNotMatch(src, /DensityToggle|useDensity/);
});

// topBarPath finds the top bar source whether the run starts in the app or
// at the repository root (the bundled test no longer sits beside it).
function topBarPath(): string {
  const rel = "src/components/TopBar.tsx";
  const hit = [resolve(process.cwd(), rel), resolve(process.cwd(), "webcloud", rel)].find((f) => existsSync(f));
  assert.ok(hit, "TopBar.tsx not found");
  return hit;
}
