// Component tests of the node top bar's clutter fix (L-266 item 7): no "Open
// in new tab" / "Copy link" in the bar, one "Open in browser" only inside a
// frame (the VS Code panel), no density control in the bar, and one Compact
// switch in Settings, Appearance. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { BREADCRUMB_GROUP_CLASS, TopBar } from "@/components/TopBar";
import { AppearanceCard } from "@/pages/settings/AppearanceCard";
import { FilterProvider } from "@/lib/filters";
import { ThemeProvider } from "@/lib/theme";
import { DensityToggle } from "@shared/primitives/DensityToggle";
import { OpenInBrowser, isEmbeddedFrame } from "@shared/primitives/PageLinkTools";

function render(node: React.ReactNode, at = "/sessions"): string {
  return renderToStaticMarkup(
    <ThemeProvider>
      <MemoryRouter initialEntries={[at]}>
        <FilterProvider>{node}</FilterProvider>
      </MemoryRouter>
    </ThemeProvider>,
  );
}

test("the node top bar has no link tools and no density control", () => {
  const html = render(<TopBar onHelp={() => {}} onMenu={() => {}} />);
  assert.doesNotMatch(html, /Open in new tab/);
  assert.doesNotMatch(html, /Copy link/);
  assert.doesNotMatch(html, /aria-label="Density"/);
  assert.doesNotMatch(html, /open-in-browser/, "a browser tab is not a frame");
  assert.match(html, /aria-label="Theme"/, "the theme stays: it is a real three-way choice");
  assert.match(html, /data-testid="plane-crumb"/);
});

test("Open in browser shows only inside a frame", () => {
  assert.equal(renderToStaticMarkup(<OpenInBrowser embedded={false} href="http://127.0.0.1:8822/sessions" />), "");
  const html = renderToStaticMarkup(<OpenInBrowser embedded href="http://127.0.0.1:8822/sessions" />);
  assert.match(html, /data-testid="open-in-browser"/);
  assert.match(html, /href="http:\/\/127.0.0.1:8822\/sessions"/);
  assert.match(html, /target="_blank"/);
  assert.match(html, /Open in browser/);
});

test("isEmbeddedFrame: top differs from self, or cannot be read", () => {
  const w = {};
  assert.equal(isEmbeddedFrame({ top: w, self: w }), false);
  assert.equal(isEmbeddedFrame({ top: {}, self: w }), true);
  const crossOrigin = {
    get top(): unknown {
      throw new Error("SecurityError");
    },
    self: w,
  };
  assert.equal(isEmbeddedFrame(crossOrigin), true);
  assert.equal(isEmbeddedFrame(undefined), false);
});

test("Compact is one switch; the stored values stay comfortable and compact", () => {
  const off = renderToStaticMarkup(<DensityToggle value="comfortable" onChange={() => {}} />);
  assert.match(off, /role="switch" aria-checked="false" aria-label="Compact"/);
  assert.match(off, /Off: comfortable spacing, the default/);
  assert.doesNotMatch(off, /radiogroup|Comfortable<\/span>/, "no two-segment control");
  const on = renderToStaticMarkup(<DensityToggle value="compact" onChange={() => {}} />);
  assert.match(on, /role="switch" aria-checked="true" aria-label="Compact"/);
  // The switch reports the stored modes, so a saved choice survives.
  const seen: string[] = [];
  const el = DensityToggle({ value: "comfortable", onChange: (m) => seen.push(m) }) as React.ReactElement<{
    children: React.ReactElement<{ onChange: (on: boolean) => void }>;
  }>;
  el.props.children.props.onChange(true);
  el.props.children.props.onChange(false);
  assert.deepEqual(seen, ["compact", "comfortable"]);
});

test("Settings, Appearance holds the theme and the Compact switch", () => {
  const html = render(<AppearanceCard />, "/settings?section=appearance");
  assert.match(html, /data-testid="settings-appearance"/);
  assert.match(html, /id="appearance"/);
  assert.match(html, />Appearance</);
  assert.match(html, /aria-label="Theme"/);
  assert.match(html, /role="switch"[^>]*aria-label="Compact"/);
});

test("the breadcrumb's group label waits for 2xl, so the page name fits at 1,440 px (e2e n4)", () => {
  // At 1,440 px (xl) the group label cut the page's own name ("Overvi...").
  assert.equal(BREADCRUMB_GROUP_CLASS, "hidden 2xl:inline");
  // The fork's folded nav (lib/navLayout.ts) names a group only for an
  // Advanced page; Sessions sits in the unnamed main list, so this reads
  // Projects (Advanced, Insights).
  const html = render(<TopBar onHelp={() => {}} onMenu={() => {}} />, "/projects");
  assert.match(html, /<span class="hidden 2xl:inline" data-testid="crumb-group">Insights</);
  assert.doesNotMatch(html, /class="hidden xl:inline"/, "no breadcrumb segment hides only below xl");
});
