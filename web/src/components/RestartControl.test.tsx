// Component tests of the frame's Restart control (L-495): every state of
// RestartControlButton in the top bar and in the phone drawer, its
// accessible name and description, the bar's label widths, and that the top
// bar and the drawer mount it. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { RestartControlButton } from "@/components/RestartControl";
import { TopBar } from "@/components/TopBar";
import { FilterProvider } from "@/lib/filters";
import { ThemeProvider } from "@/lib/theme";
import { restartControlView, type RestartControlInput } from "@/lib/restartControl";

const base: RestartControlInput = { remote: false, status: { available: true }, pending: false, restarting: false };

function button(input: Partial<RestartControlInput>, variant: "bar" | "drawer" = "bar", error: string | null = null): string {
  return renderToStaticMarkup(
    <RestartControlButton view={restartControlView({ ...base, ...input })} variant={variant} error={error} onClick={() => {}} />,
  );
}

test("ready: a button named Restart Observer, its label waiting for the wide bar", () => {
  const html = button({ status: { available: true, listener_handover: true } });
  assert.match(html, /<button type="button" aria-label="Restart Observer"/);
  assert.match(html, /data-state="ready"/);
  assert.match(html, /data-testid="restart-control-bar"/);
  assert.match(html, /class="hidden min-\[1600px\]:inline">Restart<\/span>/);
  assert.match(html, /AI sessions routed through its proxy stay connected/, "the hint is the description");
  assert.doesNotMatch(html, /disabled=""/);
  assert.doesNotMatch(html, /role="alert"/);
});

test("needed: Restart needed shows from md up, in the warn tone", () => {
  const html = button({ pending: true });
  assert.match(html, /data-state="needed"/);
  assert.match(html, /aria-label="Restart needed: restart Observer to apply saved settings"/);
  assert.match(html, /class="hidden md:inline">Restart needed<\/span>/);
  assert.match(html, /text-warn/);
});

test("restarting: disabled, says so", () => {
  const html = button({ restarting: true });
  assert.match(html, /data-state="restarting"/);
  assert.match(html, /disabled=""/);
  assert.match(html, /aria-label="Observer is restarting"/);
});

test("remote view: focusable, never a restart, the reason and the command in its description", () => {
  const html = button({ remote: true, status: null });
  assert.match(html, /data-state="unavailable"/);
  assert.doesNotMatch(html, /disabled=""/, "its click explains, so it stays focusable");
  assert.match(html, /aria-label="Restart Observer: not available here, shows how to restart it on the machine"/);
  assert.match(html, /open from another device, and restarting Observer is done on the machine itself\. Run observer restart on the machine\./);
});

test("standalone dashboard and a managed refusal: the daemon's reason and command", () => {
  const standalone = button({
    status: { available: false, unavailable_reason: "this dashboard runs on its own (observer dashboard)", unavailable_command: "observer restart" },
  });
  assert.match(standalone, /data-state="unavailable"/);
  assert.match(standalone, /this dashboard runs on its own \(observer dashboard\) Run observer restart on the machine\./);
  const managed = button({
    pending: true,
    status: { available: false, unavailable_reason: "your organization maintains the routes.", unavailable_command: "observer restart --keep-routes" },
  });
  assert.match(managed, />Restart needed</);
  assert.match(managed, /Run observer restart --keep-routes on the machine\./);
});

test("a restart that failed: an alert beside the control", () => {
  const bar = button({}, "bar", "The restart did not take, and Observer kept running: the new copy did not bind the proxy port");
  assert.match(bar, /role="alert" data-testid="restart-control-bar-error"/);
  assert.match(bar, />Restart failed</);
  const drawer = button({}, "drawer", "The restart did not take, and Observer kept running: x");
  assert.match(drawer, /role="alert" data-testid="restart-control-drawer-error"/);
  assert.match(drawer, /kept running: x/);
});

test("drawer: a full-width labelled row at every width", () => {
  const html = button({}, "drawer");
  assert.match(html, /data-testid="restart-control-drawer"/);
  assert.match(html, /w-full/);
  assert.match(html, /<span>Restart<\/span>/, "the drawer label is always visible");
});

test("the top bar mounts the control from sm up", () => {
  const html = renderToStaticMarkup(
    <ThemeProvider>
      <MemoryRouter initialEntries={["/sessions"]}>
        <FilterProvider>
          <TopBar onHelp={() => {}} onMenu={() => {}} />
        </FilterProvider>
      </MemoryRouter>
    </ThemeProvider>,
  );
  assert.match(html, /<span class="hidden sm:inline-flex">.*data-testid="restart-control-bar"/s);
});
