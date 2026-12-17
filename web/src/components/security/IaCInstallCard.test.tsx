// Component tests of the Code security page's IaC scanners card (dashboard
// CLI parity plan B-CS2), rendered with react-dom/server under node's test
// runner (scripts/test-components.mjs). The pure rules are pinned in
// src/lib/codeSecurityIac.test.ts; these prove the card renders them: one
// row per selected engine, an Install button only while a pin is owed, the
// blocked words where the install cannot run, and nothing at all when no
// engine is selected.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { IaCInstallCardView } from "@/components/security/IaCInstallCard";
import type { IaCEngineRow } from "@/lib/codeSecurityIac";

function row(over: Partial<IaCEngineRow> = {}): IaCEngineRow {
  return {
    component: "security.scan.trivy",
    driver: "trivy",
    kind: "process",
    compiled: true,
    platform: "untested",
    beta: true,
    note: "",
    labels: [],
    selected: true,
    installed: false,
    install_pin: "aa11",
    install_bytes: 42_000_000,
    install_consent: "Downloads Trivy",
    ...over,
  };
}

function render(engines: IaCEngineRow[]): string {
  return renderToStaticMarkup(<IaCInstallCardView data={{ engines, confirm_token: "t" }} onInstalled={() => {}} />);
}

test("no selected engine renders nothing", () => {
  assert.equal(render([row({ selected: false }), row({ driver: "kics", compiled: false })]), "");
  assert.equal(renderToStaticMarkup(<IaCInstallCardView data={null} onInstalled={() => {}} />), "");
});

test("an engine owed an install offers it, with its size", () => {
  const html = render([row()]);
  assert.match(html, /IaC scanners/);
  assert.match(html, /data-testid="iac-install-trivy"/);
  assert.match(html, /Install Trivy\.\.\./);
  assert.match(html, /about 42 MB download/);
  assert.match(html, /Not installed/);
});

test("an installed engine and a blocked one offer no install", () => {
  const html = render([
    row({ installed: true, install_pin: "", note: "Trivy: /usr/bin/trivy sha256 aa: verified", labels: ["isolated only"] }),
    row({ driver: "kics", component: "security.scan.kics", install_pin: "", install_blocked: "no vendor release for this platform" }),
  ]);
  assert.doesNotMatch(html, /Install Trivy\.\.\./);
  assert.doesNotMatch(html, /Install KICS\.\.\./);
  assert.match(html, /Installed/);
  assert.match(html, /Runs only in an isolated sandbox/, "the run label reads in words");
  assert.match(html, /Install blocked/);
  assert.match(html, /cannot be installed here: no vendor release for this platform/);
});

test("a blocked line keeps its reason code out of the sentence", () => {
  // An older daemon's words carry the code; a code with no fix row stays small text.
  const html = render([
    row({
      driver: "kics",
      component: "security.scan.kics",
      install_pin: "",
      install_blocked: "something new (some_new_reason)",
    }),
  ]);
  assert.match(html, /something new<span[^>]*>\(some_new_reason\)<\/span>/);
});

test("a blocked engine shows its fix: the reason in words and what to do", () => {
  const html = render([
    row({
      driver: "kics",
      component: "security.scan.kics",
      install_pin: "",
      install_blocked: "your organization provides no scanner mirror (managed_node_uses_org_mirror)",
      install_blocked_code: "managed_node_uses_org_mirror",
    }),
  ]);
  assert.match(html, /data-testid="fix-engine-managed_node_uses_org_mirror"/);
  assert.match(html, /does not provide KICS yet/);
  assert.doesNotMatch(html, /\(managed_node_uses_org_mirror\)/);
});

test("KICS with no vendor release links its install page and the switches, never an install button", () => {
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <IaCInstallCardView
        data={{
          engines: [
            row({
              driver: "kics",
              component: "security.scan.kics",
              install_pin: "",
              install_blocked: "KICS publishes no release binaries (no_vendor_release)",
              install_blocked_code: "no_vendor_release",
              os: "linux",
              self_build_dir: "/home/u/.cache/superbased-observer/scanners/kics/bin",
            }),
          ],
        }}
        onInstalled={() => {}}
      />
    </MemoryRouter>,
  );
  assert.match(html, /KICS publishes no release programs/);
  assert.match(html, /KICS install page/);
  assert.match(html, /Scanner switches/);
  assert.doesNotMatch(html, /Install KICS\.\.\./);
  // The way through: the source build into the folder Observer reads KICS
  // from, the local allow setting, Check again and the off switch.
  assert.match(html, /go build -o &#x27;\/home\/u\/\.cache\/superbased-observer\/scanners\/kics\/bin\/kics&#x27; cmd\/console\/main\.go/);
  assert.match(html, /observer config set security\.scan\.kics\.allow_unpinned true/);
  assert.match(html, /data-testid="iac-kics-self-check"/);
  assert.match(html, /data-testid="iac-kics-self-off/);
});

test("an install in progress shows its megabytes and a Cancel; a cancelled one never reads as installed", () => {
  const running = render([row({ download: { id: "trivy", state: "running", done_bytes: 41_000_000, total_bytes: 162_000_000, started_at: "2026-12-15T10:00:00Z" } })]);
  assert.match(running, /Installing/);
  assert.match(running, /Downloading Trivy: 41 of 162 MB\./);
  assert.match(running, /data-testid="iac-download-trivy-cancel"/);
  assert.doesNotMatch(running, /Install Trivy\.\.\./);
  const cancelled = render([row({ download: { id: "trivy", state: "cancelled", done_bytes: 41_000_000, total_bytes: 162_000_000, started_at: "2026-12-15T10:00:00Z" } })]);
  assert.match(cancelled, /The download of Trivy was cancelled after 41 MB\. Nothing from it was installed/);
  assert.match(cancelled, /Install Trivy\.\.\./);
  assert.doesNotMatch(cancelled, />Installed</);
});

test("the card never sends the user to a terminal for the install", () => {
  // The CLI twin may be named in the dialog, never as the only way.
  const html = render([row()]);
  assert.doesNotMatch(html, /Settings &gt; Code security/);
});
