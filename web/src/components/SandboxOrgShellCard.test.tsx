// The org-hosted OpenShell section asks the daemon for nothing until its
// driver is selected (v1.49.2 N5): the daemon answers the section's routes
// 404 while no hosted driver is active, which a default node logged as a
// console error on every visit to Terminals > Settings. Rendered with
// react-dom/server under node's test runner (scripts/test-components.mjs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { ORG_SHELL_COMPONENT, SandboxOrgShellCard, orgShellDriverSelected } from "@/components/SandboxOrgShellCard";
import type { ComponentsView } from "@/lib/componentState";

function view(configured: boolean, rows: { id: string; state: "active" | "available" }[]): ComponentsView {
  return {
    configured,
    base: "all",
    add: [],
    remove: [],
    binary_distro: "",
    components_digest: "",
    compiled_count: rows.length,
    active_count: rows.filter((r) => r.state === "active").length,
    components: rows.map((r) => ({ id: r.id, state: r.state, reason: "", compiled: true, selected: r.state === "active", in_base: true })),
    issues: [],
    restart_note: "",
  };
}

test("orgShellDriverSelected follows the daemon's opt-in rule", () => {
  assert.equal(orgShellDriverSelected(undefined), false, "not loaded yet");
  assert.equal(orgShellDriverSelected(view(false, [{ id: ORG_SHELL_COMPONENT, state: "active" }])), false, "no [components] block");
  assert.equal(orgShellDriverSelected(view(true, [{ id: ORG_SHELL_COMPONENT, state: "available" }])), false, "driver available, not active");
  assert.equal(orgShellDriverSelected(view(true, [{ id: "terminals.sandbox.e2b", state: "active" }])), false, "another hosted driver");
  assert.equal(orgShellDriverSelected(view(true, [{ id: ORG_SHELL_COMPONENT, state: "active" }])), true);
});

test("the card renders nothing, and so asks nothing, while its driver is not selected", () => {
  assert.equal(renderToStaticMarkup(<SandboxOrgShellCard view={undefined} />), "");
  assert.equal(renderToStaticMarkup(<SandboxOrgShellCard view={view(true, [{ id: "terminals.sandbox.e2b", state: "active" }])} />), "");
});

test("with its driver selected the card reads the organization's status", () => {
  const html = renderToStaticMarkup(<SandboxOrgShellCard view={view(true, [{ id: ORG_SHELL_COMPONENT, state: "active" }])} />);
  assert.match(html, /Reading your organization(&#x27;|')s sandbox status/);
});
