import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import { LLMRTHostsEditor } from "./LLMRTHostsEditor.tsx";
import { CODE_SECURITY_SETTINGS } from "../../lib/codeSecuritySettings.ts";

const ROW = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.assessments.llmrt_allowed_hosts")!;

/** The opening tag of the Save button. */
const saveTag = (html: string) => html.match(/<button[^>]*data-testid="hosts-save"[^>]*>/)?.[0] ?? "";

const render = (props: Partial<Parameters<typeof LLMRTHostsEditor>[0]> = {}) =>
  renderToStaticMarkup(
    <LLMRTHostsEditor label={ROW.label} help={ROW.help} current={[]} onSave={async () => {}} testId="hosts" {...props} />,
  );

test("the editor is a labelled text area with the row's words, a Save button and a count, made of the design system's own controls", () => {
  const html = render({ current: ["gateway.example.org", "[::1]:8443"] });
  assert.match(html, /<textarea[^>]*data-testid="hosts"/);
  assert.match(html, />gateway\.example\.org\n\[::1\]:8443<\/textarea>/);
  assert.ok(html.includes("Hosts you say are your own app"), "the row's label");
  assert.match(html, /on each line/);
  assert.match(saveTag(html), /disabled/, "nothing typed, so nothing to save");
  assert.match(html, /2 of 16 hosts\./);
  // The text area is the first control, so a link to the row puts focus where you type.
  assert.ok(html.indexOf("<textarea") < html.indexOf("<button"));
  assert.doesNotMatch(html, /hosts-reset/, "no Undo while nothing is typed");
});

test("an empty list says what a run may then send to, and a held list of 17 is shown as it is", () => {
  assert.match(render(), /No hosts: a run may send only to this machine and your organization&#x27;s address\./);
  const held = Array.from({ length: 17 }, (_, i) => `h${i}.example.org`);
  const html = render({ current: held });
  assert.match(html, /17 of 16 hosts\./);
  assert.doesNotMatch(html, /role="alert"/, "a saved list is not blamed until it is changed");
});

test("a row that cannot be edited disables the box and the button and says why", () => {
  const html = render({ current: ["a.example.org"], disabled: true, title: "Managed by your organization" });
  assert.match(html, /<textarea[^>]*disabled/);
  assert.match(html, /title="Managed by your organization"/);
  assert.match(saveTag(html), /disabled/);
});

test("the editor's copy carries no config key, command or verdict", () => {
  const html = render({ current: ["a.example.org"] });
  assert.doesNotMatch(html, /llmrt_|security\.assessments|observer config|config\.toml/);
  assert.doesNotMatch(html, /\b(secure|safe|protected|passed|hardened)\b/i);
});
