// Component tests of the Sandbox isolation card's App sandbox limits group,
// the node home of [terminal.sandbox.apps] (docs/sdk-sandbox.md "Settings"):
// its fields show the draft's values, 0 reads as the default, the backend
// picker offers only what the daemon says can hold app boxes, an edit
// reaches the draft, and Save sends it in the PUT body. Rendered with
// react-dom/server (scripts/test-components.mjs).

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import {
  APPS_LIMIT_FIELDS,
  SandboxAppsLimitsGroup,
  appsBackendOptions,
  appsLimitsProblem,
  editAppsLimit,
  putSandboxConfig,
  sandboxConfigEqual,
  type SandboxAppsConfig,
  type TerminalSandboxConfig,
} from "@/components/SandboxSettingsCard";
import type { SdkBackendChoice } from "@/components/SdkAppSandboxCard";
import { applyLoaded, editDraft, emptySave, isDirty, runSave } from "@/lib/configSave";

// React warns that a layout effect does nothing on the server; the chip uses
// one, and the warning says nothing about these tests.
const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

const apps: SandboxAppsConfig = {
  backend: "sandhold",
  timeout_seconds: 600,
  max_lifetime_seconds: 7200,
  boxes_at_once: 3,
  runs_per_minute: 10,
  box_minutes_per_day: 120,
};

const defaults: SandboxAppsConfig = {
  backend: "",
  timeout_seconds: 0,
  max_lifetime_seconds: 0,
  boxes_at_once: 0,
  runs_per_minute: 0,
  box_minutes_per_day: 0,
};

const sandhold: SdkBackendChoice = { id: "sandhold", label: "SandHold", selected: true };

type GroupProps = Parameters<typeof SandboxAppsLimitsGroup>[0];

const render = (over: Partial<GroupProps> = {}) =>
  renderToStaticMarkup(
    <SandboxAppsLimitsGroup value={apps} choices={[sandhold]} listed={["bwrap", "sandhold"]} writable onChange={() => {}} {...over} />,
  );

function input(html: string, name: string): string {
  const m = html.match(new RegExp(`<input[^>]*name="${name}"[^>]*>`));
  assert.ok(m, `no ${name} field`);
  return m[0];
}

test("the group shows the draft's values and the backend", () => {
  const html = render();
  assert.match(html, /App sandbox limits/);
  assert.match(html, /data-testid="sandbox-apps-limits"/);
  for (const f of APPS_LIMIT_FIELDS) {
    assert.match(input(html, f.key), new RegExp(` value="${apps[f.key]}"`), f.key);
  }
  assert.match(html, /Boxes open at once, per app/);
  assert.match(html, /<span class="font-mono">sandhold<\/span>/);
  assert.doesNotMatch(html, /role="alert"/);
});

test("0 reads as each field's default, and an empty backend as Automatic", () => {
  const html = render({ value: defaults });
  for (const f of APPS_LIMIT_FIELDS) {
    const field = input(html, f.key);
    assert.match(field, / value=""/, f.key);
    assert.match(field, new RegExp(` placeholder="${f.fallback}"`), f.key);
    assert.match(f.help, new RegExp(`Empty or 0 uses the default, ${f.fallback}\\b`), f.key);
  }
  assert.match(html, /<span>Automatic<\/span>/);
});

test("a read-only card disables every field and the backend picker", () => {
  const html = render({ writable: false });
  for (const f of APPS_LIMIT_FIELDS) assert.match(input(html, f.key), /disabled=""/, f.key);
  const chip = elements(
    SandboxAppsLimitsGroup({ value: apps, choices: [sandhold], listed: ["sandhold"], writable: false, onChange: () => {} }),
  ).find((e) => e.props.labelledBy === "sandbox-apps-backend-label");
  assert.ok(chip, "no backend picker");
  assert.equal(chip.props.disabled, true);
});

test("a value the daemon would refuse is flagged before Save", () => {
  assert.equal(appsLimitsProblem(apps), "");
  assert.equal(appsLimitsProblem(defaults), "");
  assert.match(appsLimitsProblem({ ...apps, timeout_seconds: 10 }), /lifetime \(seconds\): 60 to 86400/);
  assert.match(appsLimitsProblem({ ...apps, boxes_at_once: 65 }), /1 to 64/);
  assert.match(appsLimitsProblem({ ...apps, box_minutes_per_day: 92_161 }), /1 to 92160/);
  assert.match(appsLimitsProblem({ ...apps, max_lifetime_seconds: 300 }), /cannot be shorter/);
  // An unset lifetime is the default 900, which a longest life of 600 is under.
  assert.match(appsLimitsProblem({ ...defaults, max_lifetime_seconds: 600 }), /cannot be shorter/);
  assert.match(render({ value: { ...apps, runs_per_minute: 601 } }), /role="alert"[^>]*>Runs a minute, per app: 1 to 600/);
});

test("the backend picker offers Automatic and the daemon's choices, greyed out with the reason", () => {
  const values = (opts: ReturnType<typeof appsBackendOptions>) => opts.map((o) => [o.value, o.disabled ?? false]);
  assert.deepEqual(values(appsBackendOptions("", [sandhold], ["bwrap", "sandhold"])), [
    ["", false],
    ["sandhold", false],
  ]);
  const unlisted = appsBackendOptions("", [sandhold], ["bwrap"]);
  assert.equal(unlisted[1].disabled, true);
  assert.match(String(unlisted[1].title), /Backends list/);
  const off = appsBackendOptions("", [{ ...sandhold, selected: false }], ["sandhold"]);
  assert.equal(off[1].disabled, true);
  assert.match(String(off[1].title), /module is off/);
  // A saved value no row offers stays listed, so it round-trips, and says why.
  const hand = appsBackendOptions("bwrap", [sandhold], ["bwrap", "sandhold"]);
  assert.deepEqual(values(hand), [
    ["", false],
    ["sandhold", false],
    ["bwrap", true],
  ]);
  assert.match(String(hand[2].detail), /cannot hold app boxes/);
  // No choices read yet: only Automatic.
  assert.deepEqual(values(appsBackendOptions("", [], ["bwrap"])), [["", false]]);
  // While the choices are unknown (reading, or the read failed), a saved
  // value is listed without the claim that it cannot hold app boxes.
  const unknown = appsBackendOptions("sandhold", [], ["sandhold"], false);
  assert.deepEqual(values(unknown), [
    ["", false],
    ["sandhold", false],
  ]);
  assert.doesNotMatch(String(unknown[1].detail), /cannot hold/);
  assert.match(String(unknown[1].detail), /not known/);
});

test("the group passes the unknown state through while the choices are read", () => {
  const chip = elements(
    SandboxAppsLimitsGroup({
      value: apps,
      choices: [],
      choicesNote: "Reading the backends that can hold app boxes.",
      listed: ["sandhold"],
      writable: true,
      onChange: () => {},
    }),
  ).find((e) => e.props.labelledBy === "sandbox-apps-backend-label");
  assert.ok(chip, "no backend picker");
  const opts = chip.props.options as ReturnType<typeof appsBackendOptions>;
  assert.equal(opts.length, 2);
  assert.doesNotMatch(String(opts[1].detail), /cannot hold/);
});

type El = { props: Record<string, unknown> & { children?: unknown } };

// elements walks a rendered tree's host and component elements (a function
// component's own render is not expanded, so the chip's props are reachable).
function elements(node: unknown, out: El[] = []): El[] {
  if (Array.isArray(node)) {
    for (const n of node) elements(n, out);
  } else if (node && typeof node === "object" && "props" in node) {
    out.push(node as El);
    elements((node as El).props.children, out);
  }
  return out;
}

test("an edit of a field or the backend reaches the draft", () => {
  let got: SandboxAppsConfig | null = null;
  const tree = elements(SandboxAppsLimitsGroup({ value: apps, choices: [sandhold], listed: ["sandhold"], writable: true, onChange: (v) => (got = v) }));
  const boxes = tree.find((e) => e.props.name === "boxes_at_once");
  assert.ok(boxes, "no boxes_at_once field");
  const typeInto = boxes.props.onChange as (e: { target: { value: string } }) => void;
  typeInto({ target: { value: "5" } });
  assert.deepEqual(got, { ...apps, boxes_at_once: 5 });
  typeInto({ target: { value: "" } });
  assert.deepEqual(got, { ...apps, boxes_at_once: 0 }, "an emptied field is the default");
  const chip = tree.find((e) => e.props.labelledBy === "sandbox-apps-backend-label");
  assert.ok(chip, "no backend picker");
  (chip.props.onChange as (v: string) => void)("");
  assert.deepEqual(got, { ...apps, backend: "" });
});

test("editAppsLimit keeps a whole number, never below 0", () => {
  assert.equal(editAppsLimit(apps, "runs_per_minute", "2.7").runs_per_minute, 2);
  assert.equal(editAppsLimit(apps, "runs_per_minute", "-3").runs_per_minute, 0);
  assert.equal(editAppsLimit(apps, "runs_per_minute", "x").runs_per_minute, 0);
  assert.equal(editAppsLimit(apps, "runs_per_minute", " ").runs_per_minute, 0);
  assert.equal(editAppsLimit(apps, "runs_per_minute", "Infinity").runs_per_minute, 0);
  assert.equal(editAppsLimit(apps, "runs_per_minute", "1e999").runs_per_minute, 0);
  assert.equal(editAppsLimit(apps, "runs_per_minute", "-Infinity").runs_per_minute, 0);
  assert.deepEqual(editAppsLimit(apps, "runs_per_minute", "7"), { ...apps, runs_per_minute: 7 });
});

const saved: TerminalSandboxConfig = {
  enabled: true,
  backend: "bwrap",
  home_mode: "tmpfs",
  default_on: false,
  allow_remote_clone: false,
  remote_allowed_hosts: [],
  allow_worktree_source: false,
  workspaces_dir: "",
  workspace_retention_days: 7,
  mask_paths: [],
  extra_ro_binds: [],
  extra_rw_binds: [],
  prep_timeout_seconds: 120,
  backends: ["bwrap", "sandhold"],
  setup: { allow_elevated: false },
  apps,
};

test("Save sends the edited apps block with the rest of the draft", async () => {
  let s = applyLoaded(emptySave<TerminalSandboxConfig>(), { block: saved, etag: "etag-1" }, sandboxConfigEqual);
  assert.equal(isDirty(s, sandboxConfigEqual), false);
  s = editDraft(s, (d) => ({ ...d, apps: editAppsLimit(d.apps ?? defaults, "boxes_at_once", "5") }));
  assert.equal(isDirty(s, sandboxConfigEqual), true, "an apps edit is an unsaved change");

  const bodies: TerminalSandboxConfig[] = [];
  const fetcher = (async (_path: string, _params?: unknown, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "null")) as TerminalSandboxConfig;
    bodies.push(body);
    return { restart_required: false, sandbox: body, config_etag: "etag-2" };
  }) as unknown as Parameters<typeof putSandboxConfig>[3];
  const { state } = await runSave(s, (body, baseEtag) => putSandboxConfig(body, baseEtag, "tok", fetcher));
  assert.equal(bodies.length, 1);
  assert.deepEqual(bodies[0].apps, { ...apps, boxes_at_once: 5 });
  assert.deepEqual({ ...bodies[0], apps: saved.apps }, saved, "nothing else in the body changed");
  assert.equal(isDirty(state, sandboxConfigEqual), false);
});
