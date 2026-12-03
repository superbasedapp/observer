// Pins the D8 copy table (apps seam build contract 2.9): every state says why,
// the next step and a deep link, and the dashboard's mirror matches
// internal/planechoice/guidance.go row for row, byte for byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  GUIDANCE,
  INSTALL_DEVELOPER_UNIX,
  INSTALL_DEVELOPER_WINDOWS,
  commandFor,
  guidanceFor,
  guidanceOS,
  isExternalLink,
  linkHref,
  linkLabel,
  type GuidanceState,
} from "./unavailableGuidance.ts";

const STATES: GuidanceState[] = [
  "apps_not_in_build",
  "no_app_configured",
  "coding_off",
  "coding_apps_only",
  "no_coding_sessions",
  "apps_only_refused",
  "capability_mismatch",
  "key_not_bound",
  "service_mismatch",
  "sign_out_judged_removed",
];

const goSource = readFileSync(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../internal/planechoice/guidance.go"),
  "utf8",
);

// goString finds the Go string literal of a field in one table row, by the
// row's state constant's value.
function goConsts(): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of goSource.matchAll(/(Guidance[A-Za-z]+)\s+GuidanceState\s*=\s*"([^"]+)"/g)) out.set(m[1], m[2]);
  for (const m of goSource.matchAll(/(InstallDeveloper[A-Za-z]+)\s*=\s*"([^"]+)"/g)) out.set(m[1], m[2]);
  return out;
}

type GoRow = { state: string; why: string; next: string; command: string; commandWindows: string; link: string };

function goRows(): GoRow[] {
  const consts = goConsts();
  const table = goSource.slice(goSource.indexOf("var guidanceTable"));
  const body = table.slice(0, table.indexOf("\n}\n"));
  const rows: GoRow[] = [];
  // Rows start at their State field, on the brace's line or the next one
  // (gofumpt puts each field on its own line).
  for (const chunk of body.split(/\{\s*State:\s*/).slice(1)) {
    const field = (name: string): string => {
      const m = new RegExp(`${name}:\\s*("(?:[^"\\\\]|\\\\.)*"|[A-Za-z]+)`).exec(chunk);
      if (!m) return "";
      return m[1].startsWith('"') ? (JSON.parse(m[1]) as string) : (consts.get(m[1]) ?? `?${m[1]}`);
    };
    const stateConst = /^([A-Za-z]+)/.exec(chunk)?.[1] ?? "";
    rows.push({
      state: consts.get(stateConst) ?? `?${stateConst}`,
      why: field("Why"),
      next: field("Next"),
      command: field("Command"),
      commandWindows: field("CommandWindows"),
      link: field("Link"),
    });
  }
  return rows;
}

test("the table names exactly the node's unavailable and refused states, in order", () => {
  assert.deepEqual(
    GUIDANCE.map((g) => g.state),
    STATES,
  );
});

test("every state has a why, a next step and a link", () => {
  for (const g of GUIDANCE) {
    assert.ok(g.why.trim(), `${g.state} has a why`);
    assert.ok(g.next.trim(), `${g.state} has a next step`);
    assert.ok(g.link.trim(), `${g.state} has a link`);
    assert.ok(!/[–—]/.test(g.why + g.next), `${g.state} uses no em or en dash`);
    assert.ok(!/not available\.?$/i.test(g.why) || g.next, `${g.state} never stops at not available`);
  }
});

test("the mirror matches internal/planechoice/guidance.go byte for byte", () => {
  const rows = goRows();
  assert.equal(rows.length, GUIDANCE.length, "same number of rows");
  rows.forEach((r, i) => {
    const g = GUIDANCE[i];
    assert.equal(g.state, r.state, `row ${i} state`);
    assert.equal(g.why, r.why, `${g.state} why`);
    assert.equal(g.next, r.next, `${g.state} next`);
    assert.equal(g.command ?? "", r.command, `${g.state} command`);
    assert.equal(g.commandWindows ?? "", r.commandWindows, `${g.state} command_windows`);
    assert.equal(g.link, r.link, `${g.state} link`);
  });
  const consts = goConsts();
  assert.equal(INSTALL_DEVELOPER_UNIX, consts.get("InstallDeveloperUnix"));
  assert.equal(INSTALL_DEVELOPER_WINDOWS, consts.get("InstallDeveloperWindows"));
});

test("the command follows the OS", () => {
  const g = guidanceFor("apps_not_in_build");
  assert.equal(commandFor(g, "unix"), INSTALL_DEVELOPER_UNIX);
  assert.equal(commandFor(g, "windows"), INSTALL_DEVELOPER_WINDOWS);
  const same = guidanceFor("coding_apps_only");
  assert.equal(commandFor(same, "windows"), "observer apps on --full");
  assert.equal(commandFor(guidanceFor("sign_out_judged_removed"), "unix"), "");
  assert.equal(guidanceOS("Win32"), "windows");
  assert.equal(guidanceOS("MacIntel"), "unix");
  assert.equal(guidanceOS(undefined), "unix");
});

test("every link resolves to a dashboard route or a docs URL", () => {
  const cases: [string, string][] = [
    ["/settings#components", "/settings/components"],
    ["/settings#observability", "/settings?section=observability"],
    ["/settings/components", "/settings/components"],
    ["/settings?section=observability", "/settings?section=observability"],
    ["/apps", "/apps"],
    ["/policies", "/policies"],
    ["https://superbased.app/docs/getting-started/install#edition-installer", "https://superbased.app/docs/getting-started/install#edition-installer"],
  ];
  for (const [link, want] of cases) assert.equal(linkHref(link), want, link);
  for (const g of GUIDANCE) {
    const href = linkHref(g.link);
    assert.ok(isExternalLink(href) || (href.startsWith("/") && !href.includes("#")), `${g.state} link ${href} is navigable`);
    assert.ok(linkLabel(g.link), `${g.state} link has a label`);
  }
});
