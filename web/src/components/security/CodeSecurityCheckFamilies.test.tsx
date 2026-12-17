// Component tests of the Coverage tab's "What is checked" (security coverage
// gaps plan section 2): every family is listed with its state in words,
// including the ones not selected, and the card is absent without rows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { CheckFamiliesCard, familyStateWords, type CheckFamily } from "@/pages/codesecurity/CheckFamiliesCard";
import { familyRunState, type Availability } from "@/lib/scannerProblems";
import { MemoryRouter } from "react-router-dom";

const families = [
  { family: "dependency_vulnerabilities", label: "Dependency vulnerabilities", components: ["security.scan.scalibr", "security.scan.osv"], state: "on" },
  { family: "code_rules", label: "Code rules", components: ["security.scan.opengrep"], state: "not_selected" },
  { family: "iac", label: "Infrastructure as code", components: ["security.scan.trivy", "security.scan.kics"], state: "not_in_build" },
  { family: "package_provenance", label: "Package provenance", components: ["security.deps"], state: "off", note: `[security.deps] provenance = "off"` },
];

test("every family is listed with its state and components", () => {
  const html = renderToStaticMarkup(<MemoryRouter><CheckFamiliesCard families={families} /></MemoryRouter>);
  assert.match(html, /data-testid="check-families"/);
  assert.match(html, /1 of 4 checking families on/);
  assert.match(html, /data-family="code_rules"/);
  assert.match(html, />not selected</);
  assert.match(html, />not in this build</);
  assert.match(html, /security\.scan\.trivy, security\.scan\.kics/);
  assert.match(html, /provenance = &quot;off&quot;/);
});

test("no rows (an older daemon): no card", () => {
  assert.equal(renderToStaticMarkup(<CheckFamiliesCard families={undefined} />), "");
  assert.equal(renderToStaticMarkup(<CheckFamiliesCard families={[]} />), "");
});

test("familyStateWords: one row per state, an unknown state reads as its id", () => {
  assert.deepEqual(familyStateWords("on"), { words: "on", tone: "success" });
  assert.deepEqual(familyStateWords("off"), { words: "off", tone: "warn" });
  assert.equal(familyStateWords("not_selected").words, "not selected");
  assert.equal(familyStateWords("not_in_build").words, "not in this build");
  assert.deepEqual(familyStateWords("brand_new"), { words: "brand new", tone: "neutral" });
});

test("on means it runs: blocked, not installed and waiting say so; names first, keys secondary", () => {
  const on: CheckFamily[] = [
    { family: "dependency_vulnerabilities", label: "Dependency vulnerabilities", components: ["security.scan.scalibr", "security.scan.osv"], state: "on" },
    { family: "code_rules", label: "Code rules", components: ["security.scan.opengrep"], state: "on" },
    { family: "iac", label: "Infrastructure as code", components: ["security.scan.trivy", "security.scan.kics"], state: "on" },
    { family: "passive_dast", label: "Passive DAST", components: ["security.dast"], state: "on" },
  ];
  const blocked: Availability = { state: "install_blocked", words: "install blocked by your organization", why: "" };
  const availability = new Map<string, Availability>([
    ["security.scan.osv", blocked],
    ["security.scan.opengrep", blocked],
    ["security.scan.trivy", blocked],
    ["security.scan.kics", { state: "not_installed", words: "not installed", why: "" }],
  ]);
  const titles: Record<string, string> = { "security.scan.osv": "Dependency scan (osv-scanner)", "security.scan.opengrep": "Code rules (Opengrep)" };
  const nameOf = (c: string) => titles[c] ?? c;
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <CheckFamiliesCard families={on} nameOf={nameOf} runState={(f) => familyRunState(f, availability, new Set(["security.dast"]), nameOf)} />
    </MemoryRouter>,
  );
  assert.match(html, /4 of 4 checking families on, 3 of them not running here\. Each row that is not running says why and where it is turned on\./);
  assert.doesNotMatch(html, /Turn one on in Scanners/);
  assert.match(html, />on · install blocked by your organization</);
  assert.match(html, />on · not installed</);
  assert.match(html, />on · waiting for your accept</);
  // The dependency family runs (scalibr), and names the scanner that cannot.
  assert.match(html, /Dependency scan \(osv-scanner\): install blocked by your organization/);
  // The human name first, the key as small mono text after it.
  assert.match(html, /Code rules \(Opengrep\)<\/span><span class="font-mono[^"]*">security\.scan\.opengrep</);
});
