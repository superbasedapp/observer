// Component tests of the Code security Overview
// (web/src/pages/codesecurity/OverviewTab.tsx) and its Assessments rider
// tab's governance (lib/governance.ts withRiderTabsHidden), rendered with
// react-dom/server under node's test runner (scripts/test-components.mjs).
// What they pin:
//   - Needs attention is one row per vulnerable package (its version,
//     ecosystem, worst severity, open advisories and projects, linking to
//     that package's findings) beside the worst other issues (a secret or a
//     code rule by its title, linking to that issue's findings), worst
//     severity first;
//   - the scanner problems list says each problem once with its next step,
//     keeps the scanners that are off or unavailable as quiet lines with no
//     button of their own, and says so plainly when nothing is wrong;
//   - with no scan from this page, Last scan names the newest scan any
//     project records, never "no scan has run";
//   - the security assessments and the framework mapping are no longer on
//     the Overview (one quiet line points to the Assessments tab, which
//     mounts the assessments card);
//   - an organization that hides Overview hides Assessments with it.

import { test } from "node:test";
import assert from "node:assert/strict";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import {
  AttentionList,
  OPEN_ISSUES_PATH,
  ProblemList,
  RecordedLastScan,
  advisoriesParams,
  attentionHref,
  attentionRows,
  issueLines,
  newestScan,
  otherIssueCategories,
  OverviewTab,
} from "@/pages/codesecurity/OverviewTab";
import { AssessmentsTab } from "@/pages/codesecurity/AssessmentsTab";
import type { SecurityScan } from "@/pages/codesecurity/useSecurityScan";
import {
  EMPTY_FINDINGS_FILTERS,
  findingsHref,
  groupDrillDown,
  type FindingGroup,
  type FindingGroupsPage,
  type FindingsFacets,
} from "@/lib/codeSecurityApi";
import { problemCounts, scannerProblems, type ScannerProblem } from "@/lib/scannerProblems";
import type { ScanStep, SecurityProject, SecurityStatus } from "@/lib/codeSecurity";
import { buildUrl } from "@/lib/api";
import { apiCache, type ApiState } from "@/lib/useApi";
import { withRiderTabsHidden, type Governance } from "@/lib/governance";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

// A package group (GET /api/security/findings/groups?by=package): one
// package version, its findings over every advisory and project.
const PKG: FindingGroup = {
  key: "npm next@16.2.12",
  category: "vulnerable_dependency",
  ecosystem: "npm",
  package: "next@16.2.12",
  message: "Known vulnerability in a npm dependency (CVE-2026-75604, GHSA-p293-qw3h-jr36).",
  count: 275,
  projects: 25,
  max_severity: "critical",
  first_seen: "2026-11-02T17:57:20Z",
  last_seen: "2026-12-13T08:27:52Z",
};

const PKG_HIGH: FindingGroup = {
  ...PKG,
  key: "npm lodash@4.17.20",
  package: "lodash@4.17.20",
  count: 20,
  projects: 20,
  max_severity: "high",
};

// An issue group of a dependency (the by=issue read names its package).
const DEP: FindingGroup = {
  key: "GHSA-p6mc-m468-83gw|package|npm lodash@4.17.20",
  rule_id: "GHSA-p6mc-m468-83gw",
  category: "vulnerable_dependency",
  ecosystem: "npm",
  package: "lodash@4.17.20",
  message: "Prototype pollution in lodash",
  count: 20,
  projects: 20,
  max_severity: "high",
  first_seen: "2026-11-01T00:00:00Z",
  last_seen: "2026-11-06T00:00:00Z",
};

const SECRET: FindingGroup = {
  key: "generic-api-key|path|config/dev.env",
  rule_id: "generic-api-key",
  category: "secret",
  rel_path: "config/dev.env",
  message: "Generic API key",
  count: 1,
  projects: 1,
  max_severity: "critical",
  first_seen: "2026-11-01T00:00:00Z",
  last_seen: "2026-11-06T00:00:00Z",
};

function html(node: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);
}

function attr(href: string): string {
  return `href="${href.replaceAll("&", "&amp;")}"`;
}

/** prime stores data as the cached answer of path with params. */
async function prime<T>(path: string, params: Parameters<typeof buildUrl>[1], data: T): Promise<void> {
  await apiCache.fetch(buildUrl(path, params), async () => data);
}

function groupsPage(total: number): FindingGroupsPage {
  return { by: "issue", groups: [], total, page: 1, limit: 1, by_severity: {} };
}

test("issueLines: a dependency by its package, anything else by its message", () => {
  assert.deepEqual(issueLines(DEP), { title: "lodash@4.17.20", detail: "npm · Prototype pollution in lodash" });
  assert.deepEqual(issueLines(SECRET), { title: "Generic API key", detail: "generic-api-key · config/dev.env" });
  assert.deepEqual(issueLines({ ...SECRET, message: undefined }), { title: "generic-api-key", detail: "config/dev.env" });
});

test("otherIssueCategories: every open category but dependencies, sorted; null before the read", () => {
  assert.equal(otherIssueCategories(null), null);
  const facets: FindingsFacets = {
    total: 10,
    facets: {
      severity: [],
      category: [
        { value: "vulnerable_dependency", count: 7 },
        { value: "test_tampering", count: 2 },
        { value: "secret", count: 1 },
        { value: "iac", count: 0 },
      ],
      driver: [],
      ecosystem: [],
      language: [],
      project: [],
      status: [],
      baseline: [],
      fix: [],
    },
  };
  assert.deepEqual(otherIssueCategories(facets), ["secret", "test_tampering"]);
});

test("attentionRows: one row per package, merged with the other issues worst first", () => {
  const rows = attentionRows([PKG, PKG_HIGH], [SECRET, DEP]);
  // The dependency issue is left out: its package already has a row.
  assert.deepEqual(
    rows.map((r) => `${r.kind}:${r.group.key}`),
    [`package:${PKG.key}`, `issue:${SECRET.key}`, `package:${PKG_HIGH.key}`],
  );
  // Worst severity first, then the most projects; at most `max` rows.
  assert.equal(attentionRows([PKG, PKG_HIGH], [SECRET], 2).length, 2);
  assert.deepEqual(attentionRows([], []), []);
});

test("a package row names the version, its ecosystem, advisories and projects, and opens its findings", async () => {
  await prime(OPEN_ISSUES_PATH, advisoriesParams(PKG), groupsPage(11));
  const rows = attentionRows([PKG], [SECRET]);
  const out = html(<AttentionList rows={rows} />);
  assert.match(out, /next@16\.2\.12/);
  assert.match(out, /npm · 11 open advisories/);
  assert.match(out, /25 projects</);
  assert.match(out, /critical/);
  // Once, however many advisories the package has.
  assert.equal(out.match(/next@16\.2\.12/g)?.length, 1);
  // The package's findings, grouped by issue (each advisory once).
  const pkgHref = findingsHref({ pkg: "next@16.2.12", ecosystem: ["npm"] });
  assert.equal(attentionHref(rows[0]!), pkgHref);
  assert.ok(out.includes(attr(pkgHref)), `missing link ${pkgHref}`);
  assert.doesNotMatch(pkgHref, /group=none/);
  // The secret keeps its title and its one-issue drill-down.
  assert.match(out, /Generic API key/);
  assert.match(out, /1 project</);
  assert.ok(out.includes(attr(findingsHref(groupDrillDown("issue", SECRET, EMPTY_FINDINGS_FILTERS)))));
});

test("a package row says no advisory count until that read answers", () => {
  const other: FindingGroup = { ...PKG, key: "Go golang.org/x/net@0.1.0", ecosystem: "Go", package: "golang.org/x/net@0.1.0" };
  const out = html(<AttentionList rows={attentionRows([other], [])} />);
  assert.match(out, /golang\.org\/x\/net@0\.1\.0/);
  assert.doesNotMatch(out, /advisor/);
});

function project(hash: string, runs: SecurityProject["runs"], over: Partial<SecurityProject> = {}): SecurityProject {
  return { project_root_hash: hash, name: hash, active: true, state: "clean", reason: "clean", blocking: 0, open: 0, counts: [], runs, ...over };
}

test("scanner problems: each once with its next step; scanners that are off stay quiet", () => {
  const projects = ["a", "b"].map((h) =>
    project(h, [{ driver: "osv", scope: "scheduled", outcome: "not_scanned", reason: "not_installed", findings: 0, started_at: "", duration_ms: 0 }]),
  );
  const steps: ScanStep[] = [{ id: "code", label: "Code rules (Opengrep)", ready: false, reason: "not selected (security.scan.opengrep)" }];
  const out = html(<ProblemList problems={scannerProblems(projects, steps)} onOpenTab={() => {}} />);
  assert.equal(out.match(/osv-scanner is not installed/g)?.length, 1, "one row, not one per project");
  assert.match(out, /2 projects not checked with it/);
  assert.match(out, /Install it or turn it off/);
  assert.match(out, /Off on this machine/);
  assert.match(out, /Opengrep is turned off/);
  assert.doesNotMatch(out, /security\.scan/, "no config key on screen");
  assert.doesNotMatch(out, /ran without a problem/);
});

// A scanner that is off with nothing to do here (not available on a managed
// machine, not in this build): its action is null.
const UNAVAILABLE: ScannerProblem = {
  driver: "iac.kics",
  reason: "KICS is not installed: your organization provides no scanner mirror",
  words: "KICS is not available on this managed machine",
  setup: true,
  kind: "off",
  projects: [],
  action: null,
};

test("scanner problems: an unavailable scanner is a quiet line with no button and needs no attention", () => {
  const out = html(<ProblemList problems={[UNAVAILABLE]} onOpenTab={() => {}} />);
  assert.match(out, /KICS is not available on this managed machine/);
  assert.match(out, /Every scanner that is on ran without a problem\./);
  assert.doesNotMatch(out, /<button/, "nothing to press");
  assert.equal(problemCounts([UNAVAILABLE]).attention, 0);
});

test("scanner problems: one Turn on button serves the off rows when any of them can be turned on", () => {
  const steps: ScanStep[] = [{ id: "code", label: "Code rules (Opengrep)", ready: false, reason: "not selected (security.scan.opengrep)" }];
  const turnedOff = scannerProblems([], steps);
  // The unavailable row first: the button must not depend on the first row.
  const out = html(<ProblemList problems={[UNAVAILABLE, ...turnedOff]} onOpenTab={() => {}} />);
  assert.equal(out.match(/Turn on in Scanners/g)?.length, 1);
});

test("scanner problems: nothing wrong says so", () => {
  const out = html(<ProblemList problems={[]} onOpenTab={() => {}} />);
  assert.match(out, /Every scanner that is on ran without a problem\./);
  assert.doesNotMatch(out, /Off on this machine/);
});

test("newestScan: the most recent scan any project records, with that project's name", () => {
  const projects = [
    project("a", [], { name: "older", last_scan_at: "2026-12-14T08:00:00Z" }),
    project("b", [], { name: "superbased-observer", last_scan_at: "2026-12-14T09:57:00Z" }),
    project("c", [], { name: "never-scanned" }),
  ];
  assert.deepEqual(newestScan(projects), { at: "2026-12-14T09:57:00Z", project: "superbased-observer" });
  assert.equal(newestScan([project("c", [])]), null);
  assert.equal(newestScan([]), null);
});

test("Last scan without a scan from this page: the newest recorded scan, or that none is recorded", () => {
  const now = Date.parse("2026-12-14T10:00:00Z");
  const status = (projects: SecurityProject[]): SecurityStatus => ({ module: "active", projects });
  const recorded = html(
    <RecordedLastScan
      status={status([project("b", [], { name: "superbased-observer", last_scan_at: "2026-12-14T09:57:00Z" })])}
      onOpenScan={() => {}}
      now={now}
    />,
  );
  assert.match(recorded, /Last scan 3 mins ago · superbased-observer/);
  assert.match(recorded, /Scan now/);
  assert.doesNotMatch(recorded, /since the daemon started/);
  assert.match(html(<RecordedLastScan status={status([project("c", [])])} onOpenScan={() => {}} />), /No scan recorded yet/);
  // Without the status read: neither claim.
  const unknown = html(<RecordedLastScan status={null} onOpenScan={() => {}} />);
  assert.doesNotMatch(unknown, /No scan recorded yet|Last scan /);
  assert.match(unknown, /Scan now/);
});

function ready<T>(data: T): ApiState<T> {
  return {
    data,
    loading: false,
    error: null,
    reload: () => {},
    isStale: false,
    isRefreshing: false,
    updatedAt: 1,
    denied: false,
    status: null,
    deniedPermission: null,
    notInstalled: null,
  };
}

const NO_SCAN: SecurityScan = {
  view: null,
  loading: false,
  error: null,
  denied: false,
  job: null,
  running: false,
  sending: false,
  start: async () => {},
  startProject: async () => {},
  startAll: async () => {},
  cancel: async () => {},
  reload: () => {},
};

test("the Overview keeps posture, attention, scanners, coverage and the last scan; assessments have their own tab", () => {
  const status = ready<SecurityStatus>({
    module: "active",
    projects: [project("b", [], { name: "superbased-observer", last_scan_at: "2026-12-14T09:57:00Z" })],
  });
  const out = html(<OverviewTab status={status} scan={NO_SCAN} onOpenScan={() => {}} onOpenTab={() => {}} />);
  for (const card of ["Needs attention", "Scanner problems", "Coverage", "Last scan"]) assert.match(out, new RegExp(card));
  assert.doesNotMatch(out, /Security assessments|data-testid="assess-card"/, "the assessments card moved to its tab");
  assert.doesNotMatch(out, /Framework coverage|data-testid="framework-report"/, "the framework mapping moved to Coverage");
  assert.ok(out.includes(attr("/code-security?tab=assessments")), "one quiet line points to the Assessments tab");
  assert.match(out, /Last scan .* · superbased-observer/);
  assert.doesNotMatch(out, /No scan has run from this page/);
});

test("the Assessments tab mounts the security assessments card", () => {
  const out = html(<AssessmentsTab projects={[project("b", [], { name: "superbased-observer", root_path: "/home/u/superbased-observer" })]} />);
  assert.match(out, /data-testid="code-security-assessments"/);
  assert.match(out, /data-testid="assess-card"/);
});

function governance(hiddenTabs: string[]): Governance {
  return {
    active: true,
    state: "applied",
    version: 1,
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
    notice: {},
    visibility: { hidden_tabs: hiddenTabs } as Governance["visibility"],
  };
}

test("governance: hiding Code security's Overview hides its Assessments rider; nothing else changes", () => {
  const gov = governance(["code-security/overview"]);
  const out = withRiderTabsHidden(gov);
  assert.deepEqual(out.visibility?.hidden_tabs, ["code-security/overview", "code-security/assessments"]);
  assert.deepEqual(gov.visibility?.hidden_tabs, ["code-security/overview"], "the daemon's answer is not mutated");
  // Nothing hidden, or another tab hidden: the same posture object.
  for (const g of [governance([]), governance(["code-security/findings"]), governance(["security/overview"])]) {
    assert.equal(withRiderTabsHidden(g), g);
  }
  const bare: Governance = { ...governance([]), visibility: undefined };
  assert.equal(withRiderTabsHidden(bare), bare);
});
