// Component tests of the Code security page's Projects card and Findings
// card (web/src/pages/codesecurity), rendered with react-dom/server under
// node's test runner (scripts/test-components.mjs). The regression they pin:
// the page listed a project as the first 12 characters of its root hash,
// which read as a git commit id, and linked nothing. A row now names its
// project and links it to the Projects page detail, a finding links its
// project and its session, and a row with no project is plain text.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { ProjectsCard } from "@/pages/codesecurity/ProjectsCard";
import { FindingsCard } from "@/pages/codesecurity/FindingsCard";
import { BaselinesTab } from "@/pages/codesecurity/BaselinesTab";
import type { ApiState } from "@/lib/useApi";
import type { SecurityFinding, SecurityProject, SecurityStatus } from "@/lib/codeSecurity";

const HASH = "9afe4a86fa816d7b0a3fd01f80c25cbc449770305d468251aa8f1ed1c6d0b018";
const ORPHAN = "f0291b30a69afb1097ff664423afc98c27da82659e501bd7bf1a974d98611ae3";

function api<T>(data: T): ApiState<T> {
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

const projects: SecurityProject[] = [
  {
    project_root_hash: HASH,
    project_id: 345,
    name: "superbased-observer",
    root_path: "/mnt/d/programsx/superbased-observer",
    active: true,
    state: "dirty",
    reason: "open_findings",
    blocking: 0,
    open: 3,
    counts: [{ category: "secret", severity: "high", n: 3 }],
    last_scan_at: "2026-11-02T18:21:22Z",
    runs: [{ driver: "scalibr", scope: "scheduled", outcome: "failed", reason: "child exited", findings: 0, started_at: "", duration_ms: 0 }],
  },
  { project_root_hash: ORPHAN, name: "", active: false, state: "unknown", reason: "project_not_found", blocking: 0, open: 1, counts: [], runs: [] },
];

test("a project row names and links its project, never a bare hash", () => {
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <ProjectsCard status={api<SecurityStatus>({ module: "active", projects })} onScanProject={() => {}} onShowFindings={() => {}} />
    </MemoryRouter>,
  );
  assert.match(html, /href="\/projects\?project=345"[^>]*>superbased-observer</);
  assert.match(html, /Unknown project \(f0291b30\)/);
  assert.doesNotMatch(html, new RegExp(`>${HASH.slice(0, 12)}<`));
  assert.doesNotMatch(html, new RegExp(`>${ORPHAN.slice(0, 12)}<`));
  // The failing scanner is named beside the last scan, not hidden.
  assert.match(html, /scalibr\): failed \(child exited\)/);
  // A row with no project row has no Scan action and no link.
  assert.equal((html.match(/href="\/projects\?project=/g) ?? []).length, 1);
  // The commit gate reads in plain words (what it means is its tooltip,
  // pinned in lib/codeSecurity.test.ts gateWords); the
  // module subtitle is gone while the module is active.
  assert.match(html, />changes not scanned</);
  assert.match(html, />not known</);
  assert.doesNotMatch(html, />dirty</);
  assert.doesNotMatch(html, /Security module/);
});

test("the commit gate: blocking is red with its count; nothing to scan is muted, not a warning", () => {
  const rows: SecurityProject[] = [
    {
      project_root_hash: HASH,
      project_id: 1,
      name: "blocked-app",
      root_path: "/home/me/blocked-app",
      active: true,
      state: "blocking",
      reason: "blocking_findings",
      blocking: 2,
      open: 2,
      counts: [],
      runs: [{ driver: "scalibr", scope: "scheduled", outcome: "unknown", reason: "no_packages", findings: 0, started_at: "", duration_ms: 0 }],
    },
  ];
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <ProjectsCard status={api<SecurityStatus>({ module: "active", projects: rows })} onScanProject={() => {}} onShowFindings={() => {}} />
    </MemoryRouter>,
  );
  assert.match(html, /blocks commits \(2\)/);
  assert.match(html, /class="[^"]*text-danger[^"]*"[^>]*>blocks commits \(2\)</, "blocking is red");
  assert.match(html, /<span class="text-fg-3">no dependency files<\/span>/);
  assert.doesNotMatch(html, /not scanned \(no packages\)/);
});

test("a finding row links its project and its session", () => {
  const findings: SecurityFinding[] = [
    {
      id: "01M6EQX6X4TKEKR3VTVFJ2D36H",
      project_root_hash: HASH,
      rule_id: "secret.secret_assignment",
      driver: "native",
      category: "secret",
      severity: "high",
      confidence: "high",
      scope: "post_write",
      baseline: "new",
      status: "open",
      rel_path: "web2/src/lib/linkToken.ts",
      start_line: 72,
      message: "A secret_assignment secret is in this file.",
      first_seen: "2026-11-02T18:21:22Z",
      last_seen: "2026-11-02T18:21:29Z",
      session_id: "sess-abcdef123456",
    },
  ];
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <FindingsCard
        findings={api({ findings, total: 1, page: 1, limit: 50 })}
        projects={projects}
        onOpen={() => {}}
        page={1}
        sorting={[{ id: "severity", desc: true }]}
        onPage={() => {}}
        onSorting={() => {}}
      />
    </MemoryRouter>,
  );
  assert.match(html, /href="\/projects\?project=345"/);
  assert.match(html, /href="\/sessions\?session=sess-abcdef123456"/);
  assert.match(html, /web2\/src\/lib\/linkToken\.ts:72/);
  // The project filter moved to the Findings tab's filter bar, which names
  // its projects too (CodeSecurityFindings.test.tsx).
});

// The Baselines tab (follow-up of the live check): no false "no projects"
// while the status read loads, it opens on a scanned repository rather than
// a scratch folder or a tool home, and a card that is its own heading gets
// no group heading over it.

function repo(hash: string, name: string, root: string, over: Partial<SecurityProject> = {}): SecurityProject {
  return { project_root_hash: hash, name, root_path: root, active: true, state: "clean", reason: "clean", blocking: 0, open: 0, counts: [], runs: [], ...over };
}

test("Baselines: loading is not an empty state", () => {
  const loading = renderToStaticMarkup(<BaselinesTab projects={[]} loading />);
  assert.doesNotMatch(loading, /No projects yet/);
  assert.match(renderToStaticMarkup(<BaselinesTab projects={[]} />), /No projects yet/);
});

test("Baselines: opens on the scanned repository; only Repository protection is a group heading", () => {
  const html = renderToStaticMarkup(
    <BaselinesTab
      projects={[
        repo("deep", "2026-12-06_deep", "/tmp/scratchpad/apply/logs/2026-12-06_deep", { runs: [{ driver: "osv", scope: "scheduled", outcome: "not_scanned", reason: "no_packages", findings: 0, started_at: "", duration_ms: 0 }] }),
        repo("cc", "D--programsx-superbased-observer", "/mnt/c/Users/me/.claude/projects/D--programsx-superbased-observer", { last_scan_at: "2026-12-14T09:00:00Z", runs: [{ driver: "native", scope: "scheduled", outcome: "clean", reason: "", findings: 0, started_at: "", duration_ms: 0 }] }),
        repo("sbo", "superbased-observer", "/mnt/d/programsx/superbased-observer", { last_scan_at: "2026-12-14T04:41:06Z", runs: [{ driver: "native", scope: "scheduled", outcome: "findings", reason: "", findings: 2, started_at: "", duration_ms: 0 }] }),
      ]}
    />,
  );
  assert.match(html, /<option value="sbo" selected="">superbased-observer<\/option>/);
  assert.match(html, /<h2[^>]*>Repository protection<\/h2>/);
  for (const h of ["Baseline", "AI change records", "Editor view"]) assert.doesNotMatch(html, new RegExp(`<h2[^>]*>${h}</h2>`), h);
});
