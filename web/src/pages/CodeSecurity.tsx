import { Fragment, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Button, PageHeader, TabPanel, TabStrip, useTabVisited, type TabDef } from "@/components/primitives";
import { apiCache, useApi } from "@/lib/useApi";
import { navIcon } from "@/lib/nav";
import { useUrlTab } from "@/lib/useUrlTab";
import { usePageTabs } from "@/lib/governance";
import { CODE_SECURITY_TABS, defaultTab, type CodeSecurityTab } from "@/lib/nodePageTabs";
import { fmtInt } from "@/lib/format";
import { scanSummary, sortProjects, type SecurityStatus } from "@/lib/codeSecurity";
import { findingsHref, type FindingGroupsPage } from "@/lib/codeSecurityApi";
import { problemCounts, scannerProblems } from "@/lib/scannerProblems";
import { setUpAnchorFor } from "@/lib/setUpScanning";
import { GatedLink } from "@/components/GatedLink";
import { scrollToSetUp } from "@/components/security/SetUpScanningCard";
import { ScanOpenerContext } from "@/lib/scanOpener";
import { COVERAGE_PATH, OverviewTab, SCANNER_PROBLEMS_ID, useOpenIssues } from "./codesecurity/OverviewTab";
import { FindingsTab } from "./codesecurity/FindingsTab";
import { ProjectsTab } from "./codesecurity/ProjectsTab";
import { nothingScanned } from "./codesecurity/NothingScannedCard";
import { AssessmentsTab } from "./codesecurity/AssessmentsTab";
import { CoverageTab } from "./codesecurity/CoverageTab";
import { ScannersTab } from "./codesecurity/ScannersTab";
import { ExceptionsTab } from "./codesecurity/ExceptionsTab";
import { BaselinesTab } from "./codesecurity/BaselinesTab";
import { ScanDialog } from "./codesecurity/ScanDialog";
import { ScanProgressBar } from "./codesecurity/ScanProgressBar";
import { useSecurityScan, type SecurityScan } from "./codesecurity/useSecurityScan";
import { FIX_ATTEMPTS_PATH } from "@/lib/securityFix";

// Code security (the security pillar's module root, component `security`;
// security pillar plan sections 4.10 and 6.3). Guard keeps its own Security
// page; this one sits beside it and reads only /api/security.
//
// This file is the page SHELL (redesign plan
// docs/plans/code-security-page-redesign-plan-2026-11-06.md, sections 4.1
// and 8): the header with a one-line posture ("2 projects block commits ·
// 14 critical, 38 high open · 1 scanner needs setup") and the Scan button,
// the scan progress bar under it on every tab, and the tab strip. Each tab
// lives in its own file under ./codesecurity and loads only once visited:
//   Overview    (default) the headline numbers, what needs attention (one
//               row per vulnerable package, beside the worst other issues),
//               the scanner problems, coverage and the last scan;
//   Findings    the filter bar, grouping, the list and each finding's drawer;
//   Projects    each project's commit gate, open findings and scanner state;
//   Assessments the agent-run security assessments (the secassess module's
//               card, moved here from the Overview by the 2026-12-14 UX
//               audit, P2-1). A rider of Overview (lib/nodePageTabs.ts): it
//               is shown and hidden with that tab, whose routes it shares;
//   Coverage    the ecosystems the scanners read, found and skipped;
//   Scanners    every scanner's switch, install and database state, and setup;
//   Exceptions  local, expiring, one finding each, never rule-wide;
//   Baselines   the commit a project's findings are judged against, with the
//               local git hooks and the AI change records.
// The page owns the reads every tab shares (the posture, the scan job, the
// open issues) and the Scan dialog: a project row's Scan opens it with that
// project chosen. Every action here is also a CLI verb (`observer security
// scan|code scan|iac scan|actionlint`, `observer security exception`,
// `observer security baseline`).
//
// A project is always NAMED (lib/codeSecurity.ts projectLabel), never shown
// as its root hash (review doc
// docs/plans/node-code-security-page-review-2026-11-02.md).
//
// Working surface: calm register, zero delight elements (Obs rides only the
// scan job's own progress track, in ScanProgressBar).

// The subtitle while the posture has not loaded.
const FALLBACK_SUB =
  "Commit-gate posture, findings, exceptions and baselines for every project on this machine. Preview.";

// The URL param the finding drawer is addressed by (FindingsTab owns it).
const FINDING_PARAM = "finding";

/** postureLine is the header's one line: commits blocked, the critical and
 *  high issues still open (each counted once), and the scanners that need
 *  setup or are failing. A part whose read has not answered is left out.
 *  The "need setup" count links to the Set up scanning row that fixes it
 *  (the setup section when it counts more than one row's scanners), the
 *  "failing" count to Overview's Scanner problems, which says why and what
 *  to do for each. */
function postureLine(
  status: SecurityStatus | null,
  issues: FindingGroupsPage | null,
  scanners: { setup: number; failing: number },
  setupAnchor = "cs-scanners-setup",
): ReactNode {
  if (!status) return FALLBACK_SUB;
  const parts: ReactNode[] = [];
  const blocking = scanSummary(status.projects).blocking;
  // Nothing checked never reads as clean (lead ruling 2026-12-15).
  const unscanned = nothingScanned(status.projects);
  parts.push(
    unscanned
      ? "Nothing scanned yet"
      : blocking === 0
        ? "No commit is blocked"
        : `${fmtInt(blocking)} ${blocking === 1 ? "project blocks" : "projects block"} commits`,
  );
  if (issues && !unscanned) {
    const critical = issues.by_severity?.critical ?? 0;
    const high = issues.by_severity?.high ?? 0;
    parts.push(
      critical + high === 0
        ? "No critical or high issue open"
        : `${fmtInt(critical)} critical, ${fmtInt(high)} high open`,
    );
  }
  if (scanners.setup > 0) {
    parts.push(
      <GatedLink
        to={`/code-security?tab=scanners#${setupAnchor}`}
        onClick={() => scrollToSetUp(setupAnchor)}
        className="text-accent underline decoration-dotted underline-offset-2 hover:text-fg-1"
        data-testid="code-security-setup-link"
      >
        {`${fmtInt(scanners.setup)} ${scanners.setup === 1 ? "scanner needs" : "scanners need"} setup`}
      </GatedLink>,
    );
  }
  if (scanners.failing > 0) {
    parts.push(
      <GatedLink
        to={`/code-security?tab=overview#${SCANNER_PROBLEMS_ID}`}
        onClick={() => scrollToSetUp(SCANNER_PROBLEMS_ID)}
        className="text-accent underline decoration-dotted underline-offset-2 hover:text-fg-1"
        data-testid="code-security-failing-link"
      >
        {`${fmtInt(scanners.failing)} ${scanners.failing === 1 ? "scanner is" : "scanners are"} failing`}
      </GatedLink>,
    );
  }
  return parts.map((p, i) => (
    <Fragment key={i}>
      {i > 0 && " · "}
      {p}
    </Fragment>
  ));
}

// SCAN_BUTTON_RULES: why the header's Scan button cannot open the dialog
// yet, walked top-down (the first row that holds wins). A scanner that is
// not ready does not disable it: the dialog says why and links to Scanners.
const SCAN_BUTTON_RULES: readonly { when: (s: SecurityScan) => boolean; reason: string }[] = [
  { when: (s) => s.view != null, reason: "" },
  { when: (s) => s.loading, reason: "Loading the scanners" },
  { when: (s) => s.denied, reason: "Scans start on this machine only" },
  { when: (s) => s.error != null, reason: "The scanners did not load" },
  { when: () => true, reason: "Scanning is not available here" },
];

function scanButtonReason(scan: SecurityScan): string {
  return SCAN_BUTTON_RULES.find((r) => r.when(scan))?.reason ?? "";
}

export function CodeSecurityPage() {
  const pageTabs = usePageTabs("code-security", CODE_SECURITY_TABS);
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  // A link from before the redesign, when Findings was the default tab
  // (`/code-security?finding=<id>`), still opens that finding's drawer: it
  // reads as the Findings tab at once, and the URL is rewritten to say so.
  const legacyFinding = !params.get("tab") && params.get(FINDING_PARAM) != null && pageTabs.ids.includes("findings");
  const [tab, setTab] = useUrlTab(pageTabs.ids, legacyFinding ? "findings" : defaultTab(pageTabs));
  useEffect(() => {
    if (!legacyFinding) return;
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("tab", "findings");
        return next;
      },
      { replace: true },
    );
  }, [legacyFinding, setParams]);

  const status = useApi<SecurityStatus>("/api/security/status");
  // The Overview's open-issues read (one request, shared through the cache):
  // the posture line's critical and high counts.
  const issues = useOpenIssues();
  const reloadStatus = status.reload;
  const reloadIssues = issues.reload;
  // Counts finished scans: the Overview's Needs attention reads (packages,
  // other issues, each package's advisories) run again on each change.
  const [scansFinished, setScansFinished] = useState(0);
  const onScanFinished = useCallback(() => {
    reloadStatus();
    reloadIssues();
    setScansFinished((n) => n + 1);
    // The coverage a finished scan recorded (read by Overview, Projects and
    // Coverage): refetched where shown, dropped otherwise.
    apiCache.invalidate(COVERAGE_PATH);
    // A rescan decides whether a fix attempt's findings cleared.
    apiCache.invalidate(FIX_ATTEMPTS_PATH);
  }, [reloadStatus, reloadIssues]);
  const scan = useSecurityScan(onScanFinished);

  const projects = useMemo(() => status.data?.projects ?? [], [status.data]);
  const sortedProjects = useMemo(() => sortProjects(projects), [projects]);
  const problems = useMemo(() => scannerProblems(projects, scan.view?.steps ?? []), [projects, scan.view]);
  const counts = problemCounts(problems);
  const setupAnchor = setUpAnchorFor(problems.filter((p) => p.kind === "setup").flatMap((p) => p.drivers ?? [p.driver]));

  // The Scan dialog: `seq` remounts it on each open, so a project row's
  // choice never carries into the next open from the header.
  const [dialog, setDialog] = useState<{ open: boolean; projects?: string[]; seq: number }>({ open: false, seq: 0 });
  const openScan = useCallback((chosen?: string[]) => setDialog((d) => ({ open: true, projects: chosen, seq: d.seq + 1 })), []);
  const closeScan = useCallback(() => setDialog((d) => ({ ...d, open: false })), []);
  const openScanAll = useCallback(() => openScan(), [openScan]);

  const visited: Record<CodeSecurityTab, boolean> = {
    overview: useTabVisited<CodeSecurityTab>("overview", tab),
    findings: useTabVisited<CodeSecurityTab>("findings", tab),
    projects: useTabVisited<CodeSecurityTab>("projects", tab),
    assessments: useTabVisited<CodeSecurityTab>("assessments", tab),
    coverage: useTabVisited<CodeSecurityTab>("coverage", tab),
    scanners: useTabVisited<CodeSecurityTab>("scanners", tab),
    exceptions: useTabVisited<CodeSecurityTab>("exceptions", tab),
    baselines: useTabVisited<CodeSecurityTab>("baselines", tab),
  };
  const tabs: TabDef<CodeSecurityTab>[] = pageTabs.ids.map((id): TabDef<CodeSecurityTab> => ({
    id,
    label: CODE_SECURITY_TABS.labels[id],
    // From reads the page already holds: a scanner that needs setup or fails.
    dot: id === "scanners" && counts.attention > 0 ? "warn" : null,
  }));
  const scanReason = scan.running ? "" : scanButtonReason(scan);

  return (
    <div className="space-y-6 p-4 sm:p-6" data-page="code-security">
      <PageHeader
        icon={navIcon("code-security")}
        title="Code security"
        sub={postureLine(status.data, issues.data, counts, setupAnchor)}
        right={
          <div className="flex flex-col items-end gap-1">
            <Button
              variant="primary"
              loading={scan.running}
              disabled={scanReason !== ""}
              title={scanReason || undefined}
              onClick={() => openScan()}
            >
              {scan.running ? "Scanning" : "Scan…"}
            </Button>
            {scanReason && <span className="max-w-[9rem] text-right text-[11px] leading-snug text-fg-3">{scanReason}</span>}
          </div>
        }
      />
      <ScanProgressBar scan={scan} />
      <TabStrip tabs={tabs} value={tab} onChange={setTab} idPrefix="code-security" ariaLabel="Code security sections" className="mb-4" />
      {/* Any line in a tab that says "scan again" (lib/codeSecurityFixes
          scan_again, the osv-scanner row's "Scan now") opens the same Scan
          dialog as the header's button, while that button can. */}
      <ScanOpenerContext.Provider value={scanReason === "" ? openScanAll : null}>
      <TabPanel id="overview" active={tab} idPrefix="code-security">
        {visited.overview && (
          <OverviewTab
            status={status}
            scan={scan}
            onOpenScan={() => openScan()}
            onOpenTab={setTab}
            refreshKey={scansFinished}
          />
        )}
      </TabPanel>
      <TabPanel id="findings" active={tab} idPrefix="code-security">
        {visited.findings && <FindingsTab status={status} scan={scan} />}
      </TabPanel>
      <TabPanel id="projects" active={tab} idPrefix="code-security">
        {visited.projects && (
          <ProjectsTab
            status={status}
            onScanProject={(hash) => openScan([hash])}
            onShowFindings={(hash) => navigate(findingsHref({ project: [hash] }))}
            onOpenScan={() => openScan()}
            scanning={scan.running}
          />
        )}
      </TabPanel>
      <TabPanel id="assessments" active={tab} idPrefix="code-security">
        {visited.assessments && <AssessmentsTab projects={projects} />}
      </TabPanel>
      <TabPanel id="coverage" active={tab} idPrefix="code-security">
        {visited.coverage && <CoverageTab status={status} scan={scan} onOpenScanners={() => setTab("scanners")} />}
      </TabPanel>
      <TabPanel id="scanners" active={tab} idPrefix="code-security">
        {visited.scanners && (
          <ScannersTab
            status={status}
            onChanged={() => {
              status.reload();
              // A scanner switched on or off changes which scan steps are ready.
              scan.reload();
            }}
          />
        )}
      </TabPanel>
      <TabPanel id="exceptions" active={tab} idPrefix="code-security">
        {visited.exceptions && <ExceptionsTab />}
      </TabPanel>
      <TabPanel id="baselines" active={tab} idPrefix="code-security">
        {visited.baselines && <BaselinesTab projects={sortedProjects} loading={!status.data && status.loading} />}
      </TabPanel>
      </ScanOpenerContext.Provider>
      <ScanDialog
        key={dialog.seq}
        open={dialog.open}
        onClose={closeScan}
        scan={scan}
        projects={projects}
        initialProjects={dialog.projects}
        onOpenScanners={() => {
          closeScan();
          setTab("scanners");
        }}
      />
    </div>
  );
}
