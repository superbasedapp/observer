import { useMemo, useState, type MouseEvent } from "react";
import { useNavigate } from "react-router-dom";
import { Button, Callout, Input, Toggle } from "@/components/primitives";
import { useApi, type ApiState } from "@/lib/useApi";
import { fmtInt } from "@/lib/format";
import { projectLabel as projectLabelOf, type ScanView, type SecurityStatus } from "@/lib/codeSecurity";
import type { CoverageResponse } from "@/lib/codeSecurityApi";
import { scannerProblems, type ScannerProblem } from "@/lib/scannerProblems";
import { ecosystemsByProject, filterProjects, idleHiddenLine } from "@/lib/secCoverage";
import { ProjectsCard } from "./ProjectsCard";
import { ProjectToolsCard } from "./ProjectToolsCard";
import { FixActions } from "@/components/security/FixActions";
import { LOOKUP_ROUTE, type PackageLookupResponse } from "@/lib/packageLookup";

// ProjectsTab is the Code security page's Projects tab (redesign plan
// section 4.1): a search box, the idle-projects switch (off: only projects
// with recent sessions, with the count of the idle ones left out), one notice
// for the setup facts that used to be a pill on every row ("osv-scanner is not
// installed"), and the projects table. The notice is the Overview's scanner
// problems (lib/scannerProblems), the setup facts that left projects
// unchecked, in the same words: a scanner the organization keeps out of a
// managed machine reads as unavailable there, with no way forward offered
// (audit P1-2), and "Open Scanners" shows only when a fact has a next step.
// The scan steps come from the page's own scan read (one shared request). Scan opens the page's Scan dialog for
// the row's project; the open-findings count opens the Findings tab filtered
// to it. A project with no scan on record (one a command line scan
// registered while no package lookup was chosen, say) reads "not scanned
// yet" with what holds it back and its button, and an empty list offers
// Scan a folder: no project needs an AI tool session first.

/** noticeLine is one setup fact and the projects it left unchecked. */
export function noticeLine(p: ScannerProblem): string {
  const n = p.projects.length;
  const them = (p.drivers?.length ?? 1) > 1 ? "them" : "it";
  return `${p.words}. ${fmtInt(n)} ${n === 1 ? "project was" : "projects were"} not scanned with ${them}.`;
}

export function ProjectsTab({
  status,
  onScanProject,
  onShowFindings,
  onOpenScan,
  scanning,
}: {
  status: ApiState<SecurityStatus>;
  onScanProject: (hash: string) => void;
  /** Opens the Scan dialog with no project chosen (its Scan a folder choice). */
  onOpenScan?: () => void;
  onShowFindings: (hash: string) => void;
  /** A scan is running: the row Scan buttons wait. */
  scanning?: boolean;
}) {
  const [query, setQuery] = useState("");
  const [showIdle, setShowIdle] = useState(false);
  const navigate = useNavigate();
  // The Scanner setup callout's way forward: the Scanners tab, where each
  // scanner is installed and turned on.
  const openScanners = (e: MouseEvent<HTMLButtonElement | HTMLAnchorElement>) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate("/code-security?tab=scanners");
  };
  // The ecosystems column reads the coverage; a failed read only leaves the
  // column at "none scanned", never the table.
  const coverage = useApi<CoverageResponse>("/api/security/coverage");
  const all = status.data?.projects ?? [];
  const { rows, hiddenIdle } = useMemo(() => filterProjects(all, query, showIdle), [all, query, showIdle]);
  const scan = useApi<ScanView>("/api/security/scan");
  const steps = scan.data?.steps;
  const notices = useMemo(() => scannerProblems(all, steps ?? []).filter((p) => p.setup && p.projects.length > 0), [all, steps]);
  const actionable = notices.some((n) => n.action);
  const ecosystems = useMemo(() => ecosystemsByProject(coverage.data), [coverage.data]);
  const hiddenLine = idleHiddenLine(hiddenIdle);
  // A project with no scan on record, and what holds every scan back.
  const lookup = useApi<PackageLookupResponse>(LOOKUP_ROUTE);
  const lookupBlocked = lookup.data?.status?.blocked ?? "";
  const neverScanned = rows.filter((p) => !p.last_scan_at && (p.runs ?? []).length === 0);
  const searching = query.trim() !== "";
  const emptyHint =
    all.length > 0 && rows.length === 0
      ? searching
        ? "No project matches this search."
        : "No active projects. Turn on “Show idle projects” to list the rest."
      : undefined;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="w-full sm:w-72">
          <Input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by project name or path"
            aria-label="Search projects"
          />
        </div>
        <Toggle on={showIdle} onChange={setShowIdle} label="Show idle projects" />
        {hiddenLine && !showIdle && <span className="text-[12px] text-fg-3">{hiddenLine}</span>}
      </div>
      {status.data && all.length === 0 && onOpenScan && (
        <Callout
          tone="info"
          title="No projects yet"
          action={
            <Button size="sm" variant="primary" onClick={onOpenScan} data-testid="projects-scan-folder">
              Scan a folder
            </Button>
          }
        >
          Scan a folder to add it as a project. A folder where an AI tool has had a session is listed here on its own.
        </Callout>
      )}
      {neverScanned.length > 0 && (
        <Callout
          tone="warn"
          title="Not scanned yet"
          action={
            !lookupBlocked && onOpenScan ? (
              <Button size="sm" variant="primary" onClick={onOpenScan}>
                Scan now
              </Button>
            ) : undefined
          }
        >
          <div className="space-y-1.5" data-testid="projects-never-scanned">
            <p>
              {neverScanned.length === 1
                ? `${projectLabelOf(neverScanned[0])} has no scan on record, so nothing about it is known yet.`
                : `${fmtInt(neverScanned.length)} projects have no scan on record, so nothing about them is known yet.`}
            </p>
            {lookupBlocked && <FixActions family="deps" code={lookupBlocked} />}
          </div>
        </Callout>
      )}
      {notices.length > 0 && (
        <Callout
          tone="info"
          title={actionable ? "Scanner setup" : "Scanners not available here"}
          action={
            actionable ? (
              <Button size="sm" variant="secondary" href="/code-security?tab=scanners" onClick={openScanners}>
                Open Scanners
              </Button>
            ) : undefined
          }
        >
          <ul className="space-y-0.5" data-testid="projects-scanner-notices">
            {notices.map((n) => (
              <li key={`${n.driver}|${n.reason}`}>{noticeLine(n)}</li>
            ))}
          </ul>
        </Callout>
      )}
      <ProjectsCard
        status={status}
        projects={rows}
        ecosystems={ecosystems}
        onScanProject={onScanProject}
        onShowFindings={onShowFindings}
        scanning={scanning}
        emptyHint={emptyHint}
      />
      <ProjectToolsCard projects={status.data?.projects ?? []} loading={!status.data && status.loading} />
    </div>
  );
}
