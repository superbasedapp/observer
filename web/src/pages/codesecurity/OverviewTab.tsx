import { useMemo } from "react";
import { Link } from "react-router-dom";
import { Button, Card, EmptyState, Pill, StatCard, StatStrip } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { useApi, type ApiState } from "@/lib/useApi";
import type { QueryParams } from "@/lib/api";
import { fmtInt, fmtRelative } from "@/lib/format";
import { projectLabel, scanSummary, severityRank, type SecurityProject, type SecurityStatus } from "@/lib/codeSecurity";
import {
  EMPTY_FINDINGS_FILTERS,
  findingsApiParams,
  findingsHref,
  groupDrillDown,
  type CoverageResponse,
  type FindingGroup,
  type FindingGroupsPage,
  type FindingsFacets,
} from "@/lib/codeSecurityApi";
import {
  INSTALL_BLOCKED_DRIVER,
  installBlockOf,
  problemCounts,
  scannerProblems,
  type ScannerProblem,
  type ScannerProblemTab,
} from "@/lib/scannerProblems";
import { FixActions } from "@/components/security/FixActions";
import { LOOKUP_ROUTE, type PackageLookupResponse } from "@/lib/packageLookup";
import { coverageSummary, hasCoverage, reasonGroups } from "@/lib/secCoverage";
import type { CodeSecurityTab } from "@/lib/nodePageTabs";
import { toneOf } from "@shared/lib/tone";
import { AssessDueLine } from "@/components/secassess/AssessDue";
import { NamedLoading } from "./NamedLoading";
import { NothingScannedCard, nothingScanned } from "./NothingScannedCard";
import { ScanJobSummary } from "./ScanJobSummary";
import { SEVERITY_TONE } from "./ProjectsCard";
import { FINDINGS_FACETS_PATH } from "./useFindingsList";
import type { SecurityScan } from "./useSecurityScan";

// OverviewTab is the Code security page's default tab (redesign plan
// docs/plans/code-security-page-redesign-plan-2026-11-06.md section 4.1):
// it answers "am I safe, and what do I fix first". Top to bottom: the
// headline numbers (counted on distinct issues, so 20 worktrees repeating
// one advisory count once), what needs attention (one row per vulnerable
// package, however many advisories and projects repeat it, beside the worst
// other issues), then the scanner problems (each one once, with why and
// what to do; a scanner that is not set up is a setup notice, never a
// failing scan) with the coverage summary and the last scan stacked beside
// them. Every block names what it is loading (NamedLoading over the shared
// skeleton) and every failure has a retry. Working surface: calm, no
// mascot.
//
// The security assessments and the framework mapping used to sit at the
// bottom of this tab; they have their own homes now (the Assessments and
// Coverage tabs; UX audit docs/audits/code-security-ux-audit-2026-12-14.md
// P2-1), and one quiet line here points to Assessments.

/** The open-issues read the Overview and the page header share (one
 *  request through the query cache): by_severity counted over every open
 *  issue, which the header's posture line and the Critical and High tiles
 *  say. The Needs attention list reads its own rows (useAttention). */
export const OPEN_ISSUES_PATH = "/api/security/findings/groups";
export const OPEN_ISSUES_PARAMS: QueryParams = { by: "issue", status: "open", limit: 5, sort: "severity", dir: "desc" };

/** useOpenIssues reads the open issues (shared with the page header). */
export function useOpenIssues(): ApiState<FindingGroupsPage> {
  return useApi<FindingGroupsPage>(OPEN_ISSUES_PATH, OPEN_ISSUES_PARAMS);
}

// ---- Needs attention: one row per package, beside the other issues ----

/** How many rows the Needs attention list shows. */
export const ATTENTION_ROWS = 5;

/** The packages read: the worst open package versions, one group each,
 *  however many advisories and projects repeat them. The server groups
 *  dependency findings only (store SecGroupPackage), so every other finding
 *  is read as issues (otherIssuesParams). */
export const ATTENTION_PACKAGES_PARAMS: QueryParams = {
  by: "package",
  status: "open",
  limit: ATTENTION_ROWS,
  sort: "severity",
  dir: "desc",
};

/** The facets read of every open finding (the Findings tab's default view
 *  sends the same request, so the two share it): its category counts say
 *  which kinds of finding other than dependencies are open. */
export const ATTENTION_FACETS_PARAMS: QueryParams = findingsApiParams(EMPTY_FINDINGS_FILTERS);

/** The finding category the packages read holds. */
const DEPENDENCY_CATEGORY = "vulnerable_dependency";

/** otherIssueCategories is every category with an open finding except
 *  dependencies, sorted (a stable request); null before the facets read
 *  answers. */
export function otherIssueCategories(facets: FindingsFacets | null): string[] | null {
  if (!facets) return null;
  return (facets.facets.category ?? [])
    .filter((c) => c.count > 0 && c.value !== DEPENDENCY_CATEGORY)
    .map((c) => c.value)
    .sort();
}

/** otherIssuesParams reads the worst open issues of those categories (a
 *  secret, a code rule, a workflow problem, ...), each counted once. */
export function otherIssuesParams(categories: readonly string[]): QueryParams {
  return { by: "issue", status: "open", category: categories.join(","), limit: ATTENTION_ROWS, sort: "severity", dir: "desc" };
}

/** advisoriesParams reads how many open advisories one package version has:
 *  its issues (one per advisory, however many projects repeat it), of which
 *  only the total is read. */
export function advisoriesParams(g: Pick<FindingGroup, "package" | "ecosystem">): QueryParams {
  return { by: "issue", status: "open", package: g.package, ecosystem: g.ecosystem, limit: 1 };
}

/** One Needs attention row: a vulnerable package version (from the packages
 *  read) or one other issue. */
export type AttentionRow = { kind: "package" | "issue"; group: FindingGroup };

/**
 * attentionRows merges the worst packages and the worst other issues into
 * the Needs attention list, at most `max` rows: a secret that still works
 * first, then worst severity, then the most projects, then each read's own
 * order (packages before issues).
 * An issue that names a package is left out: the packages read holds it.
 */
export function attentionRows(
  packages: readonly FindingGroup[],
  issues: readonly FindingGroup[],
  max = ATTENTION_ROWS,
): AttentionRow[] {
  const rows: AttentionRow[] = [
    ...packages.map((group): AttentionRow => ({ kind: "package", group })),
    ...issues.filter((g) => !g.package).map((group): AttentionRow => ({ kind: "issue", group })),
  ];
  return rows
    .map((row, i) => ({ row, i }))
    .sort(
      (a, b) =>
        Number(!!b.row.group.live) - Number(!!a.row.group.live) ||
        severityRank(a.row.group.max_severity) - severityRank(b.row.group.max_severity) ||
        b.row.group.projects - a.row.group.projects ||
        a.i - b.i,
    )
    .slice(0, max)
    .map((x) => x.row);
}

/** The Needs attention reads, as one state the card renders. */
export type AttentionRead = {
  rows: AttentionRow[];
  /** The packages read: it decides the card's failure, denial and retry. */
  packages: ApiState<FindingGroupsPage>;
  /** Nothing to show yet: the list waits for its reads, so a row never
   *  jumps up the list a moment after it painted. */
  loading: boolean;
  isStale: boolean;
  reload: () => void;
};

/**
 * useAttention reads the Needs attention rows: the packages read, the
 * facets read (which categories besides dependencies are open), and the
 * worst open issues of those categories. `refreshKey` changes after a scan
 * finishes, which reads them again. A facets or issues read that fails
 * leaves the packages on their own rather than fail the card.
 */
export function useAttention(refreshKey: number): AttentionRead {
  const packages = useApi<FindingGroupsPage>(OPEN_ISSUES_PATH, ATTENTION_PACKAGES_PARAMS, [refreshKey]);
  const facets = useApi<FindingsFacets>(FINDINGS_FACETS_PATH, ATTENTION_FACETS_PARAMS, [refreshKey]);
  const categories = useMemo(() => otherIssueCategories(facets.data), [facets.data]);
  const issues = useApi<FindingGroupsPage>(
    categories && categories.length > 0 ? OPEN_ISSUES_PATH : null,
    categories ? otherIssuesParams(categories) : undefined,
    [refreshKey],
  );
  const packageGroups = packages.data?.groups;
  const issueGroups = issues.data?.groups;
  const rows = useMemo(() => attentionRows(packageGroups ?? [], issueGroups ?? []), [packageGroups, issueGroups]);
  const reloadPackages = packages.reload;
  const reloadFacets = facets.reload;
  const reloadIssues = issues.reload;
  return {
    rows,
    packages,
    loading: (packages.loading && !packages.data) || (facets.loading && !facets.data) || (issues.loading && !issues.data),
    isStale: packages.isStale || issues.isStale,
    reload: () => {
      reloadPackages();
      reloadFacets();
      reloadIssues();
    },
  };
}

/** The coverage read the Overview, Projects and Coverage tabs share. */
export const COVERAGE_PATH = "/api/security/coverage";

/** The Scanner problems card, where the page header's "failing" count leads. */
export const SCANNER_PROBLEMS_ID = "cs-scanner-problems";

/** The line a slow read shows after a few seconds. */
const SLOW_LINE = "Still reading. The daemon may be busy with other work.";

/** The page's own tab links (the default tab is the bare path). */
function tabHref(tab: CodeSecurityTab): string {
  return tab === "overview" ? "/code-security" : `/code-security?tab=${tab}`;
}

function plural(n: number, one: string, many: string): string {
  return `${fmtInt(n)} ${n === 1 ? one : many}`;
}

/** issueLines is how one issue reads in the list: a dependency by its
 *  package, with its ecosystem and advisory; anything else by its message
 *  (or rule), with the rule and the path. */
export function issueLines(g: FindingGroup): { title: string; detail: string } {
  if (g.package) {
    return { title: g.package, detail: [g.ecosystem, g.message || g.rule_id].filter(Boolean).join(" · ") };
  }
  const title = g.message || g.rule_id || "Unnamed issue";
  return { title, detail: [g.message ? g.rule_id : "", g.rel_path].filter(Boolean).join(" · ") };
}

/** attentionHref is where a Needs attention row leads: a package's open
 *  findings (grouped by issue, so its advisories list once each), or the
 *  one issue's findings. A package group whose coordinate did not parse
 *  names no package: it opens the findings grouped by package. */
export function attentionHref(row: AttentionRow): string {
  const g = row.group;
  if (row.kind === "issue") {
    const href = findingsHref(groupDrillDown("issue", g, EMPTY_FINDINGS_FILTERS));
    // An issue with one finding opens its drawer straight away.
    return g.finding_id ? `${href}&finding=${encodeURIComponent(g.finding_id)}` : href;
  }
  if (!g.package) return findingsHref({ group: "package" });
  return findingsHref({ pkg: g.package, ecosystem: g.ecosystem ? [g.ecosystem] : [] });
}

/** PackageAdvisories is how many open advisories one package version has,
 *  in words; nothing while that read has not answered (never a count it did
 *  not make). */
function PackageAdvisories({ group, refreshKey, sep }: { group: FindingGroup; refreshKey: number; sep: boolean }) {
  const read = useApi<FindingGroupsPage>(OPEN_ISSUES_PATH, advisoriesParams(group), [refreshKey]);
  if (!read.data) return null;
  return (
    <>
      {sep && " · "}
      {plural(read.data.total, "open advisory", "open advisories")}
    </>
  );
}

/** AttentionList is the "Needs attention" rows, each with its worst
 *  severity and how many projects have it: a package version (its
 *  ecosystem and how many open advisories it has), or another issue by its
 *  title, rule and path. Each links to its findings (attentionHref). */
export function AttentionList({ rows, refreshKey = 0 }: { rows: readonly AttentionRow[]; refreshKey?: number }) {
  return (
    <ul className="m-0 min-w-0 list-none divide-y divide-line-1 p-0" aria-label="What needs attention">
      {rows.map((row) => {
        const g = row.group;
        const pkg = row.kind === "package" && g.package ? g.package : "";
        const { title, detail } = pkg ? { title: pkg, detail: g.ecosystem ?? "" } : issueLines(g);
        return (
          <li key={`${row.kind}:${g.key}`} className="min-w-0">
            <Link
              to={attentionHref(row)}
              className="-mx-2 flex min-w-0 items-start gap-2 rounded-2 px-2 py-2 hover:bg-bg-3"
            >
              <Pill variant={toneOf(SEVERITY_TONE, g.max_severity)} className="mt-0.5 shrink-0">
                {g.max_severity || "unknown"}
              </Pill>
              <span className="min-w-0 flex-1">
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate text-[13px] text-fg-1">{title}</span>
                  {g.live && (
                    <span className="shrink-0" data-testid="code-security-attention-live">
                      <Pill variant="danger">Still works</Pill>
                    </span>
                  )}
                </span>
                {(detail || pkg) && (
                  <span className="block truncate text-[11.5px] text-fg-3">
                    {detail}
                    {pkg && <PackageAdvisories group={g} refreshKey={refreshKey} sep={detail !== ""} />}
                  </span>
                )}
              </span>
              <span className="shrink-0 pt-0.5 text-[12px] text-fg-3">{plural(g.projects, "project", "projects")}</span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

/** The line under a problem: how many projects it left unchecked. */
function problemProjectsLine(p: ScannerProblem): string {
  const n = p.projects.length;
  if (n === 0) return "";
  return `${plural(n, "project", "projects")} not checked with it`;
}

/** ProblemList is the scanner problems that need the person (failing, then
 *  setup), each with its one next step, then the scanners that are off or
 *  not available here as quiet lines: muted, no button of their own, and
 *  never counted as needing attention (problemCounts). One "Turn on in
 *  Scanners" button serves the off rows when any of them can be turned on;
 *  a row with no action (not in this build, or not available on a managed
 *  machine) offers nothing. */
export function ProblemList({
  problems,
  onOpenTab,
  unscanned = false,
}: {
  problems: ScannerProblem[];
  onOpenTab: (tab: ScannerProblemTab) => void;
  /** No scan is on record: "ran without a problem" would be a claim. */
  unscanned?: boolean;
}) {
  const attention = problems.filter((p) => p.kind !== "off");
  const off = problems.filter((p) => p.kind === "off");
  const offAction = off.find((p) => p.action != null)?.action ?? null;
  return (
    <div className="min-w-0 space-y-3 text-[12.5px]">
      {attention.length === 0 && unscanned ? (
        <p className="m-0 text-fg-2">No scanner has run yet.</p>
      ) : attention.length === 0 ? (
        <p className="m-0 text-fg-2">Every scanner that is on ran without a problem.</p>
      ) : (
        <ul className="m-0 min-w-0 list-none divide-y divide-line-1 p-0" aria-label="Scanner problems">
          {attention.map((p) => {
            const line = problemProjectsLine(p);
            const action = p.action;
            return (
              <li key={`${p.driver}|${p.reason}`} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 py-2">
                <Pill variant={p.kind === "failing" ? "warn" : "neutral"} className="shrink-0">
                  {p.kind === "failing" ? "failing" : "setup"}
                </Pill>
                <span className="min-w-0 flex-1 basis-48">
                  <span className="block text-fg-1">{p.words}</span>
                  {line && <span className="block text-[11.5px] text-fg-3">{line}</span>}
                </span>
                {action && (
                  <Button size="sm" variant="secondary" onClick={() => onOpenTab(action.tab)}>
                    {action.label}
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {off.length > 0 && (
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <p className="m-0 text-[11.5px] font-medium text-fg-3">Off on this machine</p>
            {offAction && (
              <Button size="sm" variant="ghost" onClick={() => onOpenTab(offAction.tab)}>
                Turn on in Scanners
              </Button>
            )}
          </div>
          <ul className="m-0 min-w-0 list-none space-y-0.5 p-0 text-fg-3" aria-label="Scanners that are off">
            {off.map((p) => {
              // An organization's install block: its place on the
              // organization's dashboard and "Ask organization".
              const block = installBlockOf(p.reason);
              return (
                <li key={`${p.driver}|${p.reason}`} className="min-w-0 break-words">
                  {p.words}
                  {block && (
                    <FixActions
                      family="engine"
                      code={block.code}
                      subject={p.driver === INSTALL_BLOCKED_DRIVER ? "the scanner engines" : p.driver}
                      showWords={false}
                      className="ml-2"
                    />
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

function openTotals(projects: SecurityProject[]): { open: number; withOpen: number } {
  let open = 0;
  let withOpen = 0;
  for (const p of projects) {
    open += p.open;
    if (p.open > 0) withOpen++;
  }
  return { open, withOpen };
}

/** newestScan is the project the status read records the newest scan for
 *  (a scheduled scan, a commit-time scan or one from this page), with that
 *  scan's time; null when no project records one. */
export function newestScan(projects: readonly SecurityProject[]): { at: string; project: string } | null {
  let best: { at: string; t: number; project: string } | null = null;
  for (const p of projects) {
    const t = p.last_scan_at ? Date.parse(p.last_scan_at) : Number.NaN;
    if (Number.isNaN(t) || (best && t <= best.t)) continue;
    best = { at: p.last_scan_at!, t, project: projectLabel(p) };
  }
  return best ? { at: best.at, project: best.project } : null;
}

/** RecordedLastScan is the Last scan card when no scan has run from this
 *  page since the daemon started: the newest scan any project records, with
 *  its project, or that none is recorded, and Scan now. Without the status
 *  read it claims neither. `now` is for tests. */
export function RecordedLastScan({
  status,
  onOpenScan,
  now,
}: {
  status: SecurityStatus | null;
  onOpenScan: () => void;
  now?: number;
}) {
  const newest = status ? newestScan(status.projects) : null;
  const line = !status
    ? "Scan times are not available here."
    : newest
      ? `Last scan ${fmtRelative(newest.at, now)} · ${newest.project}`
      : "No scan recorded yet";
  return (
    <div className="space-y-3 text-[12.5px]" data-testid="recorded-last-scan">
      <p className={newest ? "m-0 min-w-0 truncate text-fg-1" : "m-0 text-fg-3"}>{line}</p>
      <Button size="sm" variant="primary" onClick={onOpenScan}>
        Scan now
      </Button>
    </div>
  );
}

const linkClass = "text-[12px] text-accent hover:underline";

export function OverviewTab({
  status,
  scan,
  onOpenScan,
  onOpenTab,
  refreshKey = 0,
}: {
  status: ApiState<SecurityStatus>;
  scan: SecurityScan;
  /** Opens the page's Scan dialog. */
  onOpenScan: () => void;
  /** Switches the page to another tab. */
  onOpenTab: (tab: CodeSecurityTab) => void;
  /** Changes when a scan finishes: the Needs attention reads run again. */
  refreshKey?: number;
}) {
  const issues = useOpenIssues();
  const attention = useAttention(refreshKey);
  const coverage = useApi<CoverageResponse>(COVERAGE_PATH);
  const lookup = useApi<PackageLookupResponse>(LOOKUP_ROUTE);
  const depsBlocked = lookup.data?.status?.blocked ?? "";
  const projects = useMemo(() => status.data?.projects ?? [], [status.data]);
  const steps = useMemo(() => scan.view?.steps ?? [], [scan.view]);
  const problems = useMemo(() => scannerProblems(projects, steps), [projects, steps]);
  const counts = problemCounts(problems);
  const summary = scanSummary(projects);
  const blockingFindings = projects.reduce((n, p) => n + (p.state === "blocking" ? p.blocking : 0), 0);
  const totals = openTotals(projects);
  const statusLoading = status.loading && !status.data;
  // No scan on record: nothing may read as clean (no "0", no "All working").
  const unscanned = !!status.data && nothingScanned(projects);
  // The problems read the scanner list too: wait for it, so a not-ready
  // scanner's notice does not appear a moment after its projects' rows.
  const problemsLoading = statusLoading || (scan.loading && !scan.view);
  const issuesLoading = issues.loading && !issues.data;
  const bySeverity = issues.data?.by_severity ?? {};
  const critical = bySeverity.critical ?? 0;
  const high = bySeverity.high ?? 0;
  // A read that has not answered shows nothing while it loads and "n/a"
  // after it failed: never a zero it did not count.
  const statusValue = (n: number) => (unscanned ? "n/a" : status.data ? fmtInt(n) : statusLoading ? "" : "n/a");
  const issueValue = (n: number) => (unscanned && n === 0 ? "n/a" : issues.data ? fmtInt(n) : issuesLoading ? "" : "n/a");
  const issueSub = unscanned ? "Nothing scanned yet" : issues.error ? "Could not load" : "open, each counted once";
  const statusSub = (line: string) => (unscanned ? "Nothing scanned yet" : status.data ? line : status.error ? "Could not load" : undefined);
  const blockedLine =
    summary.blocking > 0
      ? `${summary.blocking === 1 ? "project" : "projects"} · ${plural(blockingFindings, "blocking finding", "blocking findings")}`
      : "Every project can commit";
  const scannersLine =
    counts.attention === 0
      ? "All working"
      : [
          counts.setup > 0 ? `${fmtInt(counts.setup)} ${counts.setup === 1 ? "needs" : "need"} setup` : "",
          counts.failing > 0 ? `${fmtInt(counts.failing)} failing` : "",
        ]
          .filter(Boolean)
          .join(", ");
  const pkgRead = attention.packages;
  // With no scan from this page, the Last scan card reads the status read's
  // scan times: wait for it rather than say "no scan recorded" early.
  const lastScanLoading = (scan.loading && !scan.view) || (!scan.job && statusLoading);
  const cov = coverage.data;
  const covSummary = useMemo(() => (cov ? coverageSummary(cov) : null), [cov]);
  const covReasons = useMemo(() => (cov ? reasonGroups(cov).slice(0, 3) : []), [cov]);

  const issuesLabel = status.data
    ? `Loading the open issues: ${fmtInt(totals.open)} open findings across ${plural(totals.withOpen, "project", "projects")}`
    : "Loading the open issues";
  const coverageLabel = status.data
    ? `Loading coverage for ${plural(projects.length, "project", "projects")}`
    : "Loading coverage";

  return (
    <div className="min-w-0 space-y-4" data-testid="code-security-overview">
      {unscanned && <NothingScannedCard projects={projects} steps={steps} onOpenScan={onOpenScan} />}
      {/* The Due reminder for repeat pen tests (beta): one line per project that is due, with a link to its ready plan. Nothing is shown when no project is due. */}
      <AssessDueLine />
      <StatStrip cols={4} ariaLabel="Code security at a glance">
        <StatCard
          label="Commits blocked"
          value={statusValue(summary.blocking)}
          sub={statusSub(blockedLine)}
          warn={summary.blocking > 0}
          loading={statusLoading}
          stale={status.isStale}
          linkTo={tabHref("projects")}
        />
        <StatCard
          label="Critical issues"
          value={issueValue(critical)}
          sub={issueSub}
          warn={critical > 0}
          loading={issuesLoading}
          stale={issues.isStale}
          linkTo={findingsHref({ severity: ["critical"] })}
        />
        <StatCard
          label="High issues"
          value={issueValue(high)}
          sub={issueSub}
          warn={high > 0}
          loading={issuesLoading}
          stale={issues.isStale}
          linkTo={findingsHref({ severity: ["high"] })}
        />
        <StatCard
          label="Scanners needing attention"
          value={statusValue(counts.attention)}
          sub={statusSub(scannersLine)}
          warn={counts.attention > 0}
          loading={problemsLoading}
          stale={status.isStale}
          linkTo={tabHref("scanners")}
        />
      </StatStrip>

      {/* items-start: the two columns below keep their own heights, so a
          long problem list never stretches the right column into an empty
          box. */}
      <div className="grid min-w-0 items-start gap-4 xl:grid-cols-2">
        <Card
          className="min-w-0 xl:col-span-2"
          title="Needs attention"
          sub="The worst first: one row per vulnerable package however many advisories and projects repeat it, beside the worst other issues."
          actions={
            <Link to={findingsHref({})} className={linkClass}>
              See all findings
            </Link>
          }
          stale={attention.isStale}
        >
          <NamedLoading active={attention.loading} label={issuesLabel} slowLine={SLOW_LINE} />
          <ChartState
            kind="list"
            height={200}
            loading={attention.loading}
            error={pkgRead.notInstalled ? null : pkgRead.error}
            denied={pkgRead.denied}
            onRetry={attention.reload}
            empty={false}
          >
            {!pkgRead.data ? (
              // Not read on this machine (the route is hidden or not in this
              // build): never "no open issues", which would be a claim.
              <p className="m-0 text-[12.5px] text-fg-3">Open issues are not available here.</p>
            ) : attention.rows.length === 0 && (issues.data?.total ?? 0) > 0 ? (
              // The header counted open issues the list could not read.
              <p className="m-0 text-[12.5px] text-fg-3">The open issues did not load here. See all findings.</p>
            ) : attention.rows.length === 0 && unscanned ? (
              <p className="m-0 text-[12.5px] text-fg-3" data-testid="overview-not-scanned">
                Nothing has been scanned yet, so there is nothing to list. Run a first scan above.
              </p>
            ) : attention.rows.length === 0 ? (
              <EmptyState
                variant="inline"
                className="py-4"
                illustration="all-clear"
                illustrationSize={88}
                title="No open issues"
              />
            ) : (
              <AttentionList rows={attention.rows} refreshKey={refreshKey} />
            )}
          </ChartState>
        </Card>

        <Card
          id={SCANNER_PROBLEMS_ID}
          className="min-w-0 scroll-mt-14"
          title="Scanner problems"
          sub="Why a scanner did not check a project, and what to do. A missing tool shows here once."
          stale={status.isStale}
        >
          <NamedLoading active={problemsLoading} label="Loading the scanners" slowLine={SLOW_LINE} />
          <ChartState
            kind="list"
            height={140}
            loading={problemsLoading}
            error={status.error}
            denied={status.denied}
            onRetry={status.reload}
            empty={false}
          >
            <ProblemList problems={problems} onOpenTab={onOpenTab} unscanned={unscanned} />
          </ChartState>
        </Card>

        {/* The right column: coverage and the last scan, stacked beside the
            scanner problems so the two columns balance. */}
        <div className="min-w-0 space-y-4">
          <Card
            className="min-w-0"
            title="Coverage"
            sub="Which package types the dependency scans read, and the files they skipped."
            actions={
              <Link to={tabHref("coverage")} className={linkClass}>
                See coverage
              </Link>
            }
            stale={coverage.isStale}
          >
            <NamedLoading active={coverage.loading && !cov} label={coverageLabel} slowLine={SLOW_LINE} />
            <ChartState
              kind="list"
              height={140}
              loading={coverage.loading && !cov}
              error={coverage.notInstalled ? null : coverage.error}
              denied={coverage.denied}
              onRetry={coverage.reload}
              empty={false}
            >
              {!cov ? (
                <p className="m-0 text-[12.5px] text-fg-3">Coverage is not available here.</p>
              ) : !hasCoverage(cov) || !covSummary ? (
                <div className="space-y-3 text-[12.5px]">
                  <p className="m-0 text-fg-2">No dependency scan has recorded its coverage yet.</p>
                  {depsBlocked ? (
                    <FixActions family="deps" code={depsBlocked} />
                  ) : (
                    <Button size="sm" variant="secondary" onClick={onOpenScan}>
                      Scan…
                    </Button>
                  )}
                </div>
              ) : (
                <div className="min-w-0 space-y-2 text-[12.5px]">
                  <p className="m-0 text-fg-1">
                    {plural(covSummary.ecosystemsScanned, "ecosystem", "ecosystems")} scanned across{" "}
                    {plural(covSummary.projectsWithRuns, "project", "projects")}
                  </p>
                  {covSummary.filesSkipped === 0 ? (
                    <p className="m-0 text-fg-3">No dependency file was skipped.</p>
                  ) : (
                    <>
                      <p className="m-0 text-fg-2">
                        {plural(covSummary.filesSkipped, "file", "files")} found but not read
                      </p>
                      <ul className="m-0 min-w-0 list-none space-y-0.5 p-0 text-fg-3" aria-label="Why files were skipped">
                        {covReasons.map((g) => (
                          <li key={g.reason} className="min-w-0 break-words">
                            {g.words}: {plural(g.count, "file", "files")}
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </div>
              )}
            </ChartState>
          </Card>

          <Card className="min-w-0" title="Last scan">
            <NamedLoading active={lastScanLoading} label="Loading the last scan" slowLine={SLOW_LINE} />
            <ChartState
              kind="list"
              height={96}
              loading={lastScanLoading}
              error={scan.error}
              denied={scan.denied}
              onRetry={scan.reload}
              empty={false}
            >
              {scan.job ? (
                <ScanJobSummary job={scan.job} onOpenScan={onOpenScan} steps={steps} />
              ) : (
                // No scan from this page since the daemon started: the newest
                // scan a project records (a scheduled one included).
                <RecordedLastScan status={status.data} onOpenScan={onOpenScan} />
              )}
            </ChartState>
          </Card>
        </div>
      </div>

      <p className="m-0 text-[12px] text-fg-3">
        Threat models, pen tests in a sandbox and the other agent-run security assessments are on the{" "}
        <Link to={tabHref("assessments")} className={linkClass}>
          Assessments
        </Link>{" "}
        tab.
      </p>
    </div>
  );
}
