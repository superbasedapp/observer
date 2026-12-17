import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { CodeRulePackCard } from "@/components/security/CodeRulePackCard";
import { CustomScannersCard } from "@/components/security/CustomScannersCard";
import { DatabaseToolsCard } from "@/components/security/DatabaseToolsCard";
import { IaCInstallCard } from "@/components/security/IaCInstallCard";
import { OpengrepScannerCard } from "@/components/security/OpengrepScannerCard";
import { SARIFImportCard } from "@/components/security/SARIFImportCard";
import { SetUpScanningCard } from "@/components/security/SetUpScanningCard";
import { ScannersCard, type SecurityScanners } from "@/components/security/ScannersCard";
import { pickerProjects, type ScanView, type SecurityStatus } from "@/lib/codeSecurity";
import { componentAvailability } from "@/lib/scannerProblems";
import { useApi, type ApiState } from "@/lib/useApi";
import { useComponentCatalog, useComponentState } from "@/lib/useComponents";
import { DastCard } from "./DastCard";
import { PackageChecksCard } from "./PackageChecksCard";
import { PackageToolsCard } from "./PackageToolsCard";
import { ScannerSwitches } from "./ScannerSwitches";

// ScannersTab: the Code security page's Scanners tab (redesign plan section
// 4.6). First the one "Set up scanning" step (lane S1b: Opengrep and Trivy
// installed together, from the organization's server on a managed machine),
// then the on/off switch of every scanner (ScannerSwitches: preview,
// confirm, apply through the owner-local components routes), then the setup
// that used to sit under the findings, moved here with the same behaviour
// and grouped under plain headings: Custom scanners, Package checks,
// Databases and images (the dependency Scanners card), Code rules, IaC
// scanners (Trivy and KICS: the guided install the CLI's `observer security
// iac install` does, dashboard CLI parity plan B-CS2), Web checks (the
// passive DAST card, shown only while security.dast is selected), Import
// results.
//
// The tab is long, so a sticky section bar at its top (audit P2-6) jumps to
// each section (SECTIONS: one row per section, its id, bar label and
// heading). A link scrolls in place and never changes the address, so the
// tab and the page's other URL state stay as they are. Once the page is
// laid out, the bar lists only the sections that show (a section whose
// cards all render nothing hides itself, and its link with it).
//
// The switches show each scanner's availability where the page knows it
// (lib/scannerProblems componentAvailability over the projects' runs and the
// scan steps the page already reads: "not installed", "install blocked by
// your organization") in place of a chip saying it is in this build. Every
// project picker on the tab offers the same list (lib/codeSecurity
// pickerProjects: only projects with a folder on this machine, the path
// beside a shared name).
//
// The custom scanners card shows only while /api/security/scanners/custom
// answers templates, and the dependency Scanners card only while
// /api/security/scanners answers drivers, as before. After a switch is
// applied the cards that read component state are re-read (a bumped key),
// so a scanner that just turned on shows its setup at once.
//
// Working surface: calm register, zero delight elements.

/** SECTIONS are the tab's sections in order: the element id, the section
 *  bar's label and the heading. */
export const SECTIONS = [
  { id: "cs-scanners-setup", nav: "Set up", title: "Set up scanning" },
  { id: "cs-scanners-switches", nav: "Switches", title: "Scanner switches" },
  { id: "cs-scanners-custom", nav: "Custom", title: "Custom scanners" },
  { id: "cs-scanners-packages", nav: "Package checks", title: "Package checks" },
  { id: "cs-scanners-databases", nav: "Databases", title: "Databases and images" },
  { id: "cs-scanners-code", nav: "Code rules", title: "Code rules" },
  { id: "cs-scanners-iac", nav: "IaC", title: "IaC scanners" },
  { id: "cs-scanners-web", nav: "Web checks", title: "Web checks" },
  { id: "cs-scanners-import", nav: "Import", title: "Import results" },
] as const;

type SectionId = (typeof SECTIONS)[number]["id"];

function titleOf(id: SectionId): string {
  return SECTIONS.find((s) => s.id === id)?.title ?? id;
}

function Section({ id, children }: { id: SectionId; children: ReactNode }) {
  const title = titleOf(id);
  // A fix link from another tab opens here at its section (#cs-scanners-*,
  // lib/codeSecurityFixes): scroll once the cards above have rendered.
  useEffect(() => {
    if (typeof window === "undefined" || window.location.hash !== `#${id}`) return;
    const t = window.setTimeout(() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" }), 400);
    return () => window.clearTimeout(t);
  }, [id]);
  return (
    // A section whose cards all render nothing (their component is off) hides
    // its heading too, so no heading stands over an empty space. The scroll
    // margin keeps the heading clear of the sticky section bar.
    <section id={id} className="scroll-mt-14 space-y-3 has-[[data-section-body]:empty]:hidden" aria-label={title} data-scanners-section>
      <h2 className="m-0 text-[15px] font-medium text-fg-1">{title}</h2>
      <div className="space-y-3" data-section-body>
        {children}
      </div>
    </section>
  );
}

/** jumpTo scrolls a section into view in place (no address change). */
function jumpTo(e: MouseEvent<HTMLAnchorElement>, id: string) {
  const el = typeof document !== "undefined" ? document.getElementById(id) : null;
  if (!el) return;
  e.preventDefault();
  el.scrollIntoView({ behavior: "smooth", block: "start" });
}

/**
 * useShownSections lists the ids of the sections that are laid out (a
 * hidden, empty section has no box), re-read whenever the tab changes size.
 * null until it has looked (and on the server), meaning every section.
 */
function useShownSections(root: RefObject<HTMLDivElement | null>): string[] | null {
  const [shown, setShown] = useState<string[] | null>(null);
  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const read = () => {
      const ids = [...el.querySelectorAll<HTMLElement>("[data-scanners-section]")].filter((s) => s.getClientRects().length > 0).map((s) => s.id);
      setShown((prev) => (prev && prev.join("|") === ids.join("|") ? prev : ids));
    };
    read();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, [root]);
  return shown;
}

/** SectionBar is the sticky in-page navigation over the tab's sections. */
export function SectionBar({ shown }: { shown: readonly string[] | null }) {
  const list = SECTIONS.filter((s) => !shown || shown.includes(s.id));
  return (
    <nav
      aria-label="Scanners sections"
      className="sticky top-0 z-10 -mx-1 flex flex-wrap items-center gap-x-1 gap-y-1 border-b border-line-1 bg-bg-0 px-1 py-2 text-[12.5px]"
      data-testid="scanners-section-bar"
    >
      {list.map((s, i) => (
        <span key={s.id} className="flex items-center gap-1">
          {i > 0 && <span aria-hidden className="text-fg-3">·</span>}
          <a href={`#${s.id}`} onClick={(e) => jumpTo(e, s.id)} className="rounded-1 px-1 text-accent hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-ring)]">
            {s.nav}
          </a>
        </span>
      ))}
    </nav>
  );
}

export function ScannersTab({ status, onChanged }: { status: ApiState<SecurityStatus>; onChanged: () => void }) {
  const catalog = useComponentCatalog();
  const compState = useComponentState();
  // The custom scanners card shows only while its component answers.
  const customProbe = useApi<{ templates: unknown[] }>("/api/security/scanners/custom");
  const customScannersActive = Boolean(customProbe.data?.templates);
  // The dependency Scanners card shows only while a driver is selected (the
  // route answers 404 otherwise).
  const scanners = useApi<SecurityScanners>("/api/security/scanners");
  const scannersActive = Boolean(scanners.data?.drivers);
  // The page's scan read (one shared request): the steps say which scanner
  // engines cannot start and why.
  const scan = useApi<ScanView>("/api/security/scan");
  // Bumped after a switch is applied so the cards below re-read themselves.
  const [epoch, setEpoch] = useState(0);
  const root = useRef<HTMLDivElement | null>(null);
  const shown = useShownSections(root);

  const statusProjects = status.data?.projects;
  // Until the status read answers, the pickers say they are loading, never "no projects".
  const projectsLoading = !status.data && status.loading;
  const projects = useMemo(
    () => pickerProjects(statusProjects ?? []).map((p) => ({ project_root_hash: p.project_root_hash, label: p.label, active: p.active, path: p.path, name: p.name })),
    [statusProjects],
  );
  const steps = scan.data?.steps;
  const availability = useMemo(() => componentAvailability(statusProjects ?? [], steps ?? []), [statusProjects, steps]);

  const changed = () => {
    scanners.reload();
    customProbe.reload();
    setEpoch((n) => n + 1);
    onChanged();
  };

  return (
    <div className="space-y-8" data-testid="scanners-tab" ref={root}>
      <SectionBar shown={shown} />
      <Section id="cs-scanners-setup">
        <SetUpScanningCard onChanged={changed} />
      </Section>
      <Section id="cs-scanners-switches">
        <ScannerSwitches catalog={catalog} state={compState} drivers={scanners.data?.drivers} availability={availability} onChanged={changed} />
      </Section>
      {customScannersActive ? (
        <Section id="cs-scanners-custom">
          <CustomScannersCard key={`custom-${epoch}`} projects={projects} loading={projectsLoading} />
        </Section>
      ) : null}
      <Section id="cs-scanners-packages">
        <PackageChecksCard key={`deps-${epoch}`} />
        <PackageToolsCard key={`deps-tools-${epoch}`} projects={projects} />
      </Section>
      {scannersActive && scanners.data ? (
        <Section id="cs-scanners-databases">
          <ScannersCard data={scanners.data} onChanged={scanners.reload} projects={projects} />
          <DatabaseToolsCard data={scanners.data} onChanged={scanners.reload} />
        </Section>
      ) : null}
      <Section id="cs-scanners-code">
        <OpengrepScannerCard key={`opengrep-${epoch}`} />
        <CodeRulePackCard key={`rulepack-${epoch}`} />
      </Section>
      <Section id="cs-scanners-iac">
        <IaCInstallCard key={`iac-${epoch}`} onChanged={scanners.reload} />
      </Section>
      <Section id="cs-scanners-web">
        <DastCard key={`dast-${epoch}`} projects={projects} loading={projectsLoading} />
      </Section>
      <Section id="cs-scanners-import">
        <SARIFImportCard key={`sarif-${epoch}`} projects={projects} loading={projectsLoading} onImported={onChanged} />
      </Section>
    </div>
  );
}
