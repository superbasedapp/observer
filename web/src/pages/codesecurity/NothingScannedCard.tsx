import { Button, Card, Pill } from "@/components/primitives";
import { GatedLink } from "@/components/GatedLink";
import { PackageLookupCard } from "@/components/security/PackageLookupCard";
import { FixActions } from "@/components/security/FixActions";
import { useApi } from "@/lib/useApi";
import { LOOKUP_ROUTE, type PackageLookupResponse } from "@/lib/packageLookup";
import type { ScanStep, SecurityProject } from "@/lib/codeSecurity";

// NothingScannedCard is the Overview's first card while no scan is on
// record (lead ruling, 2026-12-15: nothing checked must never read as
// clean). It says nothing has been scanned yet and names what is missing,
// each with its button right here: the package lookup choice (the same
// first-run choice as Privacy > Package lookup), the scan engines (Set up
// scanning) and a project (Scan a folder, which needs no AI tool session).
//
// Working surface: calm register, zero delight elements.

/** nothingScanned says no project has a scan on record. */
export function nothingScanned(projects: readonly SecurityProject[]): boolean {
  return !projects.some((p) => !!p.last_scan_at || (p.runs ?? []).length > 0);
}

function Row({ done, title, children }: { done: boolean; title: string; children?: React.ReactNode }) {
  return (
    <li className="space-y-1.5 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <Pill variant={done ? "success" : "warn"}>{done ? "ready" : "to do"}</Pill>
        <span className="text-fg-1">{title}</span>
      </div>
      {children && <div className="pl-1 text-fg-2">{children}</div>}
    </li>
  );
}

export function NothingScannedCard({
  projects,
  steps,
  onOpenScan,
}: {
  projects: readonly SecurityProject[];
  steps: readonly ScanStep[];
  onOpenScan: () => void;
}) {
  const lookup = useApi<PackageLookupResponse>(LOOKUP_ROUTE);
  const blocked = lookup.data?.status?.blocked ?? "";
  const lookupDone = !!lookup.data && blocked === "";
  const ready = steps.filter((s) => s.ready);
  const notReady = steps.filter((s) => !s.ready);
  return (
    <Card
      title="Nothing has been scanned yet"
      sub="Until a scan runs, nothing on this page says your code is clean. Three things get a first scan going."
      className="min-w-0"
    >
      <ul className="m-0 list-none divide-y divide-line-1 p-0 text-[12.5px]" data-testid="nothing-scanned">
        <Row done={lookupDone} title={lookupDone ? "Package lookup chosen" : "Choose how packages are checked"}>
          {!lookup.data ? null : blocked === "lookup_not_chosen" ? (
            <PackageLookupCard />
          ) : blocked ? (
            <FixActions family="deps" code={blocked} />
          ) : null}
        </Row>
        <Row
          done={steps.length > 0 && notReady.length === 0}
          title={
            steps.length === 0
              ? "Scan engines"
              : notReady.length === 0
                ? `All ${steps.length} scanners are ready`
                : `${ready.length} of ${steps.length} scanners are ready`
          }
        >
          {notReady.length > 0 && (
            <>
              <span>{`Not ready: ${notReady.map((s) => s.label).join(", ")}. `}</span>
              <GatedLink to="/code-security?tab=scanners#cs-scanners-setup" className="text-accent underline decoration-dotted underline-offset-2">
                Set up scanning
              </GatedLink>
            </>
          )}
        </Row>
        <Row done={projects.length > 0} title={projects.length > 0 ? "Pick a project and scan it" : "Pick a project folder"}>
          <span className="mr-2">
            {projects.length > 0
              ? "Your projects are listed; none has been scanned."
              : "No project yet. Scan any folder: it need not have had an AI tool session."}
          </span>
          <Button size="sm" variant="primary" onClick={onOpenScan} data-testid="nothing-scanned-scan">
            {projects.length > 0 ? "Scan now" : "Scan a folder"}
          </Button>
        </Row>
      </ul>
    </Card>
  );
}
