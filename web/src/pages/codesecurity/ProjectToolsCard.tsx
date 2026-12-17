import { useEffect, useMemo, useState } from "react";
import { Button, Card, Input, Pill, SinglePicker } from "@/components/primitives";
import { fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { pickerProjects, type SecurityProject } from "@/lib/codeSecurity";
import { SecurityJobButton } from "@/components/security/SecurityJobButton";
import { LICENSES_PATH, LICENSES_RECORD_PATH, SBOM_SCAN_PATH, isAbsPath, twinError, type LicencesReport } from "@/lib/securityTwins";

// ProjectToolsCard - the Projects tab's per-project tools: the web twins of
// `observer security licenses --project P [--record]` (the licences a
// project's dependencies declare, checked against [security.licenses]; local
// only) and `observer security sbom scan <file> --project P` (match the
// packages a CycloneDX or SPDX file lists against the local OSV database, a
// job), T18.3. The project is PICKED from the projects the page knows (name
// and folder, lib/codeSecurity pickerProjects; audit P2-8), never typed; the
// requests still send its folder path, as the CLI takes it.
//
// Working surface: calm register, zero delight elements.

/** ProjectToolsCard is the card; loading says the projects are not read yet (no false "none"). */
export function ProjectToolsCard({ projects, loading = false }: { projects: SecurityProject[]; loading?: boolean }) {
  const known = useMemo(() => pickerProjects(projects), [projects]);
  const options = useMemo(
    () =>
      known.map((p) => ({
        id: p.path,
        label: p.label,
        sublabel: p.label === p.name ? p.path : undefined,
        group: p.active ? "Active projects" : "Idle projects",
      })),
    [known],
  );
  const [project, setProject] = useState(known[0]?.path ?? "");
  const [sbom, setSbom] = useState("");
  const [lic, setLic] = useState<LicencesReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // The projects arrive after the first render: pick the first one then.
  const first = known[0]?.path ?? "";
  useEffect(() => {
    if (first) setProject((p) => p || first);
  }, [first]);

  async function licences(record: boolean) {
    if (!isAbsPath(project)) {
      setErr("Pick a project.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      setLic(
        record
          ? await postTwin<LicencesReport>(LICENSES_RECORD_PATH, { project: project.trim() })
          : await fetchJSON<LicencesReport>(LICENSES_PATH, { project: project.trim() }),
      );
    } catch (e: unknown) {
      setErr(twinError(e));
    } finally {
      setBusy(false);
    }
  }

  const flagged = lic?.packages.filter((p) => p.policy_rule) ?? [];
  return (
    <Card title="Project tools" sub="Licences of a project's dependencies, and checking an SBOM file against the local database">
      <div className="space-y-4 text-[12.5px]" data-testid="project-tools">
        <div className="max-w-md space-y-1" data-testid="project-tools-project">
          <div className="text-[12px] text-fg-2">Project</div>
          <SinglePicker
            value={project}
            onChange={(next) => next && setProject(next)}
            options={options}
            clearable={false}
            hideIds
            placeholder="Search projects"
            ariaLabel="Project"
            loading={loading && known.length === 0}
            emptyHint={loading ? "Loading projects…" : "No project with a folder on this machine yet."}
          />
        </div>
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => void licences(false)}>
              {busy ? "Reading..." : "List licences"}
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => void licences(true)}>
              Record policy findings
            </Button>
          </div>
          {err && <p className="m-0 text-danger">{err}</p>}
          {lic && (
            <div className="space-y-2" data-testid="licences-result">
              <p className="m-0 text-fg-2">
                {lic.packages.length} packages from {lic.files_read} files
                {Object.keys(lic.classes).length > 0 &&
                  `: ${Object.entries(lic.classes)
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([c, n]) => `${c} ${n}`)
                    .join(", ")}`}
                .{lic.capped && " The walk stopped at a cap: some files were not read."}
                {!lic.policy_active && " No licence policy is set, so nothing is flagged."}
                {lic.recorded && " Findings recorded."}
              </p>
              {flagged.length > 0 && (
                <ul className="m-0 space-y-0.5 pl-0">
                  {flagged.map((p) => (
                    <li key={`${p.ecosystem}-${p.name}-${p.version}-${p.path}`} className="flex flex-wrap items-center gap-2">
                      <Pill variant="warn">{p.policy_rule}</Pill>
                      <span className="font-mono">
                        {p.name}@{p.version}
                      </span>
                      <span className="text-fg-3">{p.license || "(none declared)"}</span>
                    </li>
                  ))}
                </ul>
              )}
              {lic.packages.length > 0 && (
                <details>
                  <summary className="cursor-pointer text-fg-3">All packages</summary>
                  <ul className="m-0 mt-1 max-h-60 space-y-0.5 overflow-auto pl-0 font-mono text-[11.5px]">
                    {lic.packages.map((p) => (
                      <li key={`${p.ecosystem}-${p.name}-${p.version}-${p.path}`}>
                        {p.ecosystem} {p.name}@{p.version} {p.license || "(none declared)"} [{p.class}]
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
          )}
        </div>
        <div className="space-y-2">
          <Input
            label="SBOM file"
            help="A CycloneDX (1.4 to 1.6) or SPDX 2.x JSON file another tool wrote. Findings are stored against the project above."
            mono
            placeholder="Path to an SBOM file"
            value={sbom}
            onChange={(e) => setSbom(e.target.value)}
          />
          <SecurityJobButton
            label="Check SBOM"
            path={SBOM_SCAN_PATH}
            body={() => ({ file: sbom.trim(), project: project.trim() })}
            check={() => (!isAbsPath(sbom) ? "Enter the SBOM file's full path." : !isAbsPath(project) ? "Pick a project." : null)}
            testId="sbom-scan"
          />
        </div>
      </div>
    </Card>
  );
}
