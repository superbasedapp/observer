import { useState } from "react";
import { Button, Card, Input, Pill } from "@/components/primitives";
import { fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { useApi } from "@/lib/useApi";
import { packageChecksStage, type PackageChecksResponse } from "@/lib/packageChecks";
import { DEPS_CHECK_PATH, DEPS_IMPORT_PATH, isAbsPath, twinError, type DepsCheckReport, type DepsVuln } from "@/lib/securityTwins";

// PackageToolsCard - the Package checks section's tools: the web twins of
// `observer security deps check [--online] <command>` (one install command
// checked as the agent hook checks it, in plain sentences with the exact
// version's known vulnerabilities from the local database; nothing is
// installed, and nothing is sent unless Check online is pressed) and
// `observer security deps import <dir>` (install a signed package index from
// a folder on this machine), T18.3. Shown while security.deps is active.
//
// Working surface: calm register, zero delight elements.

const VERDICT_TONE: Record<string, "success" | "warn" | "danger" | "neutral"> = {
  known_good: "success",
  listed_version: "warn",
  near_miss: "warn",
  too_new: "warn",
  unknown: "warn",
  online_unknown: "warn",
  malicious: "danger",
};

// VERDICT_LABEL is the pill's short word; the row's sentence (from the
// server, the same one the CLI prints) says what was found. Never "safe" or
// "known good": a popular name not on the list is "Not listed".
const VERDICT_LABEL: Record<string, string> = {
  known_good: "Not listed",
  listed_version: "Some versions listed",
  near_miss: "Check the spelling",
  too_new: "Too new",
  unknown: "Could not confirm",
  online_unknown: "No answer",
  malicious: "Malicious",
};

// ANOTHER is the picker's "another folder" value.
const ANOTHER = "\u0000another";

/** A project the picker offers: its folder on this machine and its label. */
export type PackageToolsProject = { path?: string; label: string };

function scrollTo(id: string) {
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
}

export function PackageToolsCard({ projects = [] }: { projects?: PackageToolsProject[] }) {
  const deps = useApi<PackageChecksResponse>("/api/security/deps");
  const [command, setCommand] = useState("");
  const [pick, setPick] = useState("");
  const [other, setOther] = useState("");
  const [report, setReport] = useState<DepsCheckReport | null>(null);
  const [dir, setDir] = useState("");
  const [busy, setBusy] = useState<"check" | "online" | "import" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [imported, setImported] = useState<string | null>(null);
  const folders = projects.filter((p): p is PackageToolsProject & { path: string } => !!p.path);
  if (!deps.data?.status || packageChecksStage(deps.data.status) === "inactive") return null;

  const cwd = pick === ANOTHER ? other.trim() : pick;

  async function check(online: boolean) {
    if (!command.trim()) return;
    if (cwd && !isAbsPath(cwd)) {
      setErr("The project folder must be a full path.");
      return;
    }
    setBusy(online ? "online" : "check");
    setErr(null);
    if (!online) setReport(null);
    try {
      setReport(await fetchJSON<DepsCheckReport>(DEPS_CHECK_PATH, { command: command.trim(), dir: cwd, ...(online ? { online: "1" } : {}) }));
    } catch (e: unknown) {
      setErr(twinError(e));
    } finally {
      setBusy(null);
    }
  }

  async function importIndex() {
    if (!isAbsPath(dir)) {
      setErr("Enter the folder's full path.");
      return;
    }
    setBusy("import");
    setErr(null);
    setImported(null);
    try {
      const r = await postTwin<{ installed: number }>(DEPS_IMPORT_PATH, { dir: dir.trim() });
      setImported(`Installed ${r.installed} index kind(s).`);
      deps.reload();
    } catch (e: unknown) {
      setErr(twinError(e));
    } finally {
      setBusy(null);
    }
  }

  // next renders a row's next step: every "not checked" has its button or
  // link (lane sec-install-gate item 4).
  function next(n: string | undefined) {
    switch (n) {
      case "check_online":
        return (
          <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void check(true)} data-testid="deps-check-online">
            {busy === "online" ? "Checking online..." : "Check online"}
          </Button>
        );
      case "turn_on_online":
        return (
          <button type="button" className="text-accent underline" onClick={() => scrollTo("package-checks-card")} data-testid="deps-check-switch">
            Turn on online checks
          </button>
        );
      case "pick_folder":
        return <span className="text-fg-2">Pick the project folder above to check it online.</span>;
      case "set_up":
        return (
          <button type="button" className="text-accent underline" onClick={() => scrollTo("package-checks-card")}>
            Set up package checks
          </button>
        );
      case "private_names":
        return (
          <button type="button" className="text-accent underline" onClick={() => scrollTo("package-checks-card")}>
            How private names are kept offline
          </button>
        );
      case "scanner_setup":
        return (
          <button type="button" className="text-accent underline" onClick={() => scrollTo("cs-scanners-databases")}>
            Set up the vulnerability database
          </button>
        );
      default:
        return null;
    }
  }

  return (
    <Card title="Check or import" sub="Try an install command as the agent hook would check it (nothing is installed, and nothing is sent unless you press Check online), or install a signed index from a folder">
      <div className="space-y-4 text-[12.5px]" data-testid="package-tools">
        <div className="space-y-2">
          <Input label="Install command" mono placeholder="npm install left-pad@1.3.0" value={command} onChange={(e) => setCommand(e.target.value)} />
          <label className="block space-y-1">
            <span className="text-caption text-fg-2">Project folder</span>
            <select
              aria-label="Project folder"
              className="min-w-0 max-w-full rounded-2 border border-line-2 bg-bg-3 px-2 py-1 text-caption text-fg-1"
              value={pick}
              onChange={(e) => setPick(e.target.value)}
              data-testid="deps-check-folder"
            >
              <option value="">No project folder (nothing is checked online)</option>
              {folders.map((p) => (
                <option key={p.path} value={p.path}>
                  {p.label}
                </option>
              ))}
              <option value={ANOTHER}>Another folder...</option>
            </select>
          </label>
          {pick === ANOTHER && <Input label="Folder" mono placeholder="/path/to/project" value={other} onChange={(e) => setOther(e.target.value)} />}
          <Button size="sm" variant="secondary" disabled={busy !== null || !command.trim()} onClick={() => void check(false)}>
            {busy === "check" ? "Checking..." : "Check"}
          </Button>
          {report && (
            <div className="space-y-3" data-testid="deps-check-result">
              {report.no_install && <p className="m-0 text-fg-3">No package install in that command.</p>}
              {report.checks.map((c, i) => (
                <div key={`${c.ecosystem}-${c.name}-${i}`} className="space-y-1" data-testid="deps-check-row">
                  <div className="flex flex-wrap items-center gap-2">
                    <Pill variant={VERDICT_TONE[c.verdict] ?? "neutral"}>{VERDICT_LABEL[c.verdict] ?? "Not checked"}</Pill>
                    <span className="font-mono">
                      {c.ecosystem} {c.name}
                      {c.version ? ` ${c.version}` : ""}
                    </span>
                  </div>
                  <p className="m-0 text-fg-1">{c.text}</p>
                  {next(c.next)}
                  {c.provenance_text && (
                    <p className={`m-0 ${c.provenance === "mismatch" ? "text-danger" : "text-fg-2"}`} data-testid="deps-check-provenance">
                      {c.provenance_text}
                    </p>
                  )}
                  {c.vulns && (
                    <div className="space-y-1" data-testid="deps-check-vulns">
                      <p className="m-0 text-fg-2">{c.vulns.text}</p>
                      {(c.vulns.list ?? []).length > 0 && <VulnList list={c.vulns.list ?? []} />}
                      {next(c.vulns.next)}
                    </div>
                  )}
                </div>
              ))}
              {report.custom_registry && <p className="m-0 text-fg-3">The command names a custom registry or index.</p>}
            </div>
          )}
        </div>
        <div className="space-y-2">
          <Input
            label="Import a signed index"
            help="The folder uses the content channel layout (one folder per index kind)."
            mono
            placeholder="/path/to/folder"
            value={dir}
            onChange={(e) => setDir(e.target.value)}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void importIndex()}>
              {busy === "import" ? "Importing..." : "Import"}
            </Button>
            {imported && <span className="text-fg-2">{imported}</span>}
          </div>
        </div>
        {err && <p className="m-0 text-danger">{err}</p>}
      </div>
    </Card>
  );
}

// VULN_FIRST is how many of a version's advisories show before "Show all":
// the list itself is never cut (findings are never capped).
const VULN_FIRST = 10;

// VulnList is one version's known vulnerabilities, strongest first (the
// server's order), the first VULN_FIRST with a button for the rest.
function VulnList({ list }: { list: DepsVuln[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? list : list.slice(0, VULN_FIRST);
  return (
    <>
      <ul className="m-0 list-none space-y-1 p-0">
        {shown.map((v) => {
          const sev = (v.severity ?? "").toLowerCase();
          return (
            <li key={v.id} className="flex flex-wrap items-baseline gap-2">
              <span className="font-mono">{v.id}</span>
              {sev && <Pill variant={sev === "critical" || sev === "high" ? "danger" : "warn"}>{sev}</Pill>}
              <span className="text-fg-2">{v.fixed_in ? `fixed in ${v.fixed_in}` : "no fixed version named"}</span>
              {v.summary && <span className="text-fg-3">{v.summary}</span>}
            </li>
          );
        })}
      </ul>
      {!all && list.length > VULN_FIRST && (
        <Button size="sm" variant="secondary" onClick={() => setAll(true)} data-testid="deps-check-vulns-all">
          Show all {list.length}
        </Button>
      )}
    </>
  );
}
