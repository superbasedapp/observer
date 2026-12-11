import { useState } from "react";
import { Button, Card, Input, Pill } from "@/components/primitives";
import { fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { useApi } from "@/lib/useApi";
import { packageChecksStage, type PackageChecksResponse } from "@/lib/packageChecks";
import { DEPS_CHECK_PATH, DEPS_IMPORT_PATH, isAbsPath, twinError, type DepsCheckReport } from "@/lib/securityTwins";

// PackageToolsCard - the Package checks section's tools: the web twins of
// `observer security deps check <command>` (a dry run of one install command
// against the installed index and cache; nothing is installed or sent) and
// `observer security deps import <dir>` (install a signed package index from
// a folder on this machine), T18.3. Shown while security.deps is active.
//
// Working surface: calm register, zero delight elements.

const VERDICT_TONE: Record<string, "success" | "warn" | "danger" | "neutral"> = {
  known_good: "success",
  listed_version: "success",
  near_miss: "warn",
  too_new: "warn",
  unknown: "warn",
  online_unknown: "warn",
  malicious: "danger",
};

export function PackageToolsCard() {
  const deps = useApi<PackageChecksResponse>("/api/security/deps");
  const [command, setCommand] = useState("");
  const [cwd, setCwd] = useState("");
  const [report, setReport] = useState<DepsCheckReport | null>(null);
  const [dir, setDir] = useState("");
  const [busy, setBusy] = useState<"check" | "import" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [imported, setImported] = useState<string | null>(null);
  if (!deps.data?.status || packageChecksStage(deps.data.status) === "inactive") return null;

  async function check() {
    if (!command.trim()) return;
    if (cwd.trim() && !isAbsPath(cwd)) {
      setErr("The project folder must be a full path.");
      return;
    }
    setBusy("check");
    setErr(null);
    setReport(null);
    try {
      setReport(await fetchJSON<DepsCheckReport>(DEPS_CHECK_PATH, { command: command.trim(), dir: cwd.trim() }));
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

  return (
    <Card title="Check or import" sub="Try an install command against the package index (nothing is installed or sent), or install a signed index from a folder">
      <div className="space-y-4 text-[12.5px]" data-testid="package-tools">
        <div className="space-y-2">
          <Input label="Install command" mono placeholder="npm install left-pad" value={command} onChange={(e) => setCommand(e.target.value)} />
          <Input label="Project folder (optional)" mono placeholder="/path/to/project" value={cwd} onChange={(e) => setCwd(e.target.value)} />
          <Button size="sm" variant="secondary" disabled={busy !== null || !command.trim()} onClick={() => void check()}>
            {busy === "check" ? "Checking..." : "Check"}
          </Button>
          {report && (
            <div className="space-y-1" data-testid="deps-check-result">
              {report.no_install && <p className="m-0 text-fg-3">No package install in that command.</p>}
              {report.checks.map((c, i) => (
                <div key={`${c.ecosystem}-${c.name}-${i}`} className="flex flex-wrap items-center gap-2">
                  <Pill variant={VERDICT_TONE[c.verdict] ?? "neutral"}>{c.verdict}</Pill>
                  <span className="font-mono">
                    {c.ecosystem} {c.name}
                  </span>
                  <span className="text-fg-3">{c.reason}</span>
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
