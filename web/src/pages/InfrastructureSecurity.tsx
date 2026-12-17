import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { GatedLink } from "@/components/GatedLink";
import { ReasonFix, ReasonFixes } from "@/components/security/ReasonFix";
import { SecurityJobButton } from "@/components/security/SecurityJobButton";
import { SCAN_DB_REFRESH_PATH } from "@/lib/securityTwins";
import { Button, Card, Input, PageHeader, Pill, Select } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { fetchJSON, localConfirmHeaders, apiReason } from "@/lib/api";
import { navIcon } from "@/lib/nav";
import { fmtInt, fmtRelative } from "@/lib/format";
import { EMPTY_FINDINGS_FILTERS } from "@/lib/codeSecurityApi";
import type { SecurityProject } from "@/lib/codeSecurity";
import type { ExceptionsResponse } from "@/lib/codeSecurityExceptions";
import {
  HOSTS_PATH,
  HOST_SCAN_PATH,
  SUBJECTS_PATH,
  hostResultLine,
  subjectHowLine,
  type HostScanResult,
  type HostState,
  type SubjectsResponse,
} from "@/lib/infrastructureSecurity";
import { FindingsCard } from "./codesecurity/FindingsCard";
import { FindingDrawer } from "./codesecurity/FindingDrawer";
import { useFindingsList } from "./codesecurity/useFindingsList";
import { DomainsSection } from "./infrastructure/DomainsCard";
import { CloudSection } from "./infrastructure/CloudCard";

// InfrastructureSecurity is the page for what is not a repository (security
// gap closure plan, lanes T0 and C1): Hosts, then Cloud and Domains (both
// beta). A host is scanned only when a person asks (this
// machine, a server over the person's own ssh, or a folder of files
// collected on a host without SSH); its findings are listed below with the
// same list and drawer as Code security, without the repository actions.
//
// Working surface: calm register, zero delight elements.

export function InfrastructureSecurityPage() {
  const [params, setParams] = useSearchParams();
  const subjects = useApi<SubjectsResponse>(SUBJECTS_PATH, { page: "infrastructure" });
  const hosts = useApi<HostState>(HOSTS_PATH);
  const pickers = useApi<ExceptionsResponse>("/api/security/exceptions");
  const list = useFindingsList({ ...EMPTY_FINDINGS_FILTERS, status: "open", subjectKind: "host" });
  const openFinding = params.get("finding");
  const setFinding = (id: string | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set("finding", id);
    else next.delete("finding");
    setParams(next, { replace: true });
  };
  const hostRows = useMemo(() => (subjects.data?.subjects ?? []).filter((s) => s.kind === "host"), [subjects.data]);
  // The findings list names each finding's host through its project column.
  const asProjects = useMemo<SecurityProject[]>(
    () =>
      hostRows.map((h) => ({
        project_root_hash: h.root_hash,
        name: h.label,
        active: true,
        state: "absent",
        reason: "",
        blocking: 0,
        open: h.open,
        counts: [],
        runs: [],
        subject_kind: h.kind,
      })),
    [hostRows],
  );
  const unavailable = (subjects.data?.kinds ?? []).filter((k) => k.page === "infrastructure" && !k.available);
  const [version, setVersion] = useState(0);
  const reload = () => {
    subjects.reload();
    list.read.reload();
    setVersion((v) => v + 1);
  };
  const open = hostRows.reduce((n, h) => n + h.open, 0);
  return (
    <div className="space-y-6 p-4 sm:p-6" data-page="infrastructure-security">
      <PageHeader
        icon={navIcon("infrastructure-security")}
        title="Infrastructure security"
        sub={
          hostRows.length === 0
            ? "No host scanned yet. A host is scanned only when you start it here or with observer security scan host."
            : `${fmtInt(hostRows.length)} ${hostRows.length === 1 ? "host" : "hosts"}, ${fmtInt(open)} open ${open === 1 ? "finding" : "findings"}.`
        }
      />
      <HostsCard state={hosts} subjects={hostRows} onScanned={reload} />
      <CloudSection subjects={subjects.data?.subjects ?? []} version={version} onOpen={(id) => setFinding(id)} onChanged={() => subjects.reload()} />
      <div className="grid gap-4 md:grid-cols-2">
        {unavailable.map((k) => (
          <Card key={k.kind} title={k.kind === "cloud" ? "Cloud" : "Domains"} id={`infra-${k.kind}-card`}>
            <p className="text-[12.5px] text-fg-2">
              Not available yet. Observer does not check {k.kind === "cloud" ? "cloud accounts" : "domains"} in this release, so
              nothing here has been checked.
            </p>
          </Card>
        ))}
      </div>
      <DomainsSection onOpenFinding={(id) => setFinding(id)} />
      <Card title="Host findings">
        <FindingsCard
          findings={list.read}
          projects={asProjects}
          onOpen={(id) => setFinding(id)}
          page={list.page}
          sorting={list.sorting}
          onPage={list.setPage}
          onSorting={list.setSorting}
          projectHeader="Host"
          emptyHint="No open finding on a scanned host. A host that was never scanned is not shown as clean: scan it above."
          loadingLabel="Loading host findings"
        />
      </Card>
      <FindingDrawer
        id={openFinding}
        onClose={() => setFinding(null)}
        pickers={pickers.data}
        explainSelected={null}
        onChanged={() => {
          reload();
          pickers.reload();
        }}
      />
    </div>
  );
}

type HostTarget = "local" | "ssh" | "folder";

function HostsCard({
  state,
  subjects,
  onScanned,
}: {
  state: ReturnType<typeof useApi<HostState>>;
  subjects: SubjectsResponse["subjects"];
  onScanned: () => void;
}) {
  const [target, setTarget] = useState<HostTarget>("local");
  const [ssh, setSSH] = useState("");
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<HostScanResult | null>(null);
  const [error, setError] = useState("");
  const [lastReq, setLastReq] = useState<{ target: HostTarget; ssh?: string; folder?: string } | null>(null);
  const st = state.data;
  const scan = async (req: { target: HostTarget; ssh?: string; folder?: string }) => {
    setLastReq(req);
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const res = await fetchJSON<HostScanResult>(HOST_SCAN_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(req),
      });
      setResult(res);
      onScanned();
    } catch (e) {
      setError(apiReason(e));
    } finally {
      setBusy(false);
    }
  };
  if (state.denied || (state.error && !st)) {
    return (
      <Card title="Hosts">
        <p className="text-[12.5px] text-fg-2">
          Host scanning is not in this build or is not available here. Nothing on any host has been checked.
        </p>
      </Card>
    );
  }
  if (!st) {
    return (
      <Card title="Hosts">
        <p className="text-[12.5px] text-fg-3">Loading</p>
      </Card>
    );
  }
  const ready = st.selected;
  const canRun = ready && !busy && (target === "local" || (target === "ssh" && ssh.trim() !== "") || (target === "folder" && folder.trim() !== ""));
  return (
    <Card title="Hosts" id="infra-hosts-card">
      <div className="space-y-3 text-[12.5px]">
        <p className="text-fg-2">
          Checks the installed operating system packages of a host against the advisory database, including the packages of
          the kernel it is running. Nothing is installed on the host; over SSH Observer runs one read-only command with your
          own ssh.
        </p>
        <div data-testid="infra-hosts-supported">
          <p className="text-fg-3">Supported releases (any other system reads not scanned):</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 text-fg-2">
            {st.distributions.map((d) => (
              <li key={d}>{d}</li>
            ))}
          </ul>
        </div>
        {(st.fixes ?? []).length > 0 && (
          <div data-testid={ready ? "infra-hosts-fixes" : "infra-hosts-not-selected"}>
            <ReasonFixes fixes={st.fixes} handlers={{ changed: () => { state.reload(); onScanned(); } }} />
          </div>
        )}
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-fg-3">Host</span>
            <Select aria-label="Host to scan" value={target} onChange={(e) => setTarget(e.target.value as HostTarget)} disabled={!ready}>
              <option value="local">This machine</option>
              <option value="ssh">A server over SSH</option>
              <option value="folder">Files collected from a host</option>
            </Select>
          </label>
          {target === "ssh" && (
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">SSH alias from your ssh config</span>
              <Input aria-label="SSH alias" value={ssh} onChange={(e) => setSSH(e.target.value)} placeholder="build-server" disabled={!ready} />
            </label>
          )}
          {target === "folder" && (
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">Folder on this machine</span>
              <Input aria-label="Folder" value={folder} onChange={(e) => setFolder(e.target.value)} placeholder="/tmp/web-1" disabled={!ready} />
            </label>
          )}
          <Button
            variant="primary"
            loading={busy}
            disabled={!canRun}
            onClick={() => void scan({ target, ssh: target === "ssh" ? ssh.trim() : undefined, folder: target === "folder" ? folder.trim() : undefined })}
            data-testid="infra-hosts-scan"
          >
            {busy ? "Scanning" : "Scan"}
          </Button>
        </div>
        {target === "folder" && (
          <div className="space-y-1">
            <p className="text-fg-3">On the host, collect the files into a folder with this read-only command, copy it here and scan it:</p>
            <pre className="overflow-x-auto rounded border border-line-1 bg-surface-2 p-2 font-mono text-[11.5px] text-fg-2">{st.folder_command}</pre>
          </div>
        )}
        {error && (
          <p className="text-danger" role="alert">
            {error}
          </p>
        )}
        {result && (
          <p className="text-fg-1" data-testid="infra-hosts-result">
            {hostResultLine(result)}
          </p>
        )}
        {result?.fix && !result.database && (
          <ReasonFix
            fix={result.fix}
            actionOnly
            testid="infra-hosts-result-fix"
            handlers={{
              busy,
              retry: () => {
                if (lastReq) void scan(lastReq);
              },
            }}
          />
        )}
        {result?.action && (
          <div className="space-y-1" data-testid="infra-hosts-action">
            <p className="text-fg-2">{result.action}</p>
            {result.download_again && (
              <SecurityJobButton label="Download again" path={SCAN_DB_REFRESH_PATH} body={{ again: true }} testId="infra-hosts-download-again" />
            )}
          </div>
        )}
        {result?.database && (
          <div className="space-y-1" data-testid="infra-hosts-database">
            <p className="text-fg-2">{result.database.help}</p>
            {result.database.accept && (
              <GatedLink to="/code-security?tab=scanners" className="text-[12px] text-accent hover:underline" data-testid="infra-hosts-database-accept">
                Open Code security, Scanners to accept the OS release databases
              </GatedLink>
            )}
          </div>
        )}
        {subjects.length > 0 && (
          <table className="w-full text-[12.5px]">
            <thead>
              <tr className="text-left text-[11px] text-fg-3">
                <th className="py-1 pr-2 font-normal">Host</th>
                <th className="py-1 pr-2 font-normal">Reached</th>
                <th className="py-1 pr-2 font-normal">Last scan</th>
                <th className="py-1 pr-2 font-normal">Open</th>
                <th className="py-1 font-normal" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line-1">
              {subjects.map((h) => {
                const run = h.runs[0];
                return (
                  <tr key={h.root_hash} data-testid="infra-host-row">
                    <td className="py-1.5 pr-2 text-fg-1">{h.label}</td>
                    <td className="py-1.5 pr-2 text-fg-2">{subjectHowLine(h)}</td>
                    <td className="py-1.5 pr-2 text-fg-2">
                      {h.last_run_at ? fmtRelative(h.last_run_at) : "never"}
                      {run && run.outcome !== "clean" && run.outcome !== "findings" && (
                        <span className="ml-2">
                          <Pill variant="warn">not scanned</Pill>
                        </span>
                      )}
                    </td>
                    <td className="py-1.5 pr-2 font-mono text-fg-2">{fmtInt(h.open)}</td>
                    <td className="py-1.5 text-right">
                      {(h.how === "ssh" || h.how === "local" || h.how === "folder") && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={!ready || busy}
                          onClick={() =>
                            void scan(
                              h.how === "ssh"
                                ? { target: "ssh", ssh: h.target }
                                : h.how === "folder"
                                  ? { target: "folder", folder: h.target }
                                  : { target: "local" },
                            )
                          }
                        >
                          Scan again
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </Card>
  );
}
