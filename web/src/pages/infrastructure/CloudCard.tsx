import { useCallback, useEffect, useMemo, useState } from "react";
import { Button, Card, Input, Pill, Select } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { ApiError, apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { fmtInt, fmtRelative } from "@/lib/format";
import { EMPTY_FINDINGS_FILTERS } from "@/lib/codeSecurityApi";
import type { SecurityProject } from "@/lib/codeSecurity";
import type { Subject } from "@/lib/infrastructureSecurity";
import {
  CLOUD_IMPORT_PATH,
  CLOUD_PATH,
  CLOUD_PROWLER_INSTALL_PATH,
  CLOUD_PROWLER_PATH,
  CLOUD_REGISTER_PATH,
  CLOUD_REMOVE_PATH,
  CLOUD_SCAN_PATH,
  ACCOUNT_PLACEHOLDER,
  SIGN_IN_CODES,
  cloudResultLine,
  prowlerLine,
  type CloudAccount,
  type CloudScanResult,
  type CloudState,
} from "@/lib/infrastructureCloud";
import type { ProwlerInstallState } from "@/lib/reasonFix";
import { ReasonFix, ReasonFixes } from "@/components/security/ReasonFix";
import { FindingsCard } from "../codesecurity/FindingsCard";
import { useFindingsList } from "../codesecurity/useFindingsList";

// CloudCard is the Infrastructure security page's Cloud card (security gap
// closure plan, lane C2): the person's own cloud accounts, checked with their
// own Prowler (or the tested version Observer installs into its own folder on
// their accept) and their own login. Every reason the card shows comes with
// its fix (components/security/ReasonFix). Each account is registered
// once with an accept that names it; a scan or an import is started here.
// The account findings are listed below the card with the same list and
// drawer as the rest of the page. A check that returned nothing is not
// checked, never clean.
//
// Working surface: calm register, zero delight elements.

const post = async <T,>(path: string, body: unknown): Promise<T> =>
  fetchJSON<T>(path, undefined, { method: "POST", headers: await localConfirmHeaders(), body: JSON.stringify(body) });

// CLOUD_TITLE carries the beta mark: the check is built but not yet proven
// against a live cloud account (seccloud.BetaNote says what it was tested on).
const CLOUD_TITLE = (
  <span className="inline-flex items-center gap-2" data-testid="infra-cloud-title">
    Cloud <Pill variant="warn">beta</Pill>
  </span>
);

/** acceptTextOf reads the sentence of a 409 accept_required answer. */
function acceptTextOf(e: unknown): string {
  if (!(e instanceof ApiError) || e.status !== 409) return "";
  try {
    const b = JSON.parse(e.body) as { error?: string; accept_text?: string };
    return b.error === "accept_required" ? (b.accept_text ?? "") : "";
  } catch {
    return "";
  }
}

export function CloudSection({
  subjects,
  version,
  onOpen,
  onChanged,
}: {
  subjects: Subject[];
  version: number;
  onOpen: (id: string) => void;
  onChanged: () => void;
}) {
  const state = useApi<CloudState>(CLOUD_PATH);
  const list = useFindingsList({ ...EMPTY_FINDINGS_FILTERS, status: "open", subjectKind: "cloud" });
  const reloadList = list.read.reload;
  useEffect(() => {
    if (version > 0) reloadList();
  }, [version, reloadList]);
  const cloudSubjects = useMemo(() => subjects.filter((s) => s.kind === "cloud"), [subjects]);
  const asProjects = useMemo<SecurityProject[]>(
    () =>
      cloudSubjects.map((s) => ({
        project_root_hash: s.root_hash,
        name: s.label,
        active: true,
        state: "absent",
        reason: "",
        blocking: 0,
        open: s.open,
        counts: [],
        runs: [],
        subject_kind: s.kind,
      })),
    [cloudSubjects],
  );
  const changed = () => {
    state.reload();
    reloadList();
    onChanged();
  };
  return (
    <>
      <CloudCard state={state} subjects={cloudSubjects} onChanged={changed} />
      {(cloudSubjects.length > 0 || (state.data?.accounts.length ?? 0) > 0) && (
        <Card title="Cloud findings">
          <FindingsCard
            findings={list.read}
            projects={asProjects}
            onOpen={onOpen}
            page={list.page}
            sorting={list.sorting}
            onPage={list.setPage}
            onSorting={list.setSorting}
            projectHeader="Account"
            emptyHint="No open finding on a scanned cloud account. An account that was never scanned, and a check that returned nothing, are not shown as clean."
            loadingLabel="Loading cloud findings"
          />
        </Card>
      )}
    </>
  );
}

function CloudCard({
  state,
  subjects,
  onChanged,
}: {
  state: ReturnType<typeof useApi<CloudState>>;
  subjects: Subject[];
  onChanged: () => void;
}) {
  const [provider, setProvider] = useState("aws");
  const [account, setAccount] = useState("");
  const [profile, setProfile] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [label, setLabel] = useState("");
  const [acceptText, setAcceptText] = useState("");
  const [busy, setBusy] = useState<string>("");
  const [result, setResult] = useState<CloudScanResult | null>(null);
  const [error, setError] = useState("");
  const [importFor, setImportFor] = useState("");
  const [importPath, setImportPath] = useState("");
  const [services, setServices] = useState("");
  const [lastScan, setLastScan] = useState<CloudAccount | null>(null);
  const [installOpen, setInstallOpen] = useState(false);
  const st = state.data;
  const run = async (what: string, fn: () => Promise<void>) => {
    setBusy(what);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(apiReason(e));
    } finally {
      setBusy("");
    }
  };
  const register = (accept: boolean) =>
    run("register", async () => {
      const body = { provider, account: account.trim(), profile: profile.trim() || undefined, endpoint: endpoint.trim() || undefined, label: label.trim() || undefined, accept: accept ? account.trim() : undefined };
      try {
        await post<CloudAccount>(CLOUD_REGISTER_PATH, body);
      } catch (e) {
        const text = acceptTextOf(e);
        if (text) {
          setAcceptText(text);
          return;
        }
        throw e;
      }
      setAcceptText("");
      setAccount("");
      setProfile("");
      setEndpoint("");
      setLabel("");
      onChanged();
    });
  const scan = (a: CloudAccount) =>
    run(`scan:${a.subject_id}`, async () => {
      setResult(null);
      setLastScan(a);
      const only = services
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter(Boolean);
      setResult(await post<CloudScanResult>(CLOUD_SCAN_PATH, { subject_id: a.subject_id, services: only.length > 0 ? only : undefined }));
      onChanged();
    });
  const doImport = () =>
    run("import", async () => {
      setResult(null);
      setResult(await post<CloudScanResult>(CLOUD_IMPORT_PATH, { subject_id: importFor, path: importPath.trim() }));
      setImportPath("");
      onChanged();
    });
  const withdraw = (a: CloudAccount) =>
    run(`remove:${a.subject_id}`, async () => {
      await post(CLOUD_REMOVE_PATH, { subject_id: a.subject_id });
      onChanged();
    });
  if (state.denied || (state.error && !st)) {
    return (
      <Card title={CLOUD_TITLE} id="infra-cloud-card">
        <p className="text-[12.5px] text-fg-2">Cloud checks are not in this build or are not available here. No cloud account has been checked.</p>
      </Card>
    );
  }
  if (!st) {
    return (
      <Card title={CLOUD_TITLE} id="infra-cloud-card">
        <p className="text-[12.5px] text-fg-3">Loading</p>
      </Card>
    );
  }
  const ready = st.selected;
  const info = st.providers.find((p) => p.id === provider);
  const registered = st.accounts.filter((a) => a.accepted_at);
  const openOf = (a: CloudAccount) => subjects.find((s) => s.root_hash === a.root_hash);
  const canRegister = ready && !busy && account.trim() !== "" && (!info?.needs_profile || profile.trim() !== "");
  const engineOf = (id: string) => st.providers.find((p) => p.id === id)?.engine ?? "prowler";
  const providerName = (id: string) => st.providers.find((p) => p.id === id)?.name ?? id;
  const signInFixes = (st.fixes ?? []).filter((f) => SIGN_IN_CODES.has(f.code) && (f.provider ?? "") === provider);
  return (
    <Card title={CLOUD_TITLE} id="infra-cloud-card">
      <div className="space-y-3 text-[12.5px]">
        <p className="text-fg-2">
          Checks the settings of your own AWS, Azure, Google Cloud and Oracle Cloud accounts with Prowler, signed in with your own login
          and a basic read-only role. Observer passes Prowler only a profile name or an account id, never reads a cloud key, and never asks
          Prowler to fix, upload or test anything. Hetzner Cloud, Scaleway and OVHcloud are read by Observer&apos;s own read-only checks
          through the provider&apos;s API, with the read-only key from your own command line config, read at each check and never kept.
          A check that returned nothing reads not checked.
        </p>
        {st.beta && (
          <p className="text-fg-3" data-testid="infra-cloud-beta">
            {st.beta}
          </p>
        )}
        {!ready && (
          <div data-testid="infra-cloud-not-selected">
            <ReasonFixes fixes={st.fixes} handlers={{ changed: onChanged }} />
          </div>
        )}
        {ready && prowlerLine(st) && <p className={st.prowler_tested ? "text-fg-2" : "text-warn"}>{prowlerLine(st)}</p>}
        {ready && (
          <ReasonFixes
            fixes={(st.fixes ?? []).filter((f) => !SIGN_IN_CODES.has(f.code))}
            handlers={{ install: () => setInstallOpen(true), changed: onChanged, recheck: () => state.reload() }}
            testid="infra-cloud-fixes"
          />
        )}
        {ready && installOpen && (
          <ProwlerInstall onDone={() => { setInstallOpen(false); state.reload(); }} onCancel={() => setInstallOpen(false)} />
        )}
        {ready && (
          <div className="flex flex-wrap items-end gap-2">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">Cloud</span>
              <Select aria-label="Cloud" value={provider} onChange={(e) => { setProvider(e.target.value); setAcceptText(""); }}>
                {st.providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">{info ? `${info.account_word[0].toUpperCase()}${info.account_word.slice(1)} id` : "Account id"}</span>
              <Input aria-label="Account id" value={account} onChange={(e) => { setAccount(e.target.value); setAcceptText(""); }} placeholder={ACCOUNT_PLACEHOLDER[provider] ?? "account id"} />
            </label>
            {(info?.needs_profile || info?.profile_optional) && (
              <label className="flex flex-col gap-1">
                <span className="text-[11px] text-fg-3">
                  Name of the {info.profile_word ?? "profile"}
                  {info.profile_optional ? " (optional: the active one when empty)" : ""}
                </span>
                <Input aria-label="Profile" value={profile} onChange={(e) => setProfile(e.target.value)} placeholder={info.profile_optional ? "" : provider === "oraclecloud" ? "DEFAULT" : "security-audit"} />
              </label>
            )}
            {info?.stand_in && (
              <label className="flex flex-col gap-1">
                <span className="text-[11px] text-fg-3">Endpoint on this machine (optional)</span>
                <Input aria-label="Local endpoint" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="http://127.0.0.1:4566" />
              </label>
            )}
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">Name (optional)</span>
              <Input aria-label="Account name" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Production" />
            </label>
            <Button variant="secondary" disabled={!canRegister} loading={busy === "register" && !acceptText} onClick={() => void register(false)} data-testid="infra-cloud-register">
              Register
            </Button>
          </div>
        )}
        {ready && info && (
          <p className="text-fg-3">
            {info.engine === "observer" ? "Observer's own checks sign in with" : "Prowler signs in with"} {info.login}. Give it {info.roles}; a check the key or
            role cannot read reads not checked.
          </p>
        )}
        {ready && info && signInFixes.length > 0 && (
          <details className="rounded border border-line-1 p-2" data-testid="infra-cloud-sign-in" open={info.engine === "observer"}>
            <summary className="cursor-pointer text-fg-1">Sign in to {info.name} on this machine</summary>
            <ol className="mt-2 list-decimal space-y-2 pl-5">
              {signInFixes.map((f) => (
                <li key={f.code}>
                  <ReasonFix fix={f} />
                </li>
              ))}
            </ol>
          </details>
        )}
        {acceptText && (
          <div className="space-y-2 rounded border border-line-1 bg-surface-2 p-3" data-testid="infra-cloud-accept">
            <p className="text-fg-1">{acceptText}</p>
            {st.beta && <p className="text-fg-3">{st.beta}</p>}
            <div className="flex gap-2">
              <Button variant="primary" loading={busy === "register"} disabled={!!busy} onClick={() => void register(true)} data-testid="infra-cloud-accept-button">
                Accept and register {account.trim()}
              </Button>
              <Button variant="secondary" disabled={!!busy} onClick={() => setAcceptText("")}>
                Cancel
              </Button>
            </div>
          </div>
        )}
        {error && (
          <p className="text-danger" role="alert">
            {error}
          </p>
        )}
        {result && (
          <div className="space-y-1" data-testid="infra-cloud-result">
            <p className="text-fg-1">{cloudResultLine(result)}</p>
            {(result.notes ?? []).map((n) => (
              <p key={n} className="text-fg-3">
                {n}
              </p>
            ))}
            {result.not_checked.length > 0 && (
              <details className="text-fg-3">
                <summary className="cursor-pointer">Not checked ({fmtInt(result.not_checked.length)})</summary>
                <p className="mt-1 font-mono text-[11.5px]">{result.not_checked.join(", ")}</p>
              </details>
            )}
            {result.prowler_error && <pre className="overflow-x-auto rounded border border-line-1 bg-surface-2 p-2 font-mono text-[11.5px] text-fg-2">{result.prowler_error}</pre>}
            {result.fix && (
              <ReasonFix
                fix={result.fix}
                testid="infra-cloud-result-fix"
                handlers={{
                  busy: !!busy,
                  install: () => setInstallOpen(true),
                  retry: () => {
                    if (lastScan) void scan(lastScan);
                  },
                }}
              />
            )}
          </div>
        )}
        {st.accounts.length > 0 && (
          <table className="w-full text-[12.5px]">
            <thead>
              <tr className="text-left text-[11px] text-fg-3">
                <th className="py-1 pr-2 font-normal">Account</th>
                <th className="py-1 pr-2 font-normal">Signs in with</th>
                <th className="py-1 pr-2 font-normal">Last scan</th>
                <th className="py-1 pr-2 font-normal">Open</th>
                <th className="py-1 font-normal" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line-1">
              {st.accounts.map((a) => {
                const sub = openOf(a);
                const last = sub?.runs[0];
                const isReg = !!a.accepted_at;
                return (
                  <tr key={a.subject_id} data-testid="infra-cloud-row">
                    <td className="py-1.5 pr-2 text-fg-1">
                      {a.label}
                      <div className="font-mono text-[11px] text-fg-3">{a.subject_id}</div>
                    </td>
                    <td className="py-1.5 pr-2 text-fg-2">
                      {a.profile
                        ? `the ${st.providers.find((p) => p.id === a.provider)?.profile_word ?? "profile"} "${a.profile}"`
                        : a.provider === "azure"
                          ? "az login"
                          : a.provider === "gcp"
                            ? "gcloud login"
                            : `the active ${st.providers.find((p) => p.id === a.provider)?.profile_word ?? "profile"}`}
                      {a.endpoint ? ` at ${a.endpoint}` : ""}
                    </td>
                    <td className="py-1.5 pr-2 text-fg-2">
                      {a.last_run_at ? fmtRelative(a.last_run_at) : "never"}
                      {!isReg && (
                        <span className="ml-2">
                          <Pill variant="neutral">withdrawn</Pill>
                        </span>
                      )}
                      {last && ((last.outcome !== "clean" && last.outcome !== "findings") || !!last.reason) && (
                        <span className="ml-2">
                          <Pill variant="warn">not checked in full</Pill>
                        </span>
                      )}
                    </td>
                    <td className="py-1.5 pr-2 font-mono text-fg-2">{fmtInt(sub?.open ?? 0)}</td>
                    <td className="space-x-1 py-1.5 text-right whitespace-nowrap">
                      <Button size="sm" variant="primary" disabled={!ready || !isReg || !!busy || (engineOf(a.provider) === "prowler" && !st.prowler_found)} title={engineOf(a.provider) === "observer" ? `Observer's own read-only checks of ${providerName(a.provider)}` : undefined} loading={busy === `scan:${a.subject_id}`} onClick={() => void scan(a)} data-testid="infra-cloud-scan">
                        {busy === `scan:${a.subject_id}` ? "Scanning" : "Scan"}
                      </Button>
                      {engineOf(a.provider) === "prowler" && (
                        <Button size="sm" variant="secondary" disabled={!ready || !isReg || !!busy} onClick={() => setImportFor(importFor === a.subject_id ? "" : a.subject_id)}>
                          Import results
                        </Button>
                      )}
                      {isReg && (
                        <Button size="sm" variant="secondary" disabled={!ready || !!busy} onClick={() => void withdraw(a)}>
                          Withdraw
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {st.accounts.some((a) => a.accepted_at && engineOf(a.provider) === "prowler") && (
          <label className="flex max-w-md flex-col gap-1">
            <span className="text-[11px] text-fg-3">Scan only these Prowler services (optional, for example s3, iam). Empty scans every service, which can take many minutes.</span>
            <Input aria-label="Services" value={services} onChange={(e) => setServices(e.target.value)} placeholder="s3" disabled={!!busy} />
          </label>
        )}
        {importFor && (
          <div className="flex flex-wrap items-end gap-2" data-testid="infra-cloud-import">
            <label className="flex flex-col gap-1">
              <span className="text-[11px] text-fg-3">Prowler OCSF results file on this machine, for {importFor}</span>
              <Input aria-label="Results file" value={importPath} onChange={(e) => setImportPath(e.target.value)} placeholder="/home/me/prowler-results" />
            </label>
            <Button variant="primary" disabled={!importPath.trim() || !!busy} loading={busy === "import"} onClick={() => void doImport()} data-testid="infra-cloud-import-button">
              Import
            </Button>
          </div>
        )}
        {ready && registered.length === 0 && st.accounts.length === 0 && <p className="text-fg-3">No cloud account is registered, so no cloud account has been checked.</p>}
      </div>
    </Card>
  );
}

/** ProwlerInstall is Observer's own Prowler install: what it downloads, from
 *  where and how much space it takes, the person's accept, then the steps
 *  and the end of their output until it is done. Never an agent's: the
 *  route is local, behind the confirm token, and guard rule R-165 refuses
 *  it. */
function ProwlerInstall({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const [st, setSt] = useState<ProwlerInstallState | null>(null);
  const [error, setError] = useState("");
  const [starting, setStarting] = useState(false);
  const read = useCallback(async () => {
    try {
      setSt(await fetchJSON<ProwlerInstallState>(CLOUD_PROWLER_PATH));
    } catch (e) {
      setError(apiReason(e));
    }
  }, []);
  useEffect(() => {
    void read();
  }, [read]);
  const running = st?.state === "running";
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => void read(), 2000);
    return () => clearInterval(t);
  }, [running, read]);
  useEffect(() => {
    if (st?.state === "done" && st.installed) onDone();
  }, [st?.state, st?.installed, onDone]);
  const start = async () => {
    setStarting(true);
    setError("");
    try {
      setSt(await post<ProwlerInstallState>(CLOUD_PROWLER_INSTALL_PATH, { accept: true }));
    } catch (e) {
      setError(apiReason(e));
    } finally {
      setStarting(false);
    }
  };
  if (!st) {
    return <p className="text-fg-3">{error || "Reading the install"}</p>;
  }
  return (
    <div className="space-y-2 rounded border border-line-1 bg-surface-2 p-3" data-testid="infra-cloud-prowler-install">
      <p className="text-fg-1">{st.accept_text}</p>
      <p className="text-fg-3">Python: {st.python}</p>
      {running && (
        <div role="status" className="space-y-1">
          <p className="text-fg-1">{st.step}…</p>
          {(st.log ?? []).length > 0 && (
            <pre className="max-h-40 overflow-auto rounded border border-line-1 bg-surface-1 p-2 font-mono text-[11px] text-fg-3">{(st.log ?? []).join("\n")}</pre>
          )}
        </div>
      )}
      {st.state === "failed" && (
        <p className="text-danger" role="alert">
          The install did not finish: {st.error}
        </p>
      )}
      {error && (
        <p className="text-danger" role="alert">
          {error}
        </p>
      )}
      {!running && (
        <div className="flex gap-2">
          <Button variant="primary" loading={starting} disabled={starting} onClick={() => void start()} data-testid="infra-cloud-prowler-accept">
            {st.state === "failed" ? "Accept and try again" : `Accept and install Prowler ${st.version}`}
          </Button>
          <Button variant="secondary" disabled={starting} onClick={onCancel}>
            Cancel
          </Button>
        </div>
      )}
    </div>
  );
}
