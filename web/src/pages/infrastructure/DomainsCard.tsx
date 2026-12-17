import { useEffect, useMemo, useRef, useState } from "react";
import { Button, Card, Input, Pill, Select } from "@/components/primitives";
import { ReasonFixes } from "@/components/security/ReasonFix";
import { useApi } from "@/lib/useApi";
import { fetchJSON, localConfirmHeaders, apiReason } from "@/lib/api";
import { fmtInt, fmtRelative } from "@/lib/format";
import { EMPTY_FINDINGS_FILTERS } from "@/lib/codeSecurityApi";
import type { SecurityProject } from "@/lib/codeSecurity";
import { SUBJECTS_PATH, type SubjectsResponse } from "@/lib/infrastructureSecurity";
import {
  SURFACE_ACTION_PATH,
  SURFACE_PATH,
  hostStateWords,
  recordedLine,
  type SurfaceAction,
  type SurfaceActionResult,
  type SurfaceDomain,
  type SurfaceState,
} from "@/lib/securitySurface";
import { FindingsCard } from "../codesecurity/FindingsCard";
import { useFindingsList } from "../codesecurity/useFindingsList";

// DomainsSection is the Infrastructure security page's Domains card and its
// findings (component security.surface, security gap closure lane C3). A
// domain is checked only after the person proves they own it, only on the
// hosts they tick, and only when they press Run: an agent cannot start a
// run (guard rule R-165). A host that was not checked never reads as clean.
//
// Working surface: calm register, zero delight elements.

export function DomainsSection({ onOpenFinding }: { onOpenFinding: (id: string) => void }) {
  const subjects = useApi<SubjectsResponse>(SUBJECTS_PATH, { page: "infrastructure" });
  const list = useFindingsList({ ...EMPTY_FINDINGS_FILTERS, status: "open", subjectKind: "domain" });
  const rows = useMemo(() => (subjects.data?.subjects ?? []).filter((s) => s.kind === "domain"), [subjects.data]);
  const asProjects = useMemo<SecurityProject[]>(
    () =>
      rows.map((d) => ({
        project_root_hash: d.root_hash,
        name: d.label,
        active: true,
        state: "absent",
        reason: "",
        blocking: 0,
        open: d.open,
        counts: [],
        runs: [],
        subject_kind: d.kind,
      })),
    [rows],
  );
  const reload = () => {
    subjects.reload();
    list.read.reload();
  };
  return (
    <>
      <DomainsCard onChanged={reload} />
      {rows.length > 0 && (
        <Card title="Domain findings">
          <FindingsCard
            findings={list.read}
            projects={asProjects}
            onOpen={onOpenFinding}
            page={list.page}
            sorting={list.sorting}
            onPage={list.setPage}
            onSorting={list.setSorting}
            projectHeader="Domain"
            emptyHint="No open finding on a checked domain. A host that was never checked is not shown as clean: run it above."
            loadingLabel="Loading domain findings"
          />
        </Card>
      )}
    </>
  );
}

// DOMAINS_TITLE carries the beta mark: the check is built but not yet proven
// against a public domain (secsurface.BetaNote says what it was tested on).
const DOMAINS_TITLE = (
  <span className="inline-flex items-center gap-2" data-testid="infra-domains-title">
    Domains <Pill variant="warn">beta</Pill>
  </span>
);

function DomainsCard({ onChanged }: { onChanged: () => void }) {
  const [polling, setPolling] = useState(false);
  const state = useApi<SurfaceState>(SURFACE_PATH, undefined, [], { refreshMs: polling ? 2000 : 0 });
  const [name, setName] = useState("");
  const [method, setMethod] = useState<"dns" | "file">("dns");
  const [accept, setAccept] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const st = state.data;
  const running = st?.running;
  const installing = Boolean(st?.templates_installing) || Boolean(st?.nuclei_installing);
  const [nucleiOpen, setNucleiOpen] = useState(false);
  const [limitsOpen, setLimitsOpen] = useState(false);
  // Poll while a run goes, and read the findings again when it ends.
  const wasRunning = useRef(false);
  const isRunning = Boolean(running);
  useEffect(() => {
    setPolling(isRunning || installing);
    if (isRunning) wasRunning.current = true;
    else if (wasRunning.current) {
      wasRunning.current = false;
      onChanged();
    }
  }, [isRunning, installing, onChanged]);

  const act = async (a: SurfaceAction): Promise<boolean> => {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const res = await fetchJSON<SurfaceActionResult>(SURFACE_ACTION_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(a),
      });
      if (res.message) setMessage(res.message);
      state.reload();
      onChanged();
      return res.ok;
    } catch (e) {
      setError(apiReason(e));
      return false;
    } finally {
      setBusy(false);
    }
  };

  if (state.denied || (state.error && !st)) {
    return (
      <Card title={DOMAINS_TITLE} id="infra-domain-card">
        <p className="text-[12.5px] text-fg-2">The Domains check is not in this build or is not available here. No domain has been checked.</p>
      </Card>
    );
  }
  if (!st) {
    return (
      <Card title={DOMAINS_TITLE} id="infra-domain-card">
        <p className="text-[12.5px] text-fg-3">Loading</p>
      </Card>
    );
  }
  return (
    <Card title={DOMAINS_TITLE} id="infra-domain-card">
      <div className="space-y-3 text-[12.5px]" data-testid="infra-domains">
        <p className="text-fg-2">
          Checks the web hosts of a domain you own from this machine: about 10 web ports, the certificate, and exposed files and
          panels. Only after you prove you own the domain, only the hosts you tick, and only when you press Run. At most{" "}
          {st.rate_per_second} requests a second and {fmtInt(st.per_host)} per host.{" "}
          {st.selected && (
            <>
              <button type="button" className="text-accent underline" onClick={() => setLimitsOpen(!limitsOpen)} data-testid="infra-domains-limits-edit">
                Change the limits
              </button>
              .{" "}
            </>
          )}
          Your hosts will see and log the requests.
        </p>
        {st.beta && (
          <p className="text-fg-3" data-testid="infra-domains-beta">
            {st.beta}
          </p>
        )}
        {st.selected && limitsOpen && <LimitsEditor st={st} busy={busy} act={act} onSaved={() => setLimitsOpen(false)} />}
        {!st.selected && (
          <div data-testid="infra-domains-not-selected">
            <ReasonFixes fixes={st.fixes} handlers={{ changed: () => { state.reload(); onChanged(); } }} />
          </div>
        )}
        {st.selected && (
          <ReasonFixes
            fixes={st.fixes}
            testid="infra-domains-fixes"
            handlers={{
              busy: busy || installing,
              install: (f) => {
                if (f.kind === "install_nuclei") setNucleiOpen(true);
                else void act({ action: "install_templates" });
              },
            }}
          />
        )}
        {st.nuclei_installing && <p className="text-fg-1" role="status">Downloading nuclei; it is installed only if it is the pinned release.</p>}
        {st.templates_installing && <p className="text-fg-1" role="status">Downloading the pinned nuclei templates.</p>}
        {nucleiOpen && st.nuclei_accept_text && !st.nuclei_installing && (
          <div className="space-y-2 rounded border border-line-1 bg-surface-2 p-3" data-testid="infra-domains-nuclei-accept">
            <p className="text-fg-1">{st.nuclei_accept_text}</p>
            <div className="flex gap-2">
              <Button
                variant="primary"
                disabled={busy}
                onClick={() => void act({ action: "install_nuclei", accept: true }).then((ok) => ok && setNucleiOpen(false))}
                data-testid="infra-domains-nuclei-install"
              >
                Accept and install nuclei
              </Button>
              <Button variant="secondary" disabled={busy} onClick={() => setNucleiOpen(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
        {st.error && (
          <p className="text-danger" role="alert">
            {st.error}
          </p>
        )}
        {running && (
          <div className="flex flex-wrap items-center gap-2 rounded border border-line-1 bg-surface-2 p-2" data-testid="infra-domains-running">
            <span className="text-fg-1">
              Checking {running.domain}: {running.hosts_done} of {running.hosts} hosts done
              {running.stopping ? ", stopping" : ""}.
            </span>
            <Button size="sm" variant="danger-outline" disabled={busy || running.stopping} onClick={() => void act({ action: "stop" })} data-testid="infra-domains-stop">
              Stop
            </Button>
          </div>
        )}
        {st.selected && (
          <>
            <div className="flex flex-wrap items-end gap-2">
              <label className="flex flex-col gap-1">
                <span className="text-[11px] text-fg-3">Domain</span>
                <Input aria-label="Domain" value={name} onChange={(e) => setName(e.target.value)} placeholder="example.com" />
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-[11px] text-fg-3">Prove it with</span>
                <Select aria-label="Proof" value={method} onChange={(e) => setMethod(e.target.value as "dns" | "file")}>
                  <option value="dns">A DNS TXT record (covers every name under it)</option>
                  <option value="file">A file on the site (covers that name only)</option>
                </Select>
              </label>
              <Button
                variant="primary"
                disabled={busy || !accept || name.trim() === ""}
                onClick={() =>
                  void act({ action: "add_domain", domain: name.trim(), method, accept: true }).then((ok) => {
                    if (ok) {
                      setName("");
                      setAccept(false);
                    }
                  })
                }
                data-testid="infra-domains-add"
              >
                Add domain
              </Button>
            </div>
            <label className="flex items-start gap-2 text-fg-2">
              <input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} className="mt-0.5" data-testid="infra-domains-accept" />
              <span>
                I accept: {st.accept_text}
                {st.beta ? ` ${st.beta}` : ""}
              </span>
            </label>
          </>
        )}
        {st.selected && <SurfaceSettings st={st} busy={busy} act={act} />}
        {error && (
          <p className="text-danger" role="alert">
            {error}
          </p>
        )}
        {message && <p className="text-fg-1">{message}</p>}
        {st.domains.map((d) => (
          <DomainBlock key={d.name} d={d} st={st} busy={busy || Boolean(running)} act={act} />
        ))}
      </div>
    </Card>
  );
}

function DomainBlock({
  d,
  st,
  busy,
  act,
}: {
  d: SurfaceDomain;
  st: SurfaceState;
  busy: boolean;
  act: (a: SurfaceAction) => Promise<boolean>;
}) {
  const [host, setHost] = useState("");
  const [exposure, setExposure] = useState(false);
  const [attack, setAttack] = useState(false);
  const ticks = [...(exposure ? ["exposure"] : []), ...(attack ? ["attack"] : [])];
  return (
    <div className="space-y-2 rounded border border-line-1 p-3" data-testid="infra-domain">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-fg-1">{d.name}</span>
        {d.last_run ? (
          d.proven ? (
            <Pill variant="success">proven</Pill>
          ) : (
            <Pill variant="warn">not proven</Pill>
          )
        ) : (
          <Pill variant="neutral">never checked</Pill>
        )}
        <span className="ml-auto flex gap-2">
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void act({ action: "prove", domain: d.name })}>
            Check proof
          </Button>
          <Button size="sm" variant="primary" disabled={busy} onClick={() => void act({ action: "run", domain: d.name, ticks })} data-testid="infra-domain-run">
            Run
          </Button>
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act({ action: "remove_domain", domain: d.name })}>
            Remove
          </Button>
        </span>
      </div>
      <p className="text-fg-2">
        {d.method === "dns" ? (
          <>
            Prove it: publish a TXT record named <code className="font-mono">{d.proof_name}</code> with the value{" "}
            <code className="font-mono">{d.proof_value}</code>. Every run checks it again first; without it nothing is sent to any
            host.
          </>
        ) : (
          <>
            Prove it: serve a file at <code className="font-mono">{d.proof_name}</code> whose first line is{" "}
            <code className="font-mono">{d.proof_value}</code>. This covers {d.name} only. Every run checks it again first;
            without it nothing else is sent.
          </>
        )}
      </p>
      {d.proof_detail && <p className="text-fg-3">Last proof check: {d.proof_detail}.</p>}
      <div className="flex flex-wrap gap-4 text-fg-2">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={exposure} disabled={!st.nuclei_available} onChange={(e) => setExposure(e.target.checked)} />
          <span>Also run nuclei's exposure, panel and version templates</span>
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={attack} disabled={!st.nuclei_available} onChange={(e) => setAttack(e.target.checked)} />
          <span>Also run nuclei templates that send a working attack (never intrusive, denial-of-service, brute-force or fuzzing ones)</span>
        </label>
      </div>
      <table className="w-full text-[12.5px]">
        <thead>
          <tr className="text-left text-[11px] text-fg-3">
            <th className="py-1 pr-2 font-normal">Check</th>
            <th className="py-1 pr-2 font-normal">Host</th>
            <th className="py-1 pr-2 font-normal">Last run</th>
            <th className="py-1 pr-2 font-normal">Ports</th>
            <th className="py-1 pr-2 font-normal">Requests</th>
            <th className="py-1 pr-2 font-normal">Findings</th>
            <th className="py-1 font-normal" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line-1">
          {d.hosts.map((h) => (
            <tr key={h.host} data-testid="infra-domain-host">
              <td className="py-1.5 pr-2">
                <input
                  type="checkbox"
                  aria-label={`Check ${h.host}`}
                  checked={h.ticked}
                  disabled={busy}
                  onChange={(e) => void act({ action: e.target.checked ? "tick" : "untick", domain: d.name, host: h.host })}
                />
              </td>
              <td className="py-1.5 pr-2 font-mono text-fg-1">{h.host}</td>
              <td className="py-1.5 pr-2 text-fg-2">
                {hostStateWords(h.state)}
                {h.address ? ` (${h.address})` : ""}
                {h.reason && h.state !== "checked" ? `: ${h.reason}` : ""}
              </td>
              <td className="py-1.5 pr-2 font-mono text-fg-2">
                {(h.ports ?? []).join(", ")}
                {(h.no_answer?.length ?? 0) > 0 && h.state !== "no_answer" ? (
                  <span className="block font-sans text-fg-3">
                    No answer on {h.no_answer?.join(", ")}; older findings there stay open.
                  </span>
                ) : null}
              </td>
              <td className="py-1.5 pr-2 font-mono text-fg-2">{h.requests ? fmtInt(h.requests) : ""}</td>
              <td className="py-1.5 pr-2 font-mono text-fg-2">{h.state ? fmtInt(h.findings ?? 0) : ""}</td>
              <td className="py-1.5 text-right">
                {h.host !== d.name && (
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act({ action: "remove_host", domain: d.name, host: h.host })}>
                    Remove
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex flex-wrap items-end gap-2">
        <Input aria-label={`Add a host under ${d.name}`} value={host} onChange={(e) => setHost(e.target.value)} placeholder={`www.${d.name}`} />
        <Button
          size="sm"
          variant="secondary"
          disabled={busy || host.trim() === ""}
          onClick={() => void act({ action: "add_host", domain: d.name, host: host.trim() }).then((ok) => ok && setHost(""))}
        >
          Add host
        </Button>
      </div>
      {(d.found ?? []).length > 0 && (
        <p className="text-fg-2">
          Seen in certificates, not checked until you add them:{" "}
          {(d.found ?? []).map((n) => (
            <Button key={n} size="sm" variant="ghost" disabled={busy} onClick={() => void act({ action: "add_host", domain: d.name, host: n })}>
              {n}
            </Button>
          ))}
        </p>
      )}
      {d.last_run && (
        <div className="space-y-1 text-fg-2" data-testid="infra-domain-last">
          <p>
            Last run {fmtRelative(d.last_run)}
            {d.ticks && d.ticks.length > 0 ? ` with nuclei (${d.ticks.join(", ")})` : ""}.
            {d.stopped ? " You stopped it before it finished." : ""}
          </p>
          {d.limit_stopped && (
            <p className="text-warn" data-testid="infra-domain-limit">
              A limit stopped the run ({st.rate_per_second} requests a second, {fmtInt(st.per_host)} per host). Raise it with Change
              the limits above to check further. Hosts it did not finish are not shown as clean.
            </p>
          )}
          {(d.recorded ?? []).map((r) => (
            <p key={r.driver}>{recordedLine(r)}</p>
          ))}
        </div>
      )}
    </div>
  );
}

// SurfaceSettings: the pinned nuclei templates and the person's own Cert
// Spotter key (kept in the system keychain; the page never shows it again).
function SurfaceSettings({ st, busy, act }: { st: SurfaceState; busy: boolean; act: (a: SurfaceAction) => Promise<boolean> }) {
  const [key, setKey] = useState("");
  return (
    <div className="space-y-2 rounded border border-line-1 p-3 text-fg-2">
      <div className="flex flex-wrap items-center gap-2">
        <span>
          nuclei templates:{" "}
          {st.templates_installing ? "downloading" : st.templates_installed ? "the pinned release is installed" : "not installed"}
        </span>
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <span>Your own Cert Spotter key: {st.certspotter ? "set" : "not set"}.</span>
        <Input
          type="password"
          autoComplete="off"
          aria-label="Cert Spotter key"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder="Cert Spotter key"
        />
        <Button
          size="sm"
          variant="secondary"
          disabled={busy || key.trim() === ""}
          onClick={() => void act({ action: "certspotter_set", key: key.trim() }).then(() => setKey(""))}
        >
          Save key
        </Button>
        {st.certspotter && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void act({ action: "certspotter_remove" })}>
            Remove key
          </Button>
        )}
      </div>
      <p className="text-fg-3">
        With a key, each run also lists the names certificate logs have seen under the domain, asked of api.certspotter.com
        with your key after the proof holds. They are listed, never checked until you add them.
      </p>
    </div>
  );
}

// LimitsEditor: the two limits of every run, written to [security.surface]
// in the person's config file (comments kept, the old file backed up). The
// next run uses them.
function LimitsEditor({
  st,
  busy,
  act,
  onSaved,
}: {
  st: SurfaceState;
  busy: boolean;
  act: (a: SurfaceAction) => Promise<boolean>;
  onSaved: () => void;
}) {
  const [rate, setRate] = useState(String(st.rate_per_second));
  const [perHost, setPerHost] = useState(String(st.per_host));
  const r = Number(rate);
  const p = Number(perHost);
  const valid = Number.isFinite(r) && r >= 0.1 && r <= 50 && Number.isInteger(p) && p >= 1 && p <= 100000;
  return (
    <div className="flex flex-wrap items-end gap-2 rounded border border-line-1 p-3" data-testid="infra-domains-limits">
      <label className="flex flex-col gap-1">
        <span className="text-[11px] text-fg-3">Requests a second to one host (0.1 to 50)</span>
        <Input aria-label="Requests a second" type="number" step="0.1" min="0.1" max="50" value={rate} onChange={(e) => setRate(e.target.value)} />
      </label>
      <label className="flex flex-col gap-1">
        <span className="text-[11px] text-fg-3">Requests per host in one run (1 to 100000)</span>
        <Input aria-label="Requests per host" type="number" min="1" max="100000" value={perHost} onChange={(e) => setPerHost(e.target.value)} />
      </label>
      <Button
        variant="primary"
        disabled={busy || !valid}
        onClick={() => void act({ action: "set_limits", rate_per_second: r, per_host: p }).then((ok) => ok && onSaved())}
        data-testid="infra-domains-limits-save"
      >
        Save limits
      </Button>
    </div>
  );
}
