import { useEffect, useRef, useState, type ReactElement } from "react";
import { Button } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { securityPost } from "@/lib/codeSecurityExceptions";
import { IAC_INSTALL_ROUTE, iacErrorText, type IaCInstallResponse } from "@/lib/codeSecurityIac";
import { OPENGREP_ROUTE, type OpengrepResponse } from "@/lib/opengrepCard";
import { OSV_SCANNER_ROUTE, type OSVScannerResponse } from "@/lib/osvScannerInstall";
import {
  BOX_INSTALL_ROUTES,
  BOX_NUCLEI_ROUTE,
  boxCanInstall,
  boxInstallAllLabel,
  boxInstallBody,
  boxInstallName,
  nucleiOffer,
  opengrepOffer,
  osvOffer,
  trivyOffer,
  type BoxInstallId,
  type BoxInstallOffer,
  type BoxNucleiResponse,
} from "@/lib/secAssessBoxInstall";

// AssessBoxInstall is the box assessment dialog's guided installs: a step whose program is missing gets an Install button beside its
// reason, and "Install all missing" sits above the steps when more than one can be installed here. One consent panel (inline in the plan,
// so the plan's own dialog is never stacked under a second one) lists every program it installs with its pin, size and consent words;
// the accept posts each install to its own route (the Scanners tab's routes
// for Opengrep, Trivy and osv-scanner, the pinned download for nuclei), shows how each goes, and reads the plan again when they end. On a
// machine an organization manages, the route's own reason is shown instead of a button.

/** What the dialog shows while an accepted install runs. */
type Progress = Partial<Record<BoxInstallId, { state: "waiting" | "installing" | "done" | "failed"; words?: string }>>;

/** BoxInstalls is the state of the installs the chosen steps name, read from each install's own route while it is needed. */
export type BoxInstalls = {
  offers: BoxInstallOffer[];
  offerOf: (id: string | undefined) => BoxInstallOffer | undefined;
  /** Opens the consent panel for these programs. */
  ask: (ids: readonly BoxInstallId[]) => void;
  panel: ReactElement | null;
};

/** offerFrom reads one route's answer into its offer. */
function offerFrom(id: BoxInstallId, data: unknown): BoxInstallOffer {
  switch (id) {
    case "opengrep":
      return opengrepOffer(data as OpengrepResponse | null);
    case "trivy":
      return trivyOffer(data as IaCInstallResponse | null);
    case "nuclei":
      return nucleiOffer(data as BoxNucleiResponse | null);
    default:
      return osvOffer(data as OSVScannerResponse | null);
  }
}

/** readRoute reads one install's route afresh: its offer now and the confirm token. */
async function readRoute(id: BoxInstallId): Promise<{ offer: BoxInstallOffer; token: string }> {
  const res = await fetch(BOX_INSTALL_ROUTES[id]);
  const text = await res.text();
  if (!res.ok) throw new Error(iacErrorText(text, res.status));
  const data = JSON.parse(text) as { confirm_token?: string };
  return { offer: offerFrom(id, data), token: data.confirm_token ?? "" };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** waitForJob waits for a background install (Opengrep, osv-scanner, nuclei) to end, and says how it ended. */
async function waitForJob(id: BoxInstallId): Promise<void> {
  const deadline = Date.now() + 20 * 60_000;
  for (;;) {
    await sleep(2000);
    const { offer } = await readRoute(id);
    if (offer.state === "running") {
      if (Date.now() > deadline) throw new Error(`${boxInstallName(id)} is still installing. Its state shows here when it ends.`);
      continue;
    }
    if (offer.state === "done") return;
    throw new Error(offer.error || offer.line);
  }
}

/** useBoxInstalls reads the routes of the installs `needed` names and owns the consent dialog; onChanged reads the plan again. */
export function useBoxInstalls(needed: readonly BoxInstallId[], onChanged: () => void): BoxInstalls {
  const [asked, setAsked] = useState<BoxInstallId[]>([]);
  const [seen, setSeen] = useState<BoxInstallOffer[]>([]);
  const [progress, setProgress] = useState<Progress>({});
  const [busy, setBusy] = useState(false);
  const poll = busy ? 0 : 5000;
  const og = useApi<OpengrepResponse>(needed.includes("opengrep") ? OPENGREP_ROUTE : null, undefined, [], { refreshMs: poll });
  const iac = useApi<IaCInstallResponse>(needed.includes("trivy") ? IAC_INSTALL_ROUTE : null, undefined, [], { refreshMs: poll });
  const nuc = useApi<BoxNucleiResponse>(needed.includes("nuclei") ? BOX_NUCLEI_ROUTE : null, undefined, [], { refreshMs: poll });
  const osv = useApi<OSVScannerResponse>(needed.includes("osv-scanner") ? OSV_SCANNER_ROUTE : null, undefined, [], { refreshMs: poll });
  const data: Record<BoxInstallId, unknown> = { opengrep: og.data, trivy: iac.data, nuclei: nuc.data, "osv-scanner": osv.data };
  const offers = needed.map((id) => offerFrom(id, data[id]));

  // An install that ended outside the dialog (the Scanners tab, the command line) reads the plan again too.
  const wasRunning = useRef(new Set<string>());
  const runningNow = offers.filter((o) => o.state === "running").map((o) => o.id).join(",");
  useEffect(() => {
    const now = new Set(runningNow ? runningNow.split(",") : []);
    const ended = [...wasRunning.current].some((id) => !now.has(id));
    wasRunning.current = now;
    if (ended) onChanged();
  }, [runningNow]); // eslint-disable-line react-hooks/exhaustive-deps

  function ask(ids: readonly BoxInstallId[]) {
    const list = offers.filter((o) => ids.includes(o.id) && boxCanInstall(o));
    if (list.length === 0) return;
    setSeen(list);
    setAsked(list.map((o) => o.id));
    setProgress({});
  }

  async function accept() {
    setBusy(true);
    setProgress(Object.fromEntries(seen.map((o) => [o.id, { state: "waiting" }])) as Progress);
    for (const o of seen) {
      const id = o.id;
      setProgress((p) => ({ ...p, [id]: { state: "installing" } }));
      try {
        const { offer, token } = await readRoute(id);
        if (offer.state === "done") {
          setProgress((p) => ({ ...p, [id]: { state: "done" } }));
          continue;
        }
        if (offer.pin !== o.pin) throw new Error(`The ${boxInstallName(id)} pin changed since you read it. Close this and accept the new pin.`);
        const body = boxInstallBody(offer);
        if (!body) throw new Error(offer.line);
        await securityPost(BOX_INSTALL_ROUTES[id], token, body);
        // Trivy's install ends with its answer; Opengrep's, osv-scanner's and nuclei's run in the background.
        if (id !== "trivy") await waitForJob(id);
        setProgress((p) => ({ ...p, [id]: { state: "done" } }));
      } catch (e: unknown) {
        setProgress((p) => ({ ...p, [id]: { state: "failed", words: e instanceof Error ? e.message : String(e) } }));
      }
    }
    setBusy(false);
    og.reload();
    iac.reload();
    nuc.reload();
    osv.reload();
    onChanged();
  }

  const finished = !busy && Object.keys(progress).length > 0;
  const panelRef = useRef<HTMLElement>(null);
  const open = asked.length > 0;
  useEffect(() => {
    if (open) panelRef.current?.focus({ preventScroll: false });
  }, [open]);
  const title = seen.length === 1 ? `Install ${boxInstallName(seen[0].id)}?` : "Install the missing programs?";
  const panel = !open ? null : (
    <section ref={panelRef} tabIndex={-1} aria-label={title} className="space-y-2 rounded-2 border border-line-2 bg-bg-2 px-3 py-2.5 outline-none" data-testid="assess-box-install-panel">
      <p className="m-0 font-medium text-fg-1">{title}</p>
      <p className="m-0 text-fg-3">Each is a pinned release, checked against its sha256 before it is used.</p>
      <ul className="m-0 list-none space-y-2.5 p-0" data-testid="assess-box-install-list">
        {seen.map((o) => {
          const p = progress[o.id];
          return (
            <li key={o.id} className="space-y-0.5" data-testid={`assess-box-install-item-${o.id}`}>
              <p className="m-0 text-fg-1">{o.line}</p>
              {o.consent && <p className="m-0 text-fg-3">{o.consent}</p>}
              {o.pin && <p className="m-0 break-all text-fg-3">{`sha256 ${o.pin}`}</p>}
              {p && (
                <p
                  role={p.state === "failed" ? "alert" : undefined}
                  className={`m-0 ${p.state === "failed" ? "text-danger" : p.state === "done" ? "text-success" : "text-fg-2"}`}
                  data-testid={`assess-box-install-progress-${o.id}`}
                >
                  {p.state === "waiting" ? "Waiting" : p.state === "installing" ? "Downloading and checking" : p.state === "done" ? "Installed" : `Not installed: ${p.words ?? ""}`}
                </p>
              )}
            </li>
          );
        })}
      </ul>
      <p className="m-0 text-[11.5px] text-fg-3">The same installs are on the Scanners tab and the command line. An agent cannot accept them for you.</p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button size="sm" variant="ghost" onClick={() => setAsked([])} disabled={busy} data-testid="assess-box-install-close">
          {finished ? "Close" : "Cancel"}
        </Button>
        {!finished && (
          <Button size="sm" variant="primary" onClick={() => void accept()} disabled={busy} loading={busy} data-testid="assess-box-install-accept">
            {seen.length === 1 ? "Accept and install" : `Accept and install all ${seen.length}`}
          </Button>
        )}
      </div>
    </section>
  );

  return { offers, offerOf: (id) => offers.find((o) => o.id === id), ask, panel };
}

/** BoxInstallAll is "Install all missing" above the steps (nothing when fewer than two programs can be installed here). */
export function BoxInstallAll({ installs }: { installs: BoxInstalls }) {
  const label = boxInstallAllLabel(installs.offers);
  if (!label) return null;
  return (
    <Button size="sm" variant="secondary" onClick={() => installs.ask(installs.offers.map((o) => o.id))} data-testid="assess-box-install-all">
      {label}
    </Button>
  );
}

/** BoxStepInstall is one step's install, beside its reason: a button, the install going, or the reason no button can work here. */
export function BoxStepInstall({ installs, id, stepId }: { installs: BoxInstalls; id: string | undefined; stepId: string }) {
  const o = installs.offerOf(id);
  if (!o) return null;
  if (boxCanInstall(o)) {
    return (
      <span className="mt-1 flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" onClick={() => installs.ask([o.id])} data-testid={`assess-box-step-install-${stepId}`}>
          {o.state === "mirror" ? `Install ${boxInstallName(o.id)} from your organization's mirror` : `Install ${boxInstallName(o.id)}`}
        </Button>
        <span className="text-fg-3">{o.line}</span>
        {o.error && <span className="block w-full text-danger">{`The last install failed: ${o.error}`}</span>}
      </span>
    );
  }
  if (o.state === "done") return null;
  return (
    <span className={`mt-1 block ${o.state === "running" ? "text-fg-2" : "text-fg-3"}`} data-testid={`assess-box-step-install-note-${stepId}`}>
      {o.line}
    </span>
  );
}
