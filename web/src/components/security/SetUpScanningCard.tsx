import { useEffect, useState } from "react";
import { Button, Card, Modal, Pill } from "@/components/primitives";
import { securityPost } from "@/lib/codeSecurityExceptions";
import { fixFor } from "@/lib/codeSecurityFixes";
import type { IaCInstallResponse } from "@/lib/codeSecurityIac";
import { KEPT_ONE, KEPT_SET, type DownloadProgress } from "@/lib/downloadProgress";
import type { OpengrepResponse } from "@/lib/opengrepCard";
import type { OSVScannerResponse } from "@/lib/osvScannerInstall";
import type { ScannerDBResponse } from "@/lib/scannerDB";
import {
  SETUP_ROUTES,
  SETUP_SECTION,
  setUpAnchorId,
  setUpCancelExtra,
  setUpItemFrom,
  setUpItems,
  setUpLine,
  setUpMissing,
  setUpOutcomeOf,
  setUpPinChanged,
  setUpPostFor,
  setUpRouteOf,
  setUpSizeWords,
  setUpTotalBytes,
  type SetUpItem,
  type SetUpItemId,
  type SetUpOutcome,
  type SetUpSources,
  type SetUpState,
} from "@/lib/setUpScanning";
import { useApi } from "@/lib/useApi";
import { FixActions } from "@/components/security/FixActions";
import { DownloadProgressLine, useDownloadWatch } from "@/components/security/DownloadProgress";
import { KicsSelfInstall } from "@/components/security/KicsSelfInstall";
import type { SecurityScanners } from "@/components/security/ScannersCard";

// SetUpScanningCard: the Scanners tab's "Set up scanning" step (lane S1b).
// One panel over everything this machine downloads to scan: the engines
// (Opengrep, Trivy, KICS where an organization's mirror carries it,
// osv-scanner) and the vulnerability databases (the OSV databases, the OS
// release databases, Trivy's database). One button opens one dialog that
// lists each missing item with its own tick (on by default), its size and
// its own accept text beside the tick; the button installs the ticked items
// in turn, each with its megabytes and a Cancel. Each accept is recorded
// when the person presses the button, through the item's own owner-local
// route with that route's confirm token, so it is the developer's and never
// an agent's (guard rule R-165). It sends the pins the dialog showed (a
// changed pin is refused). An item that cannot be installed says why with
// its fix; KICS, which publishes no release programs, links its vendor's
// install page, offers a terminal with the vendor's source build typed in
// and "Check again", and has a switch here to turn it off; with Trivy
// installed (it checks the same files) KICS reads "Optional". Each row has
// an id (cs-scanners-setup-<item>) the page header's "needs setup" count
// links to.
//
// Working surface: calm register, zero delight elements.

const PILL: Record<SetUpState, ["success" | "warn" | "neutral", string]> = {
  installed: ["success", "Installed"],
  installing: ["neutral", "Downloading"],
  missing: ["warn", "Not installed"],
  blocked: ["neutral", "Install blocked"],
  off: ["neutral", "Off"],
  accepted: ["success", "Accepted"],
  managed: ["neutral", "Org mirror"],
};

/** pillOf is an item's pill ("Not downloaded" for a database, "Optional"
 *  for one another installed scanner covers). */
function pillOf(e: SetUpItem): ["success" | "warn" | "neutral", string] {
  if (e.coveredBy && e.state === "missing") return ["neutral", "Optional"];
  if (e.state === "missing" && e.kind === "database") return ["warn", "Not downloaded"];
  return PILL[e.state];
}

/** sizeTotal is the button's download in words. */
function sizeTotal(items: SetUpItem[]): string {
  const t = setUpTotalBytes(items);
  if (t.bytes <= 0) return "nothing to download now";
  return `${t.approx ? "about " : ""}${Math.round(t.bytes / 1_000_000)} MB download`;
}

async function readJSON<T>(route: string): Promise<T> {
  const res = await fetch(route);
  if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
  return (await res.json()) as T;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** One item's run in the dialog. */
type Run = { outcome: SetUpOutcome; download?: DownloadProgress; message?: string };

const OUTCOME_WORDS: Partial<Record<SetUpOutcome, string>> = {
  waiting: "Waits for its turn.",
  done: "Installed and checked.",
  recorded: "Your accept is recorded; nothing downloads now.",
};

/** scrollToSetUp brings a setup row into view (the setup section when the
 *  row is not on the page) once the Scanners tab has rendered: what a
 *  "needs setup" link does when that tab is already open. */
export function scrollToSetUp(anchor: string): void {
  if (typeof window === "undefined") return;
  window.setTimeout(() => {
    (document.getElementById(anchor) ?? document.getElementById(SETUP_SECTION))?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, 400);
}

/** SetUpRow is one item on the card: its pill, its line or its fix, and its
 *  download while it runs (read every second from its own route). */
function SetUpRow({ item, onChanged }: { item: SetUpItem; onChanged: () => void }) {
  const route = setUpRouteOf(item.id);
  const download = useDownloadWatch<unknown>(route, (b) => setUpItemFrom(item.id, b)?.download, item.download, onChanged);
  const [variant, label] = pillOf(item);
  const fix = item.state === "blocked" && item.kind === "engine" && fixFor("engine", item.blockedCode);
  const anchor = setUpAnchorId(item.id);
  // A "needs setup" link (the page header) opens here at this row.
  useEffect(() => {
    if (typeof window === "undefined" || window.location.hash !== `#${anchor}`) return;
    const t = window.setTimeout(() => document.getElementById(anchor)?.scrollIntoView({ behavior: "smooth", block: "center" }), 400);
    return () => window.clearTimeout(t);
  }, [anchor]);
  return (
    <div id={anchor} className="scroll-mt-14 space-y-1" data-testid={`setup-scanning-${item.id}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-fg-1">{item.name}</span>
        <Pill variant={variant}>{label}</Pill>
        {fix ? (
          <span className="text-fg-3">
            <FixActions family="engine" code={item.blockedCode} subject={item.name} onFixed={onChanged} />
            {item.selfBuild || item.id === "kics" ? null : <span>Until it is installed its checks read not scanned, never clean.</span>}
          </span>
        ) : (
          <span className="text-fg-3">{setUpLine(item)}</span>
        )}
      </div>
      {item.id === "kics" && item.state === "blocked" ? (
        <KicsSelfInstall
          os={item.selfBuild?.os}
          dir={item.selfBuild?.dir}
          unpinnedAllowed={item.selfBuild?.unpinnedAllowed}
          coveredBy={item.coveredBy}
          onCheckAgain={onChanged}
          testid="setup-scanning-kics-self"
        />
      ) : null}
      <DownloadProgressLine
        progress={download}
        name={item.name}
        route={route}
        cancelExtra={setUpCancelExtra(item.id)}
        kept={item.kind === "database" && item.plural ? KEPT_SET : KEPT_ONE}
        onCancelled={onChanged}
        testid={`setup-scanning-download-${item.id}`}
      />
    </div>
  );
}

/** SetUpScanningView renders the panel over already-read answers. */
export function SetUpScanningView({ src, onDone }: { src: SetUpSources; onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [shown, setShown] = useState<SetUpItem[]>([]);
  const [ticks, setTicks] = useState<Partial<Record<SetUpItemId, boolean>>>({});
  const [runs, setRuns] = useState<Partial<Record<SetUpItemId, Run>>>({});
  const items = setUpItems(src);
  if (items.length === 0) return null;
  const missing = setUpMissing(items);
  const ticked = shown.filter((e) => ticks[e.id]);

  function setRun(id: SetUpItemId, r: Run) {
    setRuns((cur) => ({ ...cur, [id]: r }));
  }

  // installTicked installs the ticked items in turn: for each, a fresh read
  // of its route (the confirm token and the pin in force now), the POST, and
  // then its download read every second until it ends. A cancelled or failed
  // item does not stop the next one.
  async function installTicked() {
    setBusy(true);
    setErr(null);
    const order = ticked;
    setRuns(Object.fromEntries(order.map((e) => [e.id, { outcome: "waiting" } as Run])));
    for (const e of order) {
      const route = setUpRouteOf(e.id);
      try {
        setRun(e.id, { outcome: "running" });
        const fresh = await readJSON<{ confirm_token?: string }>(route);
        const now = setUpItemFrom(e.id, fresh);
        if (setUpPinChanged(e, now)) {
          setRun(e.id, { outcome: "skipped", message: `The ${e.name} pin changed since this dialog opened, so nothing was installed. Close the dialog and review the new pin.` });
          continue;
        }
        if (now && now.state !== "missing" && now.state !== "installing") {
          setRun(e.id, { outcome: now.state === "installed" ? "done" : "skipped", message: now.state === "installed" ? undefined : setUpLine(now) });
          continue;
        }
        const before = now?.download;
        if (now?.state !== "installing") {
          const { body } = setUpPostFor(e);
          await securityPost(route, fresh.confirm_token ?? "", body);
        }
        for (;;) {
          const it = setUpItemFrom(e.id, await readJSON<unknown>(route));
          const outcome = setUpOutcomeOf(before, it?.download);
          setRun(e.id, { outcome, download: it?.download, message: outcome === "failed" ? it?.download?.error : undefined });
          if (outcome !== "running") break;
          await sleep(1000);
        }
      } catch (x: unknown) {
        setRun(e.id, { outcome: "failed", message: x instanceof Error ? x.message : String(x) });
      }
    }
    setBusy(false);
    onDone();
  }

  const total = sizeTotal(ticked);
  return (
    <Card title="Set up scanning" sub="Install the scan engines and download the vulnerability databases this machine needs, in one step">
      <div className="space-y-3 text-[12.5px]" data-testid="setup-scanning-card">
        {items.map((e) => (
          <SetUpRow key={e.id} item={e} onChanged={onDone} />
        ))}
        {missing.length > 0 && (
          <Button
            variant="primary"
            size="sm"
            disabled={busy}
            onClick={() => {
              setShown(missing);
              setTicks(Object.fromEntries(missing.map((e) => [e.id, true])));
              setRuns({});
              setErr(null);
              setOpen(true);
            }}
            data-testid="setup-scanning-open"
          >
            {`Set up scanning (${sizeTotal(missing)})`}
          </Button>
        )}
        {busy && !open ? (
          <Button variant="secondary" size="sm" onClick={() => setOpen(true)} data-testid="setup-scanning-show">
            Show the installs
          </Button>
        ) : null}
        {err && !open && <p className="m-0 text-danger">{err}</p>}
        <Modal
          open={open}
          onClose={() => setOpen(false)}
          title="Set up scanning?"
          subtitle={busy ? "Installing the ticked items in turn. Closing this keeps them going." : `${ticked.length} of ${shown.length} ticked: ${total}`}
          footer={
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setOpen(false)}>
                {busy ? "Hide" : "Close"}
              </Button>
              <Button variant="primary" onClick={() => void installTicked()} disabled={busy || ticked.length === 0} loading={busy} data-testid="setup-scanning-install">
                {`Accept and install (${total})`}
              </Button>
            </div>
          }
        >
          <div className="space-y-3 text-[12.5px]" data-testid="setup-scanning-dialog">
            {shown.map((e) => {
              const run = runs[e.id];
              return (
                <div key={e.id} className="space-y-1 border-t border-line-1 pt-2 first:border-t-0 first:pt-0" data-testid={`setup-scanning-item-${e.id}`}>
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={!!ticks[e.id]}
                      disabled={busy}
                      onChange={(ev) => setTicks((cur) => ({ ...cur, [e.id]: ev.target.checked }))}
                      data-testid={`setup-scanning-tick-${e.id}`}
                    />
                    <span className="min-w-0 space-y-1">
                      <span className="block font-medium text-fg-1">{`${e.name}${e.version ? ` ${e.version}` : ""} (${setUpSizeWords(e)})`}</span>
                      {e.consent ? <span className="block whitespace-pre-wrap text-fg-2">{e.consent}</span> : null}
                      {e.acceptedNote ? <span className="block text-fg-3">{e.acceptedNote}</span> : null}
                      {e.note ? <span className="block text-fg-3">{e.note}</span> : null}
                      {e.pin ? <span className="block break-all text-fg-3">{`sha256 ${e.pin}`}</span> : null}
                    </span>
                  </label>
                  {run ? (
                    <div className="pl-6" data-testid={`setup-scanning-run-${e.id}`} data-outcome={run.outcome}>
                      {run.download && (run.outcome === "running" || run.outcome === "cancelled" || run.outcome === "failed") ? (
                        <DownloadProgressLine
                          progress={run.download}
                          name={e.name}
                          route={setUpRouteOf(e.id)}
                          cancelExtra={setUpCancelExtra(e.id)}
                          kept={e.plural ? KEPT_SET : KEPT_ONE}
                        />
                      ) : run.outcome === "failed" || run.outcome === "skipped" ? (
                        <p className="m-0 text-danger">{run.message ?? "It did not install."}</p>
                      ) : run.outcome === "running" ? (
                        <p className="m-0 text-fg-2">Starting.</p>
                      ) : (
                        <p className={`m-0 ${run.outcome === "done" ? "text-success" : "text-fg-3"}`}>{OUTCOME_WORDS[run.outcome] ?? ""}</p>
                      )}
                    </div>
                  ) : null}
                </div>
              );
            })}
            <p className="m-0 text-fg-3">
              Each accept is recorded once, on this machine, with the time, when you press the button; a new pin asks again. Nothing is downloaded until then. Untick an item to leave it for later.
            </p>
            {err && <p className="m-0 text-danger">{err}</p>}
          </div>
        </Modal>
      </div>
    </Card>
  );
}

/** SetUpScanningCard reads the routes and renders the panel; it renders
 *  nothing while no scanner it covers is in this build. */
export function SetUpScanningCard({ onChanged }: { onChanged?: () => void }) {
  const code = useApi<OpengrepResponse>(SETUP_ROUTES.code, undefined, [], { refreshMs: 5000 });
  const iac = useApi<IaCInstallResponse>(SETUP_ROUTES.iac);
  const osv = useApi<OSVScannerResponse>(SETUP_ROUTES.osv);
  const db = useApi<ScannerDBResponse>(SETUP_ROUTES.db);
  // GET /api/security/scanners answers only while a dependency driver is
  // selected; the osv-scanner item also needs its driver in this build.
  const scanners = useApi<SecurityScanners>("/api/security/scanners");
  const osvDriver = (scanners.data?.drivers ?? []).some((d) => d.component === "security.scan.osv" && d.compiled);
  return (
    <SetUpScanningView
      src={{ code: code.data, iac: iac.data, osv: osvDriver ? osv.data : null, db: db.data, deps: !!scanners.data }}
      onDone={() => {
        code.reload();
        iac.reload();
        osv.reload();
        db.reload();
        scanners.reload();
        onChanged?.();
      }}
    />
  );
}
