import { useState, type ReactNode } from "react";
import { projectPickerOptions } from "@/lib/securityComponents";
import { Button, Card, Modal, Pill, Select } from "@/components/primitives";
import { CopyOnClick } from "@/components/CopyOnClick";
import { fetchJSON } from "@/lib/api";
import { useApi, type ApiState } from "@/lib/useApi";
import { fmtDateTime, fmtRelative } from "@/lib/format";
import { useScanOpener } from "@/lib/scanOpener";
import { ScannerOffSwitch } from "@/components/security/ScannerOffSwitch";
import { OSV_SCANNER_ROUTE, osvScannerLine, osvScannerStage, type OSVScannerResponse } from "@/lib/osvScannerInstall";
import { securityPost } from "@/lib/codeSecurityExceptions";
import { codeWords, platformMark, runLabelWords, scannerName } from "@/lib/scannerProblems";
import type { ConfigKeysDryRun, ConfigKeysResponse } from "@/lib/configSchema";
import { putConfigKeys, type ConfigKeysBase } from "@/lib/configKeysPut";
import { markRestartPending } from "@/lib/restartPending";
import {
  exploitCitations,
  exploitKindLine,
  imageDriverLine,
  imageDriverOptions,
  imageDriverPatch,
  megabytes,
  osDBLine,
  osReleaseNotes,
  osSizesLine,
  osvInstallFor,
  scannerDBAcceptLabel,
  scannerDBLine,
  scannerDBStage,
  trivyDBAcceptLabel,
  trivyDBLine,
  trivyEngineLine,
  type ScannerDBStage,
  type ScannerDBStatus,
  type ScannerExploitStatus,
  type ScannerImageStatus,
  type ScannerOSDBStatus,
  type ScannerTrivyImageStatus,
  type OSVScannerInstall,
} from "@/lib/scannerDB";
import { LookupPostureRow } from "@/components/security/PackageLookupCard";
import { FixActions } from "@/components/security/FixActions";
import { fixFor } from "@/lib/codeSecurityFixes";
import { DownloadProgressLine, useDownloadWatch } from "@/components/security/DownloadProgress";
import { KEPT_SET, downloadRunning, type DownloadProgress } from "@/lib/downloadProgress";
import type { ScannerDBResponse, ScannerTrivyDBResponse } from "@/lib/scannerDB";
import { ArtifactFoldersRow } from "@/components/security/ArtifactFoldersRow";
import { ProjectPicker, ReachSourceRow, type ReachSourceProject } from "@/components/security/ReachSourceRow";

// ScannersCard - the Code security page's dependency Scanners card
// (components security.scan.scalibr and security.scan.osv, Phase D2;
// GET /api/security/scanners, 404 unless a dependency driver is selected).
// Rows: the language OSV databases' one-time accept (PT-19 (2)), the OS
// release databases' one accept (OS-2, ruling Q1 (b)), the image OS package
// driver with its picker and the Trivy driver's binary and database accept
// (lane OS-2 T, plan section 6.7), the exploit data with FIRST's EPSS
// citation (plan section 14.7 item 5), the build artifact folders of a
// project (M3L-2 item 4: off until the developer switches each on), then the
// drivers and the language databases. The osv-scanner row carries its Install (the
// pinned release, downloaded on the developer's accept; D-766 lifted for v1.49.2) and "How to
// install" (the vendor's ways, the offer `observer security scan
// install-osv-scanner --how` prints).
//
// Every accept is a human click on this owner-local surface: a dialog that
// shows the accept's own text (the same words the CLI shows) before the
// button, then a POST carrying the confirm token its route's GET minted.
// Nothing is ever accepted on the developer's behalf, and an agent can give
// none of them (guard rule R-165 denies the routes and the records). A
// managed node has nothing to accept. Each accept starts its download at
// once; the row then shows how many megabytes arrived of how many and a
// Cancel (a POST {"cancel": true} to the accept's own route, with the same
// confirm token), and a cancelled or failed download says so, never
// installed. An accept already given offers "Download now" when nothing is
// installed (after a cancel, say): the same POST, which records nothing new.
// The driver picker writes
// [security.scan.image] driver through PUT /api/config/keys, the path every
// other [security] key takes, with the confirm token (the key is sensitive
// tier; R-165 denies an agent the [security] section there).
//
// Working surface: calm register, zero delight elements.

/** The language and OS databases' accept route, and Trivy's database's. */
const SCANNER_DB_ROUTE = "/api/security/scanners/db";
const TRIVY_DB_ROUTE = "/api/security/scanners/trivydb";

/** The name each scanner component goes by on the card (the id stays in
 *  the row's tooltip and small print). */
const DRIVER_NAMES: Readonly<Record<string, string>> = {
  "security.scan.scalibr": "OSV-SCALIBR",
  "security.scan.osv": "osv-scanner",
  "security.scan.opengrep": "Opengrep",
  "security.scan.trivy": "Trivy",
  "security.scan.kics": "KICS",
};

function driverName(d: ScannerDriver): string {
  return DRIVER_NAMES[d.component] ?? scannerName(d.driver);
}

/** The reason codes a driver's note may still carry, in words. */
const NOTE_CODES: Readonly<Record<string, string>> = {
  not_scanned: "not scanned",
  not_selected: "not selected",
  not_installed: "not installed",
  compiled_pin: "matches the release pinned in this version of Observer",
  manifest_pin: "matches your organization's signed engine list",
  guided_install_pin: "the release Observer installed and checked",
  digest_not_pinned: "matches no pinned release",
  driver_unverified: "not verified",
};

/** noteWords is a driver's note with any code it carries in words. */
function noteWords(note: string): string {
  return note.replace(/\b[a-z]+(?:_[a-z]+)+\b/g, (c) => NOTE_CODES[c] ?? c);
}

/** One dependency driver row. */
export type ScannerDriver = {
  component: string;
  driver: string;
  kind: string;
  compiled: boolean;
  platform: string;
  beta: boolean;
  note: string;
  /** What the driver's newest recorded run says about itself ("not isolated", "untested engine version"). */
  labels?: string[];
  /** The next scan runs this driver (the dependency step's own predicate). */
  selected?: boolean;
  /** The driver's newest recorded run: when (RFC 3339) and how it ended. */
  last_run_at?: string;
  last_run_outcome?: string;
};

/** One language database row. */
export type ScannerDatabase = {
  ecosystem: string;
  installed: boolean;
  last_modified?: string;
  size?: number;
  fetched_at?: string;
  last_error?: string;
};

/** GET /api/security/scanners. */
export type SecurityScanners = {
  drivers: ScannerDriver[];
  databases: ScannerDatabase[];
  attribution: string;
  /** The one-time database download accept (PT-19); absent on an older daemon. */
  db?: ScannerDBStatus;
  /** The image driver's state (OS-2 T); the same as db.image. */
  image?: ScannerImageStatus;
  /** The osv-scanner row's "How to install"; absent in a build without it. */
  osv_install?: OSVScannerInstall;
};

/**
 * ArtifactFoldersPicked puts the searchable project picker (active projects
 * first, then idle) in front of the build artifact folders row, which lists
 * one project at a time.
 */
function ArtifactFoldersPicked({ projects }: { projects: ReachSourceProject[] }) {
  const [project, setProject] = useState(projectPickerOptions(projects)[0]?.id ?? "");
  const chosen = projects.find((p) => p.project_root_hash === project) ?? projects[0];
  if (!chosen) return null;
  return (
    <div className="space-y-2">
      {projects.length > 1 && (
        <ProjectPicker projects={projects} value={chosen.project_root_hash} onChange={setProject} testId="scanner-artifacts-project" />
      )}
      <ArtifactFoldersRow key={chosen.project_root_hash} projects={[chosen]} />
    </div>
  );
}

const STAGE_PILL: Record<ScannerDBStage, "warn" | "success" | "neutral"> = {
  waiting: "warn",
  accepted: "success",
  managed: "neutral",
};

/** ScannersCard is the dependency scanners card. */
export function ScannersCard({
  data,
  onChanged,
  projects = [],
}: {
  data: SecurityScanners;
  onChanged: () => void;
  /** The projects whose build artifact folders the row can show (M3L-2 item 4); none hides the row. */
  projects?: ReachSourceProject[];
}) {
  const image = data.image ?? data.db?.image;
  // The package lookup posture (lane RM-2): read-only here with a link to
  // the Privacy page, or the first-run choice on a fresh install. The
  // database download's accept shows only where the posture downloads.
  const lookup = data.db?.lookup;
  const showDBAccept = !lookup || lookup.managed || lookup.mode === "local" || lookup.mode === "both";
  return (
    <Card title="Databases and images" sub="The local vulnerability databases, the image driver, build artifact folders and the Go source check">
      <div className="space-y-4">
        {lookup ? <LookupPostureRow st={lookup} onChanged={onChanged} /> : null}
        {data.db && showDBAccept ? <ScannerDBAccept db={data.db} onChanged={onChanged} /> : null}
        {data.db?.os ? <OSDBAccept os={data.db.os} onChanged={onChanged} /> : null}
        {image ? <ImageDriverRow img={image} onChanged={onChanged} /> : null}
        {/* Keyed by the default project: the rows choose it when they mount, and the projects can arrive after the card. */}
        {data.drivers.some((d) => d.component === "security.scan.scalibr" && d.compiled) ? (
          <ArtifactFoldersPicked key={projects[0]?.project_root_hash ?? ""} projects={projects} />
        ) : null}
        {/* The Go source check (3b-src) runs osv-scanner's call analysis. */}
        {data.drivers.some((d) => d.component === "security.scan.osv" && d.compiled) ? (
          <ReachSourceRow key={projects[0]?.project_root_hash ?? ""} projects={projects} />
        ) : null}
        {data.db?.exploit ? <ExploitDataRow exploit={data.db.exploit} /> : null}
        <div className="overflow-x-auto"><table className="w-full text-[13px]" data-testid="scanner-drivers">
          <thead className="text-left text-fg-3">
            <tr>
              <th className="py-1.5 pr-3 font-normal">Driver</th>
              <th className="py-1.5 pr-3 font-normal">In this build</th>
              <th className="py-1.5 pr-3 font-normal">This platform</th>
              <th className="py-1.5 font-normal">Notes</th>
            </tr>
          </thead>
          <tbody>
            {data.drivers.map((d) => (
              <tr key={d.component} className="border-t border-line-1">
                <td className="py-1.5 pr-3 align-top" title={d.component}>
                  <span className="whitespace-nowrap font-medium text-fg-1" data-testid="scanner-driver-name">
                    {driverName(d)}
                  </span>
                  <span className="block whitespace-nowrap font-mono text-[11px] text-fg-3">{d.component}</span>
                </td>
                <td className="py-1.5 pr-3 align-top">
                  <Pill variant={d.compiled ? "success" : "neutral"}>{d.compiled ? "Yes" : "No"}</Pill>
                </td>
                <td className="py-1.5 pr-3 align-top">
                  {(() => {
                    const m = platformMark(d.platform, d.beta);
                    return <Pill variant={m.tone === "warn" ? "warn" : m.tone === "success" ? "success" : "neutral"}>{m.text}</Pill>;
                  })()}
                </td>
                <td className="py-1.5 align-top text-fg-3">
                  {(d.labels ?? []).map((l) => (
                    <span key={l} className="mr-1.5" data-testid="scanner-run-label">
                      <Pill variant="warn">{runLabelWords(l)}</Pill>
                    </span>
                  ))}
                  {d.component === "security.scan.osv" && d.compiled ? (
                    <OSVDriverNotes
                      d={d}
                      withBuiltIn={data.drivers.some((x) => x.component === "security.scan.scalibr" && x.selected)}
                      offer={osvInstallFor(d.component, data.osv_install)}
                      onChanged={onChanged}
                    />
                  ) : (
                    <>
                      {noteWords(d.note)}
                      {(() => {
                        const offer = osvInstallFor(d.component, data.osv_install);
                        return offer ? <OSVInstallHelp offer={offer} /> : null;
                      })()}
                    </>
                  )}
                  {d.component !== "security.scan.osv" && d.last_run_at ? <LastRunLine d={d} /> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
        <div className="overflow-x-auto"><table className="w-full text-[13px]" data-testid="scanner-databases">
          <thead className="text-left text-fg-3">
            <tr>
              <th className="py-1.5 pr-3 font-normal">Ecosystem</th>
              <th className="py-1.5 pr-3 font-normal">Local database</th>
              <th className="py-1.5 font-normal">Epoch</th>
            </tr>
          </thead>
          <tbody>
            {(data.databases ?? []).map((db) => (
              <tr key={db.ecosystem} className="border-t border-line-1">
                <td className="py-1.5 pr-3 text-fg-2">{db.ecosystem}</td>
                <td className="py-1.5 pr-3">
                  <Pill variant={db.installed ? "success" : "neutral"}>{db.installed ? "installed" : "none: not scanned"}</Pill>
                </td>
                <td className="py-1.5 text-fg-3">
                  {db.installed ? db.last_modified : ""}
                  {db.last_error ? ` (last refresh failed: ${db.last_error})` : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
        {data.attribution ? (
          <p className="text-[12px] text-fg-3" data-testid="osv-attribution">
            {data.attribution}
          </p>
        ) : null}
      </div>
    </Card>
  );
}

/** The outcome of a driver's last run, in words. */
const RUN_OUTCOME_WORDS: Readonly<Record<string, string>> = {
  clean: "found nothing",
  findings: "found issues",
  not_scanned: "did not scan",
  failed: "failed",
};

/** LastRunLine is when a driver last ran, and how that run ended. */
function LastRunLine({ d }: { d: ScannerDriver }) {
  if (!d.last_run_at) return null;
  const how = d.last_run_outcome ? RUN_OUTCOME_WORDS[d.last_run_outcome] ?? d.last_run_outcome.replace(/_/g, " ") : "";
  return (
    <p className="m-0 mt-1 text-fg-3" data-testid={`scanner-last-run-${d.driver}`} title={d.last_run_at}>
      {`Last ran ${fmtRelative(d.last_run_at)} (${fmtDateTime(d.last_run_at)})${how ? `: ${how}` : ""}.`}
    </p>
  );
}

/**
 * OSVDriverNotes is the osv-scanner row's notes. Before it is installed:
 * the row's note, the guided install (or why it cannot be) and the
 * vendor's ways. Once installed: that every dependency scan uses it (with
 * the built-in engine when that runs too), when it last ran, "Scan now"
 * (the page's Scan dialog) and "Turn off" (the switches' own component
 * change). Installed but off: that scans do not use it.
 */
function OSVDriverNotes({
  d,
  withBuiltIn,
  offer,
  onChanged,
}: {
  d: ScannerDriver;
  /** The built-in engine (OSV-SCALIBR) runs in the next scan too. */
  withBuiltIn: boolean;
  offer: OSVScannerInstall | null;
  onChanged: () => void;
}) {
  const q = useApi<OSVScannerResponse>(OSV_SCANNER_ROUTE);
  const openScan = useScanOpener();
  const st = q.data?.status;
  const inUse = !!st && osvScannerStage(st) === "installed";
  if (!inUse) {
    return (
      <>
        {noteWords(d.note)}
        <OSVScannerInstallRow q={q} onChanged={onChanged} />
        {offer ? <OSVInstallHelp offer={offer} /> : null}
        <LastRunLine d={d} />
      </>
    );
  }
  return (
    <div className="space-y-1" data-testid="osv-scanner-in-use">
      <p className="m-0 text-fg-2">
        {d.selected
          ? withBuiltIn
            ? "Used in every dependency scan, together with the built-in engine."
            : "Used in every dependency scan."
          : "Installed, but turned off: dependency scans do not use it. Turn it on with its switch above."}
      </p>
      <p className="m-0 text-fg-3">{`osv-scanner ${st.version}, the pinned release${st.path ? `, at ${st.path}` : ""}.`}</p>
      {d.last_run_at ? <LastRunLine d={d} /> : d.selected ? <p className="m-0 text-fg-3">It has not run yet.</p> : null}
      {d.selected && (
        <div className="flex flex-wrap items-center gap-2">
          {openScan && (
            <Button size="sm" variant="secondary" onClick={openScan} data-testid="osv-scanner-scan-now">
              Scan now
            </Button>
          )}
          <span className="text-fg-3">Turn off:</span>
          <ScannerOffSwitch id="security.scan.osv" name="osv-scanner" onChanged={onChanged} testid="osv-scanner-off" />
        </div>
      )}
    </div>
  );
}

/**
 * OSVScannerInstallRow is the osv-scanner row's guided install: the pinned
 * release, one consent naming its size and sha256, then the download's progress
 * and, if it failed, why. On a machine an organization manages, or a platform with
 * no pinned download, it says why instead of offering a button. The box
 * assessment dialog installs through the same route.
 */
function OSVScannerInstallRow({ q, onChanged }: { q: ApiState<OSVScannerResponse>; onChanged: () => void }) {
  const got = q.data?.status;
  const download = useDownloadWatch<OSVScannerResponse>(OSV_SCANNER_ROUTE, (b) => b.status?.download, got?.download, () => {
    q.reload();
    onChanged();
  });
  if (!got) return null;
  // The watch reads the download every second; the rest of the state
  // re-reads when it ends.
  const st = download ? { ...got, installing: downloadRunning(download) } : got;
  const stage = osvScannerStage(st);
  const blockedFix = stage === "blocked" && fixFor("engine", st.blocked_code);
  return (
    <div className="mt-1 space-y-1" data-testid="osv-scanner-install">
      {blockedFix ? (
        <p className="m-0 text-fg-3" data-testid="osv-scanner-install-line">
          <FixActions family="engine" code={st.blocked_code} subject="osv-scanner" onFixed={q.reload} />
        </p>
      ) : (
        <p className={`m-0 ${stage === "installed" ? "text-success" : stage === "installing" ? "text-fg-2" : "text-fg-3"}`} data-testid="osv-scanner-install-line">
          {osvScannerLine(st)}
        </p>
      )}
      <DownloadProgressLine progress={download} name="osv-scanner" route={OSV_SCANNER_ROUTE} showFailed={false} onCancelled={q.reload} testid="osv-scanner-download" />
      {stage === "ready" && st.sha256 ? (
        <AcceptControl
          testid="osv-scanner-install-open"
          open="Install osv-scanner..."
          title={`Install osv-scanner ${st.version}?`}
          subtitle={`${st.asset ?? "The pinned release"}${st.about ? `, ${st.about}` : ""}`}
          text={st.consent_text ?? ""}
          extra={<p className="m-0 break-all text-fg-3">{`sha256 ${st.sha256}`}</p>}
          note="The same install is `observer security scan install-osv-scanner`. An agent cannot accept it for you."
          acceptLabel="Accept and install"
          route={OSV_SCANNER_ROUTE}
          body={{ sha256: st.sha256 }}
          onChanged={() => q.reload()}
        />
      ) : null}
      {st.last_error && stage !== "installing" ? (
        <p role="alert" className="m-0 text-danger" data-testid="osv-scanner-install-error">
          {`The last install failed: ${st.last_error}`}
        </p>
      ) : null}
    </div>
  );
}

/**
 * OSVInstallHelp is the osv-scanner row's "How to install": the vendor's own
 * ways, each command copyable, never run by Observer.
 */
function OSVInstallHelp({ offer }: { offer: OSVScannerInstall }) {
  return (
    <details className="mt-1" data-testid="osv-install-help">
      <summary className="cursor-pointer text-accent hover:underline">How to install</summary>
      <div className="mt-1.5 space-y-1.5 text-[12.5px]">
        <p className="m-0 text-fg-2">
          {offer.intro}
          {offer.docs_url ? (
            <>
              {" ("}
              <a href={offer.docs_url} target="_blank" rel="noreferrer noopener" className="text-accent hover:underline">
                installation guide
              </a>
              {")"}
            </>
          ) : null}
          .
        </p>
        <ul className="m-0 list-none space-y-1 p-0">
          {offer.ways.map((w) => (
            <li key={w.label} className="min-w-0">
              <span className="text-fg-2">{`${w.label}: `}</span>
              {w.command ? (
                <CopyOnClick value={w.command} title="Copy the command">
                  <code className="break-all font-mono text-[11.5px] text-fg-1">{w.command}</code>
                </CopyOnClick>
              ) : w.url ? (
                <a href={w.url} target="_blank" rel="noreferrer noopener" className="break-all text-accent hover:underline">
                  {w.url}
                </a>
              ) : null}
              {w.note ? <span className="block break-all text-fg-3">{w.note}</span> : null}
            </li>
          ))}
        </ul>
        <p className="m-0 text-fg-3">{offer.outro}</p>
      </div>
    </details>
  );
}

/**
 * AcceptControl is one accept's button and confirm dialog: the dialog shows
 * the accept's own text before its button, and the accept re-reads the
 * route for the confirm token its GET mints, then POSTs `body` with it. The
 * routes are owner-local, so a remote viewer sees the state but the accept
 * fails there.
 */
function AcceptControl({
  testid,
  open: openLabel,
  title,
  subtitle,
  text,
  extra,
  note,
  acceptLabel,
  route,
  body,
  onChanged,
}: {
  testid: string;
  open: string;
  title: string;
  subtitle: string;
  text: string;
  extra?: ReactNode;
  note: string;
  acceptLabel: string;
  route: string;
  body: unknown;
  onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function accept() {
    setBusy(true);
    setErr(null);
    try {
      const res = await fetch(route);
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const got = (await res.json()) as { confirm_token?: string };
      await securityPost(route, got.confirm_token ?? "", body);
      setOpen(false);
      onChanged();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <Button variant="primary" onClick={() => setOpen(true)} disabled={busy} data-testid={testid}>
        {openLabel}
      </Button>
      {err && !open && <p className="m-0 text-danger">{err}</p>}
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        dismissible={!busy}
        title={title}
        subtitle={subtitle}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={accept} disabled={busy} loading={busy}>
              {acceptLabel}
            </Button>
          </div>
        }
      >
        <div className="space-y-2 text-[12.5px]">
          <p className="m-0 whitespace-pre-wrap text-fg-2">{text}</p>
          {extra}
          <p className="m-0 text-fg-3">{note}</p>
          {err && <p className="m-0 text-danger">{err}</p>}
        </div>
      </Modal>
    </>
  );
}

/** StageLine is an accept's pill and its one line. */
function StageLine({ stage, labels, line }: { stage: ScannerDBStage | null; labels: Record<ScannerDBStage, string>; line: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      {stage ? <Pill variant={STAGE_PILL[stage]}>{labels[stage]}</Pill> : null}
      <span className="text-fg-3">{line}</span>
    </div>
  );
}

/**
 * DownloadNowButton starts the download of an accept already given (after a
 * cancel, say): it re-reads the route for its confirm token and POSTs the
 * accept's body there, which records nothing new.
 */
function DownloadNowButton({ label, route, body, onChanged, testid }: { label: string; route: string; body: unknown; onChanged: () => void; testid: string }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function start() {
    setBusy(true);
    setErr(null);
    try {
      const res = await fetch(route);
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const got = (await res.json()) as { confirm_token?: string };
      await securityPost(route, got.confirm_token ?? "", body);
      onChanged();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-1">
      <Button size="sm" variant="secondary" onClick={() => void start()} disabled={busy} loading={busy} data-testid={testid}>
        {label}
      </Button>
      {err ? <p className="m-0 text-danger">{err}</p> : null}
    </div>
  );
}

/** canDownloadNow: an accept was given, nothing is downloading and the
 *  last download (if any) did not finish. */
function canDownloadNow(stage: ScannerDBStage | null, d: DownloadProgress | undefined, missing: boolean): boolean {
  if (stage !== "accepted" || downloadRunning(d)) return false;
  return missing || d?.state === "cancelled" || d?.state === "failed";
}

/**
 * ScannerDBAccept is the one-time accept of the language OSV databases
 * (operator ruling PT-19 (2)): before it nothing is downloaded and
 * dependencies read "not scanned"; after it the refreshes are automatic.
 */
function ScannerDBAccept({ db, onChanged }: { db: ScannerDBStatus; onChanged: () => void }) {
  const stage = scannerDBStage(db);
  const download = useDownloadWatch<ScannerDBResponse>(SCANNER_DB_ROUTE, (b) => b.status?.download, db.download, onChanged);
  return (
    <div className="space-y-2 text-[12.5px]" data-testid="scanner-db-accept">
      <StageLine
        stage={stage}
        labels={{ waiting: "Databases not downloaded", accepted: "Databases accepted", managed: "Org mirror" }}
        line={scannerDBLine(db)}
      />
      <DownloadProgressLine progress={download} name="the OSV databases" route={SCANNER_DB_ROUTE} kept={KEPT_SET} onCancelled={onChanged} testid="scanner-db-download" />
      {canDownloadNow(stage, download, db.installed === 0) && !db.blocked ? (
        <DownloadNowButton
          label={db.installed === 0 ? `Download now (about ${db.approx_mb} MB)` : "Download the updates now"}
          route={SCANNER_DB_ROUTE}
          body={{ accept: true }}
          onChanged={onChanged}
          testid="scanner-db-download-now"
        />
      ) : null}
      {stage === "waiting" && (
        <AcceptControl
          testid="scanner-db-accept-open"
          open="Download the OSV databases..."
          title="Download the OSV databases?"
          subtitle={`About ${db.approx_mb} MB from ${db.source}`}
          text={db.text}
          note="Recorded once, on this machine, with the time. The same accept is `observer security scan db accept`."
          acceptLabel={scannerDBAcceptLabel(db)}
          route={SCANNER_DB_ROUTE}
          body={{ accept: true }}
          onChanged={onChanged}
        />
      )}
    </div>
  );
}

/**
 * OSDBAccept is the OS release databases' one accept (ruling Q1 (b)): one
 * accept covers every release the scanned images use, each fetched on
 * demand from superbased's signed mirror only; each distribution's largest
 * release is stated before the click. Then the installed releases with
 * their epoch, source, size and labels.
 */
function OSDBAccept({ os, onChanged }: { os: ScannerOSDBStatus; onChanged: () => void }) {
  const stage = scannerDBStage(os);
  const download = useDownloadWatch<ScannerDBResponse>(SCANNER_DB_ROUTE, (b) => b.status?.os?.download, os.download, onChanged);
  return (
    <div className="space-y-2 border-t border-line-1 pt-3 text-[12.5px]" data-testid="scanner-os-db">
      <div className="text-fg-2">Image OS release databases</div>
      <StageLine
        stage={stage}
        labels={{ waiting: "Not downloaded", accepted: "Accepted", managed: "Org mirror" }}
        line={osDBLine(os)}
      />
      <DownloadProgressLine
        progress={download}
        name="the OS release databases"
        route={SCANNER_DB_ROUTE}
        cancelExtra={{ os: true }}
        kept={KEPT_SET}
        onCancelled={onChanged}
        testid="scanner-os-db-download"
      />
      {canDownloadNow(stage, download, false) && (os.installed ?? []).length > 0 && !os.blocked ? (
        <DownloadNowButton label="Refresh the installed releases now" route={SCANNER_DB_ROUTE} body={{ os: true }} onChanged={onChanged} testid="scanner-os-db-download-now" />
      ) : null}
      {os.blocked && stage === "accepted" ? (
        // The gate's code stays out of the sentence (audit P2-6).
        <p className="m-0 text-fg-3">
          Download gate: {codeWords(os.blocked).words}
          <span className="ml-1.5 font-mono text-[11px]">({os.blocked})</span>
        </p>
      ) : null}
      {stage === "waiting" && (
        <AcceptControl
          testid="scanner-os-db-accept-open"
          open="Download the OS release databases..."
          title="Download the OS release databases?"
          subtitle={`The release each scanned image uses, from ${os.source} only`}
          text={os.text}
          extra={osSizesLine(os) ? <p className="m-0 text-fg-3">{`Largest release per distribution: ${osSizesLine(os)}.`}</p> : null}
          note="Recorded once, on this machine, with the time. The same accept is `observer security scan db accept --os`."
          acceptLabel="Accept the OS release databases"
          route={SCANNER_DB_ROUTE}
          body={{ os: true }}
          onChanged={onChanged}
        />
      )}
      {(os.installed ?? []).length > 0 && (
        <div className="overflow-x-auto"><table className="w-full text-[13px]" data-testid="scanner-os-releases">
          <thead className="text-left text-fg-3">
            <tr>
              <th className="py-1.5 pr-3 font-normal">Release</th>
              <th className="py-1.5 pr-3 font-normal">Epoch</th>
              <th className="py-1.5 pr-3 font-normal">Source</th>
              <th className="py-1.5 pr-3 font-normal">Size</th>
              <th className="py-1.5 font-normal">Labels</th>
            </tr>
          </thead>
          <tbody>
            {(os.installed ?? []).map((r) => (
              <tr key={r.artifact} className="border-t border-line-1">
                <td className="py-1.5 pr-3 text-fg-2">{`${r.distro} ${r.version}`}</td>
                <td className="py-1.5 pr-3 font-mono text-fg-3">{r.epoch}</td>
                <td className="py-1.5 pr-3 text-fg-3">{r.source ?? ""}</td>
                <td className="py-1.5 pr-3 text-fg-3">{megabytes(r.bytes)}</td>
                <td className="py-1.5 text-fg-3">
                  {osReleaseNotes(r).map((n) => (
                    <span key={n} className="mr-1.5">
                      <Pill variant="neutral">{n}</Pill>
                    </span>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
    </div>
  );
}

/**
 * ImageDriverRow is the "Image OS packages" row: the driver in force, the
 * picker over the drivers this build compiles (when there is a choice), and
 * the Trivy driver's binary and database. The picker writes the key with a
 * dry run first, then the write under the same etag, both with the confirm
 * token GET /api/config minted.
 */
function ImageDriverRow({ img, onChanged }: { img: ScannerImageStatus; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function choose(next: string) {
    const patch = imageDriverPatch(img, next);
    if (!patch) return;
    setBusy(true);
    setErr(null);
    try {
      const base = await fetchJSON<ConfigKeysBase>("/api/config");
      await putConfigKeys<ConfigKeysDryRun>(base, [patch], true);
      const out = await putConfigKeys<ConfigKeysResponse>(base, [patch], false);
      if (out.restart_required_keys.length > 0) markRestartPending("guard", out.restart_required_keys);
      onChanged();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const options = imageDriverOptions(img);
  return (
    <div className="space-y-2 border-t border-line-1 pt-3 text-[12.5px]" data-testid="scanner-image-driver">
      <div className="text-fg-2">Image OS packages</div>
      <p className="m-0 text-fg-3">{imageDriverLine(img)}</p>
      {options.length > 1 && (
        <Select
          label="Image driver"
          help="Which engine scans a container image's OS packages ([security.scan.image] driver). After a switch, the other driver's open findings stay listed until that driver scans the image again."
          value={img.driver}
          disabled={busy}
          onChange={(e) => void choose(e.target.value)}
          options={options}
          data-testid="scanner-image-driver-picker"
        />
      )}
      {err && <p className="m-0 text-danger">{err}</p>}
      {img.trivy ? <TrivyRow trivy={img.trivy} onChanged={onChanged} /> : null}
    </div>
  );
}

/**
 * TrivyRow is the Trivy image driver's binary line and its database's
 * separate accept (trivy-db-consent.json): choosing Trivy does not imply
 * the accept, and until it is given Trivy image scans read not scanned.
 */
function TrivyRow({ trivy, onChanged }: { trivy: ScannerTrivyImageStatus; onChanged: () => void }) {
  const db = trivy.db;
  const stage = scannerDBStage(db);
  const download = useDownloadWatch<ScannerTrivyDBResponse>(TRIVY_DB_ROUTE, (b) => b.status?.trivy?.db.download, db.download, onChanged);
  return (
    <div className="space-y-2" data-testid="scanner-trivy-db">
      <p className="m-0 text-fg-3">{trivyEngineLine(trivy)}</p>
      <StageLine
        stage={stage}
        labels={{ waiting: "Trivy database not downloaded", accepted: "Trivy database accepted", managed: "Org mirror" }}
        line={trivyDBLine(db)}
      />
      <DownloadProgressLine progress={download} name="Trivy's database" route={TRIVY_DB_ROUTE} onCancelled={onChanged} testid="scanner-trivy-db-download" />
      {trivy.selected && canDownloadNow(stage, download, !db.installed) && !db.blocked ? (
        <DownloadNowButton
          label={`Download now (about ${db.approx_download_mb} MB)`}
          route={TRIVY_DB_ROUTE}
          body={{ accept: true }}
          onChanged={onChanged}
          testid="scanner-trivy-db-download-now"
        />
      ) : null}
      {trivy.selected && stage === "waiting" && (
        <AcceptControl
          testid="scanner-trivy-db-accept-open"
          open="Download Trivy's database..."
          title="Download Trivy's vulnerability database?"
          subtitle={`About ${db.approx_download_mb} MB from ${db.source}, about ${db.approx_disk_mb} MB on disk`}
          text={db.text}
          note="Recorded once, on this machine, with the time. The same accept is `observer security scan trivy-db accept`."
          acceptLabel={trivyDBAcceptLabel(db)}
          route={TRIVY_DB_ROUTE}
          body={{ accept: true }}
          onChanged={onChanged}
        />
      )}
    </div>
  );
}

/**
 * ExploitDataRow is the exploit data's state (CISA KEV and FIRST EPSS):
 * each kind installed or why it is unavailable (never "not exploited"),
 * then the citation lines the daemon set: FIRST's EPSS citation only while
 * the EPSS data is available, the KEV source line only while the KEV data
 * is. No CISA logo or other branding.
 */
function ExploitDataRow({ exploit }: { exploit: ScannerExploitStatus }) {
  return (
    <div className="space-y-1 border-t border-line-1 pt-3 text-[12.5px]" data-testid="scanner-exploit-data">
      <div className="text-fg-2">Exploit data</div>
      {(exploit.kinds ?? []).map((k) => (
        <div key={k.kind} className="flex flex-wrap items-center gap-2">
          <Pill variant={k.available ? "success" : "neutral"}>{k.available ? "installed" : "unavailable"}</Pill>
          <span className="text-fg-3">{exploitKindLine(k)}</span>
        </div>
      ))}
      {exploitCitations(exploit).map((c) => (
        <p key={c} className="m-0 text-[12px] text-fg-3" data-testid="scanner-exploit-citation">
          {c}
        </p>
      ))}
    </div>
  );
}
