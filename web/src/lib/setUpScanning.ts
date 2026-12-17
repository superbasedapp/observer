// setUpScanning is the pure half of the Scanners tab's "Set up scanning"
// step (lane S1b): one panel over everything this machine downloads to scan,
// the scan engines (Opengrep for code rules, Trivy and KICS for
// infrastructure files, osv-scanner for dependencies) and the vulnerability
// databases (the OSV databases, the OS release databases, Trivy's database),
// that installs the ticked ones in turn through the same owner-local routes
// their own cards use. Each item keeps its own tick (on by default when it
// is missing and can be installed), its own size and its own accept text,
// shown beside the tick; the accept is recorded when the person presses the
// button, with each route's confirm token (an agent can never give one:
// guard rule R-165). It sends exactly the pins the panel showed; a pin that
// changed since is refused, so nothing is installed that the developer did
// not see. On a managed machine the engines come from the organization's
// own server and the databases from its mirror.
//
// The panel lists only what is switched on (the switches card turns a
// scanner on), and says plainly what is missing; "not installed" never reads
// as clean. KICS publishes no release programs, so Observer installs it
// only from an organization's mirror that carries it; elsewhere the panel
// says so with the vendor's install page and a switch to turn KICS off
// (Trivy checks the same files). Copy rule: no em dashes.

import { iacBlockedCode, kicsCovered, type IaCEngineRow, type IaCInstallResponse } from "./codeSecurityIac.ts";
import type { DownloadProgress } from "./downloadProgress.ts";
import type { OpengrepResponse } from "./opengrepCard.ts";
import type { OSVScannerResponse } from "./osvScannerInstall.ts";
import type { ScannerDBResponse, ScannerDBStatus, ScannerOSDBStatus, ScannerTrivyDBResponse, ScannerTrivyDBStatus } from "./scannerDB.ts";
import { splitReasonCode } from "./scannerProblems.ts";

/** The routes the items use (each GET mints its confirm token). */
export const SETUP_ROUTES = {
  code: "/api/security/code/install",
  iac: "/api/security/iac/install",
  osv: "/api/security/scanners/osv-scanner",
  db: "/api/security/scanners/db",
  trivydb: "/api/security/scanners/trivydb",
} as const;

/** The items, in the order the panel lists and installs them. */
export type SetUpItemId = "opengrep" | "trivy" | "kics" | "osv-scanner" | "osv-db" | "os-db" | "trivy-db";

/** The state of one item on the panel. "accepted": the accept is given and
 *  nothing downloads now; "managed": the organization's mirror supplies it. */
export type SetUpState = "installed" | "installing" | "missing" | "blocked" | "off" | "accepted" | "managed";

/** One item's row. */
export type SetUpItem = {
  id: SetUpItemId;
  name: string;
  /** What it checks, in a sentence. */
  what: string;
  kind: "engine" | "database";
  /** The name takes a plural verb ("The OSV databases are"). */
  plural?: boolean;
  state: SetUpState;
  /** The pin (sha256) an engine's install sends. */
  pin?: string;
  version?: string;
  /** What the download comes to; approx marks an estimate. */
  bytes?: number;
  approx?: boolean;
  /** The accept text, shown beside the tick (absent once accepted). */
  consent?: string;
  /** When the accept was given (a database whose accept is on record). */
  acceptedNote?: string;
  /** A line under the item in the dialog. */
  note?: string;
  /** Why it cannot be installed here, and its code (lib/codeSecurityFixes family engine). */
  blocked?: string;
  blockedCode?: string;
  /** The organization's server is the source. */
  managed: boolean;
  download?: DownloadProgress;
  /** For an engine whose vendor publishes no release to install: the
   *  daemon's OS, the folder a build from source goes to, and whether the
   *  local allow_unpinned key is on (lib/codeSecurityIac kicsBuildCommand). */
  selfBuild?: { os?: string; dir: string; unpinnedAllowed: boolean };
  /** The scanner that already checks the same files (installed), so this
   *  one is optional and never counts as needing setup. */
  coveredBy?: string;
};

/** What the panel reads: each route's answer (null or absent when the route
 *  did not answer: the module is not in this build, it is off, or it
 *  failed). `deps` is false when no dependency driver is selected. */
export type SetUpSources = {
  code?: OpengrepResponse | null;
  iac?: IaCInstallResponse | null;
  osv?: OSVScannerResponse | null;
  db?: ScannerDBResponse | null;
  deps?: boolean;
};

const ENGINE_WHAT = {
  opengrep: "code rules",
  trivy: "infrastructure files (Terraform, Kubernetes, Docker)",
  kics: "infrastructure files",
  "osv-scanner": "dependencies",
} as const;

/** aboutBytes reads "about 58 MB" as bytes (0 when it says no number). */
export function aboutBytes(about: string | undefined): number {
  const m = /([\d.]+)\s*MB/i.exec(about ?? "");
  return m ? Math.round(Number(m[1]) * 1_000_000) : 0;
}

function acceptedOn(s: { accepted_at?: string; accepted_on?: string }): string {
  const when = s.accepted_at ? new Date(s.accepted_at).toLocaleString() : "";
  return `You accepted this${when ? ` on ${when}` : ""}${s.accepted_on ? ` (${s.accepted_on})` : ""}; pressing the button downloads it now.`;
}

function iacItem(id: "trivy" | "kics", e: IaCEngineRow, managed: boolean): SetUpItem {
  const running = e.download?.state === "running";
  let state: SetUpState = "missing";
  if (!e.selected) state = "off";
  else if (running) state = "installing";
  else if (e.installed) state = "installed";
  else if (e.install_blocked || !e.install_pin) state = "blocked";
  const code = iacBlockedCode(e);
  return {
    id,
    name: id === "trivy" ? "Trivy" : "KICS",
    what: ENGINE_WHAT[id],
    kind: "engine",
    state,
    pin: e.install_pin,
    bytes: e.install_bytes,
    consent: e.install_consent,
    blocked: state === "blocked" ? splitReasonCode(e.install_blocked ?? e.note).words || "no guided install applies here" : undefined,
    blockedCode: state === "blocked" ? code : undefined,
    managed,
    download: e.download,
    selfBuild: e.self_build_dir ? { os: e.os, dir: e.self_build_dir, unpinnedAllowed: !!e.unpinned_allowed } : undefined,
  };
}

function opengrepItem(s: OpengrepResponse["status"]): SetUpItem {
  let state: SetUpState = "missing";
  if (!s.selected) state = "off";
  else if (s.installing || s.download?.state === "running") state = "installing";
  else if (s.installed) state = "installed";
  else if (s.blocked) state = "blocked";
  return {
    id: "opengrep",
    name: "Opengrep",
    what: ENGINE_WHAT.opengrep,
    kind: "engine",
    state,
    pin: s.sha256,
    version: s.version,
    bytes: s.download_bytes,
    consent: s.managed ? `Your organization installs Opengrep ${s.version ?? ""} from its own server; Observer checks it against your organization's signed engine list.` : s.consent_text,
    blocked: state === "blocked" ? splitReasonCode(s.blocked_text ?? s.blocked).words : undefined,
    blockedCode: state === "blocked" ? s.blocked : undefined,
    managed: s.managed,
    download: s.download,
  };
}

function osvScannerItem(o: OSVScannerResponse["status"], managed: boolean): SetUpItem {
  let state: SetUpState = "missing";
  if (o.installing || o.download?.state === "running") state = "installing";
  else if (o.installed) state = "installed";
  else if (o.blocked || !o.sha256) state = "blocked";
  // The route's bytes is the download's cap, not its size: the size is
  // the one the accept text names ("about 58 MB").
  return {
    id: "osv-scanner",
    name: "osv-scanner",
    what: ENGINE_WHAT["osv-scanner"],
    kind: "engine",
    state,
    pin: o.sha256,
    version: o.version,
    bytes: aboutBytes(o.about),
    approx: true,
    consent: o.consent_text,
    blocked: state === "blocked" ? splitReasonCode(o.blocked || "osv-scanner has no pinned download for this machine").words : undefined,
    blockedCode: state === "blocked" ? o.blocked_code : undefined,
    managed,
    download: o.download,
  };
}

function osvDBItem(db: ScannerDBStatus): SetUpItem {
  let state: SetUpState = "missing";
  if (db.managed) state = "managed";
  else if (db.download?.state === "running") state = "installing";
  else if (db.accepted && db.installed > 0) state = "installed";
  else if (db.accepted && db.blocked) state = "blocked";
  return {
    id: "osv-db",
    name: "The OSV vulnerability databases",
    what: "dependencies",
    kind: "database",
    plural: true,
    state,
    bytes: db.installed > 0 ? undefined : db.approx_mb * 1_000_000,
    approx: true,
    consent: db.accepted ? undefined : db.text,
    acceptedNote: db.accepted ? acceptedOn(db) : undefined,
    note: `From ${db.source}; afterwards the refreshes are automatic.`,
    blocked: state === "blocked" ? splitReasonCode(db.blocked).words : undefined,
    managed: db.managed,
    download: db.download,
  };
}

function osDBItem(os: ScannerOSDBStatus): SetUpItem {
  let state: SetUpState = "missing";
  if (os.managed) state = "managed";
  else if (os.download?.state === "running") state = "installing";
  else if (os.accepted) state = (os.installed ?? []).length > 0 ? "installed" : "accepted";
  const sizes = (os.sizes ?? []).map((d) => `${d.name} up to ${d.approx_mb} MB`).join(", ");
  return {
    id: "os-db",
    name: "The OS release databases",
    what: "container image OS packages",
    kind: "database",
    plural: true,
    state,
    consent: os.accepted ? undefined : os.text,
    note: `Nothing downloads now: each release downloads, from ${os.source} only, when an image scan needs it${sizes ? ` (${sizes})` : ""}.`,
    managed: os.managed,
    download: os.download,
  };
}

function trivyDBItem(tdb: ScannerTrivyDBStatus): SetUpItem {
  let state: SetUpState = "missing";
  if (tdb.managed) state = "managed";
  else if (tdb.download?.state === "running") state = "installing";
  else if (tdb.accepted && tdb.installed) state = "installed";
  else if (tdb.accepted && tdb.blocked) state = "blocked";
  return {
    id: "trivy-db",
    name: "Trivy's vulnerability database",
    what: "container images scanned with Trivy",
    kind: "database",
    state,
    bytes: tdb.approx_download_mb * 1_000_000,
    approx: true,
    consent: tdb.accepted ? undefined : tdb.text,
    acceptedNote: tdb.accepted ? acceptedOn(tdb) : undefined,
    note: `From ${tdb.source}, about ${tdb.approx_disk_mb} MB on disk; afterwards the refreshes are automatic.`,
    blocked: state === "blocked" ? splitReasonCode(tdb.blocked).words : undefined,
    managed: tdb.managed,
    download: tdb.download,
  };
}

/** setUpItems are the panel's rows from the routes' answers, in order. */
export function setUpItems(src: SetUpSources): SetUpItem[] {
  const out: SetUpItem[] = [];
  const s = src.code?.status;
  const managed = s?.managed ?? src.db?.status?.managed ?? false;
  if (s) out.push(opengrepItem(s));
  const engines = (src.iac?.engines ?? []).filter((e) => e.compiled);
  const t = engines.find((e) => e.driver === "trivy");
  if (t) out.push(iacItem("trivy", t, managed));
  // KICS only while it is on: off, there is nothing to say about it. With
  // Trivy installed (it checks the same files) KICS is optional.
  const k = engines.find((e) => e.driver === "kics");
  if (k?.selected) out.push({ ...iacItem("kics", k, managed), coveredBy: kicsCovered(engines) ? "Trivy" : undefined });
  if (src.deps === false) return out;
  if (src.osv?.status) out.push(osvScannerItem(src.osv.status, managed));
  const db = src.db?.status;
  const lookup = db?.lookup;
  // The language databases only where the lookup posture downloads them.
  if (db && (!lookup || lookup.managed || lookup.mode === "local" || lookup.mode === "both")) out.push(osvDBItem(db));
  if (db?.os) out.push(osDBItem(db.os));
  if (db?.image?.trivy?.selected) out.push(trivyDBItem(db.image.trivy.db));
  return out;
}

/** setUpTickable reports an item the button can install: missing, and for
 *  an engine with a pin to send. */
export function setUpTickable(e: SetUpItem): boolean {
  return e.state === "missing" && (e.kind === "database" || !!e.pin);
}

/** setUpMissing are the items the one button offers (each ticked by default). */
export function setUpMissing(items: SetUpItem[]): SetUpItem[] {
  return items.filter(setUpTickable);
}

/** setUpTotalBytes is the download of the items (an estimate when any is). */
export function setUpTotalBytes(items: SetUpItem[]): { bytes: number; approx: boolean } {
  let bytes = 0;
  let approx = false;
  for (const e of items) {
    bytes += e.bytes ?? 0;
    if (e.approx && (e.bytes ?? 0) > 0) approx = true;
  }
  return { bytes, approx };
}

/** setUpSizeWords is an item's size in the dialog (decimal MB). */
export function setUpSizeWords(e: SetUpItem): string {
  if (e.id === "os-db") return "downloads when needed";
  if (!e.bytes || e.bytes <= 0) return "size not known";
  if (e.bytes < 1_000_000) return "less than 1 MB";
  return `${e.approx ? "about " : ""}${Math.round(e.bytes / 1_000_000)} MB`;
}

/** setUpLine is one item's line on the panel. */
export function setUpLine(e: SetUpItem): string {
  const is = e.plural ? "are" : "is";
  if (e.coveredBy && e.state === "missing") {
    return `${e.name} is not installed. ${e.coveredBy} is installed and checks the same files, so ${e.name} is optional.`;
  }
  switch (e.state) {
    case "installed":
      return `${e.name} ${is} installed for ${e.what}.`;
    case "installing":
      return `${e.name} ${is} downloading.`;
    case "accepted":
      return `${e.name}: accepted. Each release downloads when an image scan needs it.`;
    case "managed":
      return `${e.name} come${e.plural ? "" : "s"} from your organization's server.`;
    case "blocked":
      return `${e.name} cannot be installed here: ${e.blocked ?? "no install applies"}. ${e.plural ? "Their" : "Its"} checks read not scanned, never clean.`;
    case "off":
      return `${e.name} is off. Turn it on with its switch below to check ${e.what}.`;
    default:
      if (e.kind === "database") {
        return e.acceptedNote
          ? `${e.name} ${is} accepted but not downloaded, so ${e.what} read not scanned until ${e.plural ? "they are" : "it is"}.`
          : `${e.name} ${is} not downloaded, so ${e.what} read not scanned until you accept the download.`;
      }
      return `${e.name} ${is} not installed, so ${e.what} read not scanned until it is.${e.managed ? " It comes from your organization's server." : ""}`;
  }
}

/** The setup row each scanner is set up from, by run driver or scan step
 *  id (lib/scannerProblems names drivers and steps the same way). */
const SETUP_ROW_OF: Readonly<Record<string, SetUpItemId>> = {
  code: "opengrep",
  opengrep: "opengrep",
  "iac.trivy": "trivy",
  trivy: "trivy",
  "trivy-config": "trivy",
  "iac.kics": "kics",
  kics: "kics",
  osv: "osv-scanner",
};

/** SETUP_SECTION is the Scanners tab's "Set up scanning" section. */
export const SETUP_SECTION = "cs-scanners-setup";

/** setUpAnchorId is one setup row's element id. */
export function setUpAnchorId(id: SetUpItemId): string {
  return `${SETUP_SECTION}-${id}`;
}

/** setUpAnchorFor is where a "needs setup" count points: the one setup
 *  row that fixes every scanner it counts, else the setup section. */
export function setUpAnchorFor(drivers: readonly string[]): string {
  const rows = new Set(drivers.map((d) => SETUP_ROW_OF[d] ?? ""));
  const [one] = [...rows];
  return rows.size === 1 && one ? setUpAnchorId(one) : SETUP_SECTION;
}

/** setUpRouteOf is the route an item's install, accept and cancel use. */
export function setUpRouteOf(id: SetUpItemId): string {
  switch (id) {
    case "opengrep":
      return SETUP_ROUTES.code;
    case "trivy":
    case "kics":
      return SETUP_ROUTES.iac;
    case "osv-scanner":
      return SETUP_ROUTES.osv;
    case "trivy-db":
      return SETUP_ROUTES.trivydb;
    default:
      return SETUP_ROUTES.db;
  }
}

/** setUpPostFor is the route and body that install (or accept and download)
 *  one item, with the pin the panel showed. */
export function setUpPostFor(e: SetUpItem): { route: string; body: Record<string, unknown> } {
  const route = setUpRouteOf(e.id);
  switch (e.id) {
    case "opengrep":
      return { route, body: { install: true, sha256: e.pin } };
    case "trivy":
    case "kics":
      return { route, body: { engine: e.id, sha256: e.pin } };
    case "osv-scanner":
      return { route, body: { sha256: e.pin } };
    case "os-db":
      return { route, body: { os: true } };
    default:
      return { route, body: { accept: true } };
  }
}

/** setUpCancelExtra names an item's download on a route that has several. */
export function setUpCancelExtra(id: SetUpItemId): Record<string, unknown> | undefined {
  if (id === "trivy" || id === "kics") return { engine: id };
  if (id === "os-db") return { os: true };
  return undefined;
}

/** setUpItemFrom finds one item in its own route's answer (the dialog reads
 *  that route alone while the item downloads). */
export function setUpItemFrom(id: SetUpItemId, body: unknown): SetUpItem | undefined {
  switch (id) {
    case "opengrep": {
      const st = (body as OpengrepResponse | null)?.status;
      return st ? opengrepItem(st) : undefined;
    }
    case "trivy":
    case "kics": {
      const e = ((body as IaCInstallResponse | null)?.engines ?? []).find((x) => x.driver === id && x.compiled);
      return e ? iacItem(id, e, false) : undefined;
    }
    case "osv-scanner": {
      const st = (body as OSVScannerResponse | null)?.status;
      return st ? osvScannerItem(st, false) : undefined;
    }
    case "trivy-db": {
      const tr = (body as ScannerTrivyDBResponse | null)?.status?.trivy;
      return tr ? trivyDBItem(tr.db) : undefined;
    }
    case "os-db": {
      const os = (body as ScannerDBResponse | null)?.status?.os;
      return os ? osDBItem(os) : undefined;
    }
    default: {
      const db = (body as ScannerDBResponse | null)?.status;
      return db ? osvDBItem(db) : undefined;
    }
  }
}

/** setUpPinChanged reports that the route now answers another pin for an
 *  engine than the one the panel showed. */
export function setUpPinChanged(shown: SetUpItem, now: SetUpItem | undefined): boolean {
  return !!now && now.state === "missing" && !!now.pin && !!shown.pin && now.pin.toLowerCase() !== shown.pin.toLowerCase();
}

/** The outcome of one item the button ran. */
export type SetUpOutcome = "waiting" | "running" | "done" | "recorded" | "cancelled" | "failed" | "skipped";

/** setUpOutcomeOf reads an item's download after its POST: still running,
 *  finished, cancelled or failed; `before` is the download it had before the
 *  POST (a job that did not change means the POST started none: an accept
 *  alone was recorded). */
export function setUpOutcomeOf(before: DownloadProgress | undefined, now: DownloadProgress | undefined): SetUpOutcome {
  if (!now || (before && before.started_at === now.started_at && before.state === now.state && now.state !== "running")) return "recorded";
  switch (now.state) {
    case "running":
      return "running";
    case "cancelled":
      return "cancelled";
    case "failed":
      return "failed";
    default:
      return "done";
  }
}
