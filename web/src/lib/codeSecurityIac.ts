// codeSecurityIac is the pure half of the Code security page's IaC scanners
// card (components security.scan.trivy and security.scan.kics, lane
// GATES-SEC; dashboard CLI parity plan B-CS2,
// docs/plans/dashboard-cli-parity-plan-2026-11-06.md): each selected
// engine's guided install behind a confirm dialog that states the pin, the
// download size and the consent text before anything is downloaded, the
// dashboard form of `observer security iac install --engine <id>`.
//
// GET /api/security/iac/install answers the engines and a confirm token;
// POST {engine, sha256} records the consent for the pin the dialog showed
// and installs, and a pin that changed since is refused (409) with the new
// one. The route is owner-local, and the accept is the developer's, never an
// agent's (guard rule R-165 denies the route). The install runs in the
// background: the row's `download` says how many megabytes arrived and a
// POST {engine, cancel: true} stops it (the engine installed before, if any,
// stays as it was). Copy rule: no em dashes.

import type { DownloadProgress } from "./downloadProgress.ts";
import { splitReasonCode } from "./scannerProblems.ts";

/** The route the card reads and posts to. */
export const IAC_INSTALL_ROUTE = "/api/security/iac/install";

/** One IaC engine as the route answers it (dashapi.IaCScannerRow). */
export type IaCEngineRow = {
  component: string;
  driver: string;
  kind: string;
  compiled: boolean;
  platform: string;
  beta: boolean;
  note: string;
  labels: string[];
  selected: boolean;
  install_pin?: string;
  install_bytes?: number;
  install_consent?: string;
  install_blocked?: string;
  /** The blocked reason's code (lib/codeSecurityFixes family engine). */
  install_blocked_code?: string;
  installed: boolean;
  /** The install's download; absent before the first one. */
  download?: DownloadProgress;
  /** The daemon's operating system (Go's GOOS: linux, darwin, windows). */
  os?: string;
  /** The folder Observer reads the engine from, for an engine whose vendor
   *  publishes no release to install (a build from source goes there). */
  self_build_dir?: string;
  /** The engine's local allow_unpinned key is on. */
  unpinned_allowed?: boolean;
};

/** GET /api/security/iac/install. */
export type IaCInstallResponse = { engines: IaCEngineRow[] | null; confirm_token?: string };

/** An engine's install state on the card. */
export type IaCStage = "installing" | "installed" | "waiting" | "blocked" | "unavailable";

const ENGINE_NAMES: Readonly<Record<string, string>> = { trivy: "Trivy", kics: "KICS" };

/** iacEngineName is the engine's name in a sentence. */
export function iacEngineName(driver: string): string {
  return ENGINE_NAMES[driver] ?? driver;
}

/** iacShownEngines are the engines the card lists: in this build and
 *  selected (an engine that is off is turned on with its switch above, and
 *  nothing about it is read until then). */
export function iacShownEngines(r: IaCInstallResponse | null | undefined): IaCEngineRow[] {
  return (r?.engines ?? []).filter((e) => e.compiled && e.selected);
}

// IAC_STAGE_RULES: walked top-down, the first row that holds decides.
const IAC_STAGE_RULES: readonly { when: (e: IaCEngineRow) => boolean; stage: IaCStage }[] = [
  { when: (e) => e.download?.state === "running", stage: "installing" },
  { when: (e) => e.installed, stage: "installed" },
  { when: (e) => !!e.install_blocked, stage: "blocked" },
  { when: (e) => !!e.install_pin, stage: "waiting" },
  { when: () => true, stage: "unavailable" },
];

/** iacStage is an engine's install state. */
export function iacStage(e: IaCEngineRow): IaCStage {
  return IAC_STAGE_RULES.find((r) => r.when(e))?.stage ?? "unavailable";
}

/** iacMB renders bytes as "about N MB" ("less than 1 MB", "an unknown amount"). */
export function iacMB(n: number | undefined): string {
  if (!n || n <= 0) return "an unknown amount";
  if (n < 1_000_000) return "less than 1 MB";
  return `about ${Math.round(n / 1_000_000)} MB`;
}

/** iacStageLine is the card's one line for an engine. */
export function iacStageLine(e: IaCEngineRow): string {
  const name = iacEngineName(e.driver);
  switch (iacStage(e)) {
    case "installing":
      return `Installing ${name}: the pinned release is downloaded, then checked before it is used.`;
    case "installed":
      return e.note || `${name} is installed.`;
    case "blocked":
      return `${name} cannot be installed here: ${e.install_blocked}.`;
    case "waiting":
      return `${name} is not installed: no process starts and projects read not scanned. Install the pinned release (${iacMB(e.install_bytes)} download).`;
    default:
      return e.note || `${name} is not installed, and no guided install applies here.`;
  }
}

/** iacBlockedCode is a blocked engine's reason code: the route's own field,
 *  or the code its words end with (an older daemon). */
export function iacBlockedCode(e: IaCEngineRow): string {
  return e.install_blocked_code || splitReasonCode(e.install_blocked).code;
}

/** iacInstallBody is the POST body for the pin the dialog showed, or null
 *  when there is no pin to accept. */
export function iacInstallBody(e: IaCEngineRow, seenPin: string): { engine: string; sha256: string } | null {
  if (!seenPin || iacStage(e) !== "waiting") return null;
  return { engine: e.driver, sha256: seenPin };
}

/** iacPinChanged reports that the pin the route now answers is not the one
 *  the dialog showed. */
export function iacPinChanged(e: IaCEngineRow | undefined, seenPin: string): boolean {
  return !!seenPin && !!e?.install_pin && e.install_pin !== seenPin;
}

/** iacErrorText is a refused POST's message: the route's detail when its
 *  body is JSON ({"error","detail"}), else the text, else the status. */
export function iacErrorText(text: string, status: number): string {
  try {
    const v = JSON.parse(text) as { detail?: unknown; error?: unknown };
    if (typeof v.detail === "string" && v.detail) return v.detail;
    if (typeof v.error === "string" && v.error) return v.error;
  } catch {
    // Not JSON: the text itself.
  }
  return text.trim() || `HTTP ${status}`;
}

/** KICS_VERSION is the KICS release Observer's checks are pinned to. */
export const KICS_VERSION = "2.2.0";

/** KICS_INSTALL_PAGE is the vendor's install page for that release. */
export const KICS_INSTALL_PAGE = `https://github.com/Checkmarx/kics/blob/v${KICS_VERSION}/docs/getting-started.md`;

/** KICS_ALLOW_COMMAND turns on the local key without which Observer refuses
 *  a KICS that no pinned release vouches for (a build from source is one).
 *  Typed into a terminal, never run. */
export const KICS_ALLOW_COMMAND = "observer config set security.scan.kics.allow_unpinned true";

/** posixQuote is s in single quotes for a POSIX shell. */
function posixQuote(s: string): string {
  return `'${s.split("'").join(`'\\''`)}'`;
}

/** psQuote is s in single quotes for PowerShell. */
function psQuote(s: string): string {
  return `'${s.split("'").join("''")}'`;
}

/** kicsBuildCommand is a build of KICS from its source, as the vendor's
 *  install page describes (git clone, go mod vendor, go build), that puts
 *  the program and its rules (the assets folder, as the vendor's own image
 *  does) in `dir`, the folder Observer reads KICS from. PowerShell on
 *  Windows (the plain shell a dashboard terminal starts there), a POSIX
 *  shell elsewhere. Empty without a folder. Typed in, never run. */
export function kicsBuildCommand(os: string | undefined, dir: string | undefined): string {
  if (!dir) return "";
  const repo = "https://github.com/Checkmarx/kics.git";
  const clone = `git clone --depth 1 --branch v${KICS_VERSION} ${repo}`;
  if (os === "windows") {
    const d = psQuote(dir);
    const exe = psQuote(`${dir}\\kics.exe`);
    return `${clone} $HOME\\kics-src; cd $HOME\\kics-src; go mod vendor; New-Item -ItemType Directory -Force ${d} | Out-Null; go build -o ${exe} cmd/console/main.go; Copy-Item -Recurse -Force assets ${d}`;
  }
  const d = posixQuote(dir);
  const bin = posixQuote(`${dir}/kics`);
  return `${clone} ~/kics-src && cd ~/kics-src && go mod vendor && mkdir -p ${d} && go build -o ${bin} cmd/console/main.go && cp -R assets ${d}/`;
}

/** kicsCovered reports that Trivy is installed: it checks the same files,
 *  so KICS is optional and never counts as needing setup. */
export function kicsCovered(engines: readonly IaCEngineRow[] | null | undefined): boolean {
  return (engines ?? []).some((e) => e.driver === "trivy" && e.compiled && e.selected && e.installed);
}
