import test from "node:test";
import assert from "node:assert/strict";
import { aboutBytes, setUpAnchorFor, setUpItemFrom, setUpItems, setUpLine, setUpMissing, setUpOutcomeOf, setUpPostFor, setUpTotalBytes } from "./setUpScanning.ts";
import { kicsBuildCommand } from "./codeSecurityIac.ts";
import type { OpengrepResponse } from "./opengrepCard.ts";
import type { IaCInstallResponse } from "./codeSecurityIac.ts";
import type { OSVScannerResponse } from "./osvScannerInstall.ts";
import type { ScannerDBResponse } from "./scannerDB.ts";
import type { DownloadProgress } from "./downloadProgress.ts";

const code = (over: Partial<OpengrepResponse["status"]>): OpengrepResponse => ({
  status: { selected: true, managed: true, consented: false, installed: false, installing: false, post_write: true, commit_diff: true, schedule_hours: 0, sha256: "aa", version: "1.30.1", download_bytes: 46_600_000, ...over },
});
type Engine = NonNullable<IaCInstallResponse["engines"]>[number];
const iac = (over: Partial<Engine>, kics: Partial<Engine> = {}): IaCInstallResponse => ({
  engines: [
    { component: "security.scan.trivy", driver: "trivy", kind: "process", compiled: true, platform: "untested", beta: true, note: "", labels: [], selected: true, installed: false, install_pin: "bb", install_bytes: 50_000_000, ...over },
    { component: "security.scan.kics", driver: "kics", kind: "process", compiled: true, platform: "untested", beta: true, note: "", labels: [], selected: true, installed: false, install_blocked: "KICS publishes no release binaries (no_vendor_release)", install_blocked_code: "no_vendor_release", ...kics },
  ],
});
const osv = (over: Partial<OSVScannerResponse["status"]> = {}): OSVScannerResponse => ({
  status: { version: "2.3.5", sha256: "cc", about: "about 58 MB", installed: false, installing: false, consent_text: "Downloads osv-scanner", ...over },
});
const db = (over: Partial<ScannerDBResponse["status"]> = {}): ScannerDBResponse => ({
  status: {
    accepted: false,
    approx_mb: 300,
    source: "superbased.app",
    text: "Downloads the OSV databases",
    managed: false,
    installed: 0,
    os: { accepted: false, text: "Downloads OS releases", source: "superbased.app", sizes: [{ name: "Debian", approx_mb: 40 }], managed: false, installed: [], disk_bytes: 0 },
    image: {
      driver: "trivy",
      default: "scalibr",
      choices: ["scalibr", "trivy"],
      scalibr_compiled: true,
      trivy_compiled: true,
      trivy: { selected: true, installed: true, pinned: true, tested_version: "0.69.3", db: { accepted: false, text: "Downloads Trivy's database", source: "mirror.gcr.io", approx_download_mb: 80, approx_disk_mb: 600, managed: false, installed: false } },
    },
    ...over,
  },
});
const job = (over: Partial<DownloadProgress>): DownloadProgress => ({ id: "x", state: "running", done_bytes: 0, started_at: "2026-12-15T10:00:00Z", ...over });

test("the dialog offers every missing item, each with its own route and the pin it showed, and never KICS from the vendor", () => {
  const items = setUpItems({ code: code({}), iac: iac({}), osv: osv(), db: db(), deps: true });
  assert.deepEqual(items.map((e) => e.id), ["opengrep", "trivy", "kics", "osv-scanner", "osv-db", "os-db", "trivy-db"]);
  const missing = setUpMissing(items);
  assert.deepEqual(
    missing.map((e) => setUpPostFor(e)),
    [
      { route: "/api/security/code/install", body: { install: true, sha256: "aa" } },
      { route: "/api/security/iac/install", body: { engine: "trivy", sha256: "bb" } },
      { route: "/api/security/scanners/osv-scanner", body: { sha256: "cc" } },
      { route: "/api/security/scanners/db", body: { accept: true } },
      { route: "/api/security/scanners/db", body: { os: true } },
      { route: "/api/security/scanners/trivydb", body: { accept: true } },
    ],
  );
  // Each accept's own text rides beside its tick.
  assert.equal(missing.find((e) => e.id === "osv-db")?.consent, "Downloads the OSV databases");
  assert.equal(missing.find((e) => e.id === "trivy-db")?.consent, "Downloads Trivy's database");
  const kics = items.find((e) => e.id === "kics");
  assert.equal(kics?.state, "blocked");
  assert.equal(kics?.blockedCode, "no_vendor_release");
  // 46.6 + 50 + 58 + 300 + 80 MB, an estimate since the databases are.
  assert.deepEqual(setUpTotalBytes(missing), { bytes: 534_600_000, approx: true });
});

test("KICS from an organization's mirror that carries it is an item; KICS that is off is not listed", () => {
  const mirrored = setUpItems({ iac: iac({}, { install_blocked: undefined, install_blocked_code: undefined, install_pin: "dd", install_bytes: 30_000_000 }) });
  assert.deepEqual(setUpPostFor(mirrored.find((e) => e.id === "kics")!), { route: "/api/security/iac/install", body: { engine: "kics", sha256: "dd" } });
  assert.equal(setUpItems({ iac: iac({}, { selected: false }) }).some((e) => e.id === "kics"), false);
});

test("an installed, blocked or off item is not installed again, and not checked never reads as clean", () => {
  const rows = setUpItems({ code: code({ installed: true }), iac: iac({ install_pin: undefined, install_blocked: "the org's floors do not allow this source (scanner_source_not_allowed)" }) });
  assert.deepEqual(setUpMissing(rows), []);
  assert.deepEqual(rows.map((e) => e.state), ["installed", "blocked", "blocked"]);
  assert.equal(rows[1].blockedCode, "scanner_source_not_allowed");
  assert.match(setUpLine(rows[1]), /read not scanned, never clean/);
  assert.equal(setUpItems({ iac: iac({ selected: false }) })[0].state, "off");
  // A cancelled download is not installed.
  const cancelled = setUpItems({ code: code({ download: job({ state: "cancelled", done_bytes: 10 }) }) })[0];
  assert.equal(cancelled.state, "missing");
});

test("no dependency driver selected lists no dependency item; a managed node's databases come from its mirror", () => {
  assert.deepEqual(setUpItems({ osv: osv(), db: db(), deps: false }).map((e) => e.id), []);
  const managed = setUpItems({ db: db({ managed: true, os: { ...db().status.os!, managed: true } }) });
  assert.deepEqual(managed.map((e) => e.state), ["managed", "managed", "missing"]);
  assert.deepEqual(setUpMissing(managed).map((e) => e.id), ["trivy-db"]);
});

test("an accepted database that is not downloaded is offered again without its accept text", () => {
  const items = setUpItems({ db: db({ accepted: true, accepted_at: "2026-12-01T00:00:00Z", accepted_on: "dashboard" }) });
  const osvdb = items.find((e) => e.id === "osv-db")!;
  assert.equal(osvdb.state, "missing");
  assert.equal(osvdb.consent, undefined);
  assert.match(osvdb.acceptedNote ?? "", /You accepted this/);
  assert.match(setUpLine(osvdb), /accepted but not downloaded/);
});

test("a running download makes the item downloading, read from its own route", () => {
  const body = db({ download: job({ id: "osv-db", done_bytes: 41_000_000, total_bytes: 300_000_000, approx: true }) });
  assert.equal(setUpItemFrom("osv-db", body)?.state, "installing");
  assert.equal(setUpItemFrom("osv-db", body)?.download?.done_bytes, 41_000_000);
  assert.equal(setUpItemFrom("trivy-db", { status: db().status.image })?.id, "trivy-db");
  assert.equal(setUpItemFrom("kics", iac({}))?.blockedCode, "no_vendor_release");
});

test("the outcome after a POST: a new job's state, or an accept recorded with no job", () => {
  const before = job({ state: "cancelled" });
  assert.equal(setUpOutcomeOf(before, before), "recorded");
  assert.equal(setUpOutcomeOf(undefined, undefined), "recorded");
  assert.equal(setUpOutcomeOf(before, job({ started_at: "2026-12-15T11:00:00Z" })), "running");
  assert.equal(setUpOutcomeOf(undefined, job({ state: "done" })), "done");
  assert.equal(setUpOutcomeOf(before, job({ started_at: "2026-12-15T11:00:00Z", state: "cancelled" })), "cancelled");
  assert.equal(setUpOutcomeOf(job({}), job({ state: "failed" })), "failed");
});

test("aboutBytes reads the route's size words", () => {
  assert.equal(aboutBytes("about 58 MB"), 58_000_000);
  assert.equal(aboutBytes(undefined), 0);
});

test("KICS is optional while Trivy is installed; its build goes to the folder Observer reads it from", () => {
  const dir = "/home/u/.cache/superbased-observer/scanners/kics/bin";
  const covered = setUpItems({ iac: iac({ installed: true }, { self_build_dir: dir, os: "linux" }) }).find((e) => e.id === "kics");
  assert.equal(covered?.coveredBy, "Trivy");
  assert.match(setUpLine({ ...covered!, state: "missing" }), /Trivy is installed and checks the same files, so KICS is optional/);
  assert.deepEqual(covered?.selfBuild, { os: "linux", dir, unpinnedAllowed: false });
  const alone = setUpItems({ iac: iac({}) }).find((e) => e.id === "kics");
  assert.equal(alone?.coveredBy, undefined);
  const posix = kicsBuildCommand("linux", dir);
  assert.match(posix, /^git clone --depth 1 --branch v2\.2\.0 https:\/\/github\.com\/Checkmarx\/kics\.git /);
  assert.ok(posix.includes(`go build -o '${dir}/kics' cmd/console/main.go`));
  assert.ok(posix.endsWith(`cp -R assets '${dir}'/`), "the rules go beside the program");
  assert.match(kicsBuildCommand("windows", "C:\\x"), /go build -o 'C:\\x\\kics\.exe' cmd\/console\/main\.go; Copy-Item -Recurse -Force assets 'C:\\x'$/);
  assert.equal(kicsBuildCommand("linux", ""), "", "no folder, no command");
});

test("a needs-setup count links to the one setup row that fixes it, else the setup section", () => {
  assert.equal(setUpAnchorFor(["code"]), "cs-scanners-setup-opengrep");
  assert.equal(setUpAnchorFor(["iac.trivy", "trivy"]), "cs-scanners-setup-trivy");
  assert.equal(setUpAnchorFor(["code", "iac.trivy"]), "cs-scanners-setup");
  assert.equal(setUpAnchorFor(["deps"]), "cs-scanners-setup");
  assert.equal(setUpAnchorFor([]), "cs-scanners-setup");
});
