//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_osv && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	extrunhost "github.com/marmutapp/superbased-observer/internal/extrun/host"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvscanner"
)

// security_assess_box_sca.go runs the existing osv-scanner driver inside the box (Q4,
// step sca). The driver is the one `observer security scan` uses, unchanged but for
// one narrowing (osvscanner.Env.Ecosystems): its flags, caps, per-ecosystem canary
// self-test and exit-code table are kept; only its runner is the box's
// (internal/boxexec).
//
// The vulnerability data is fetched on this machine, never in the box. Observer's own
// store already holds it (one-time accept, CRC32C and zip directory checked at
// install, deltas merged), osv-scanner reads it offline, and the scan box has no
// network. So the daemon uploads, from that store, the exports of only the ecosystems
// the project's files need (plus PyPI, which the daemon's own per-run sample uses),
// re-opens each zip directory first, and the box re-hashes each file after the upload.
// A needed ecosystem the store does not hold is the step's closed reason
// database_missing: the step is not run and never reads as clean.
//
// The program is the pinned osv-scanner build this machine already has, uploaded the
// way Opengrep is: hashed here against the pin, hashed again in the box.

// boxSCAIn is what one dependency step needs from the machine.
type boxSCAIn struct {
	// Installed is the path of osv-scanner on this machine, its digest the pinned one.
	Installed string
	Digest    string
	// Store is the data store the exports came from; Exports are the files to upload,
	// one per ecosystem, sorted by ecosystem.
	Store   osvdb.Store
	Exports []osvdb.ExportFile
}

// Ecosystems are the exports' ecosystem names.
func (in boxSCAIn) Ecosystems() []string {
	out := make([]string, 0, len(in.Exports))
	for _, e := range in.Exports {
		out = append(out, e.Ecosystem)
	}
	return out
}

// boxSCASampleEcosystem is the ecosystem of the daemon's own per-run dependency sample
// (secassess.BoxCanaryFor: a requirements.txt), so its data is always uploaded.
const boxSCASampleEcosystem = "PyPI"

// errBoxSCAData: a needed ecosystem has no usable data on this machine.
var errBoxSCAData = errors.New("the vulnerability data for an ecosystem the project needs is not installed on this machine")

// boxSCAEcosystemsOf names the ecosystems the project's files need data for: the one
// of each dependency file osv-scanner reads, and the sample's. Sorted, each once.
func boxSCAEcosystemsOf(files []sandboxremote.ManifestFile) []string {
	seen := map[string]bool{boxSCASampleEcosystem: true}
	for _, f := range files {
		if eco := osvscanner.LockfileEcosystem(path.Base(f.Path)); eco != "" {
			seen[eco] = true
		}
	}
	out := make([]string, 0, len(seen))
	for eco := range seen {
		out = append(out, eco)
	}
	sort.Strings(out)
	return out
}

// boxSCAData reads, from the store, the export of each wanted ecosystem. A missing or
// unusable one is returned in missing (sorted) and the step does not run.
func boxSCAData(st osvdb.Store, ecos []string) (exports []osvdb.ExportFile, missing []string) {
	for _, eco := range ecos {
		ex, err := st.ExportFile(eco)
		if err != nil {
			missing = append(missing, eco)
			continue
		}
		exports = append(exports, ex)
	}
	return exports, missing
}

// boxSCAOldest is the oldest time any uploaded export was installed or refreshed, as a
// UTC date; "" when none says.
func boxSCAOldest(exports []osvdb.ExportFile) string {
	var oldest time.Time
	for _, e := range exports {
		at := e.Epoch.FetchedAt
		if !e.Epoch.Watermark.IsZero() && e.Epoch.Watermark.After(at) {
			at = e.Epoch.Watermark
		}
		if at.IsZero() {
			continue
		}
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
	}
	if oldest.IsZero() {
		return ""
	}
	return oldest.UTC().Format("2006-01-02")
}

// boxSCANote is the sentence a report carries about the data the step matched against.
func boxSCANote(exports []osvdb.ExportFile) string {
	if len(exports) == 0 {
		return ""
	}
	names := make([]string, 0, len(exports))
	for _, e := range exports {
		names = append(names, e.Ecosystem)
	}
	s := "Matched against the vulnerability data this machine held for " + strings.Join(names, ", ")
	if d := boxSCAOldest(exports); d != "" {
		s += ", refreshed " + d + " at the oldest"
	}
	return s + "; an advisory published after that is not in it."
}

// boxSCADirs are the osv-scanner run's directory names in the box.
func (s *boxSession) boxSCADirs() (db, home, canary string) {
	return s.L.DB, path.Join(s.L.Cache, "osv-scanner-home"), path.Join(s.L.Root, "osv-canary")
}

// prepareSCA uploads the program, the data of each ecosystem and the canary project.
// The program is checked against its pin here before anything is sent.
func (s *boxSession) prepareSCA(ctx context.Context, in boxSCAIn) error {
	if in.Installed == "" || len(in.Exports) == 0 {
		return errBoxNotInstalled
	}
	sum, err := fileSHA256Of(in.Installed)
	if err != nil || !strings.EqualFold(sum, depscan.OSVScannerLinuxAMD64) || !strings.EqualFold(sum, in.Digest) {
		return errBoxEngineUnpinned
	}
	if err := s.uploadTool(ctx, in.Installed, path.Join(s.L.Bin, "osv-scanner"), sum, 0o755); err != nil {
		return err
	}
	db, home, canary := s.boxSCADirs()
	if err := s.mkdirs(ctx, home, path.Join(db, "osv-scalibr")); err != nil {
		return err
	}
	for _, ex := range in.Exports {
		// The zip directory is opened again and the file hashed just now: what is
		// sent is what the store holds at this moment, and the box re-hashes it.
		cur, err := in.Store.ExportFile(ex.Ecosystem)
		if err != nil {
			return fmt.Errorf("%w: %s", errBoxSCAData, ex.Ecosystem)
		}
		dsum, err := fileSHA256Of(cur.Path)
		if err != nil {
			return fmt.Errorf("%w: %s", errBoxSCAData, ex.Ecosystem)
		}
		if err := s.uploadTool(ctx, cur.Path, path.Join(db, "osv-scalibr", ex.Ecosystem, "all.zip"), dsum, 0o644); err != nil {
			return err
		}
	}
	// osv-scanner v2.6.0 reads dir/osv-scalibr/<eco>/all.zip; a build that reads the
	// store's other copy, dir/osv-scanner/<eco>/all.zip, finds the same files.
	if out, code, err := s.Ex.Output(ctx, []string{"ln", "-sfn", "osv-scalibr", path.Join(db, "osv-scanner")}, 1024); err != nil || code != 0 {
		return fmt.Errorf("the data could not be laid out in the box: %s", strings.TrimSpace(string(out)))
	}
	files := depscan.CanaryFilesFor(in.Ecosystems())
	files[osvscanner.ConfigFile] = "# Observer's own osv-scanner config: empty, so a repository's osv-scanner.toml is never read.\n"
	bytesOf := make(map[string][]byte, len(files))
	for name, body := range files {
		bytesOf[name] = []byte(body)
	}
	return s.uploadBytes(ctx, canary, bytesOf)
}

// scanSCA runs the driver over the uploaded tree. Findings are keyed on the box's own
// path of the tree (its root is the box's); the places they cite are the project's
// own relative paths.
func (s *boxSession) scanSCA(ctx context.Context, in boxSCAIn) (secscan.Result, error) {
	db, home, canary := s.boxSCADirs()
	epochs := map[string]string{}
	for _, ex := range in.Exports {
		epochs[ex.Ecosystem] = ex.Epoch.String()
	}
	d := osvscanner.New(osvscanner.Env{
		Runner: s.Runner, DBDir: db, Epochs: epochs, Ecosystems: in.Ecosystems(), CanaryDir: canary, HomeDir: home,
		GOOS: "linux", GOARCH: "amd64",
	})
	return d.Scan(ctx, secscan.Target{ProjectRoot: s.L.Src})
}

// ---- the seam's step ----

func init() {
	boxScanEngines["sca"] = boxScanEngine{avail: (*boxWire).scaAvail, run: boxRunSCA}
}

// boxOSVInstalled finds osv-scanner on this machine the way the local scan does
// (Observer's guided install first, else a separately installed program on PATH,
// never a shim) and checks it is the pinned linux amd64 build, the only one a box
// can run.
func boxOSVInstalled() (bin, digest, code, why string) {
	bin, ok := osvscanner.ResolveBinary(extrunhost.NewRunner(extrunhost.Options{}), osvInstalledPath())
	if !ok {
		return "", "", "not_installed", "osv-scanner is not installed on this machine. Install it here, or with observer security scan install-osv-scanner."
	}
	sum, err := iacProbeHashes.hash(fileSHA256Of, os.Stat)(bin)
	if err != nil {
		return "", "", "not_installed", "osv-scanner on this machine could not be read."
	}
	if !strings.EqualFold(sum, depscan.OSVScannerLinuxAMD64) {
		return "", "", "driver_unverified", "osv-scanner on this machine is not the pinned linux amd64 build (" + depscan.OSVScannerMinVersion + "), the one a box can run, so it is not sent."
	}
	return bin, strings.ToLower(sum), "", ""
}

// scaIn gathers what one dependency step needs from this machine for the wanted
// ecosystems (nil: the sample's only, as a plan asks). A refusal is the closed code the
// step reports.
func (w *boxWire) scaIn(cfg config.Config, ecos []string) (boxSCAIn, string, string) {
	snap := componentSnapshotForConfig(cfg)
	if !securitySelected(snap, depscan.OSVComponent) || !securitySelected(snap, securityDepsComponent) {
		return boxSCAIn{}, "not_installed", "The dependency scanner's component is not selected on this machine (observer components status): add " + depscan.OSVComponent + " and " + securityDepsComponent + " under [components]."
	}
	bin, digest, code, why := boxOSVInstalled()
	if code != "" {
		return boxSCAIn{}, code, why
	}
	resolved, err := config.ResolveGlobalPath(w.configPath)
	if err != nil {
		return boxSCAIn{}, "not_installed", "The dependency scanner's settings could not be read."
	}
	st := osvdb.Open(filepath.Join(secposture.LayoutFor(resolved).Dir, "osv"))
	if len(ecos) == 0 {
		ecos = []string{boxSCASampleEcosystem}
	}
	exports, missing := boxSCAData(st, ecos)
	if len(missing) > 0 {
		return boxSCAIn{}, "database_missing", "The vulnerability data for " + strings.Join(missing, ", ") + " is not installed on this machine (observer security scan db refresh)."
	}
	return boxSCAIn{Installed: bin, Digest: digest, Store: st, Exports: exports}, "", ""
}

// scaAvail is the plan's word for the step: the program and the sample's data. When
// the components are selected and the program is missing or not the pinned build,
// the step names osv-scanner's install, which the dialog offers on a linux amd64
// machine (the pinned download, D-766 lifted for v1.49.2).
func (w *boxWire) scaAvail(cfg config.Config) dashapi.BoxEngineFact {
	if _, code, why := w.scaIn(cfg, nil); code != "" {
		f := dashapi.BoxEngineFact{Code: code, Reason: why}
		snap := componentSnapshotForConfig(cfg)
		if securitySelected(snap, depscan.OSVComponent) && securitySelected(snap, securityDepsComponent) {
			if _, _, osvCode, _ := boxOSVInstalled(); osvCode != "" {
				f.Reason = "A box runs only the pinned osv-scanner " + depscan.OSVScannerMinVersion + " linux amd64 release binary (osv-scanner_linux_amd64, sha256 " + depscan.OSVScannerLinuxAMD64 + "), and this machine does not have it."
				if boxHostIsBoxBuild() {
					f.Install = dashapi.BoxInstallOSV
					f.Reason += " Install it here, or with observer security scan install-osv-scanner."
				}
			}
		}
		return f
	}
	return dashapi.BoxEngineFact{Available: true}
}

// boxDepPackage is the "<ecosystem> <name>@<version>" a dependency finding carries
// (its redacted evidence), or "" when it holds a character a package name never has:
// the name comes from a file of the project, which is data, so only a plain one is shown.
var boxDepPackage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@/:+~=-]{0,158}$`)

// boxDepFindingOf is boxFindingOf for a dependency: the driver's template sentence
// names the ecosystem and the advisory; the package and its version ride in the
// finding's evidence, and are added after the sentence when they are plain text.
func boxDepFindingOf(f secfinding.Finding) dashapi.BoxFinding {
	b := boxFindingOf("sca", "osv-scanner", f)
	if ev := strings.TrimSpace(f.EvidenceRedacted); ev != "" && boxDepPackage.MatchString(ev) {
		b.Message = strings.TrimSpace(b.Message) + " Package: " + ev + "."
	}
	return b
}

// boxSCARaw turns the driver's result into what the seam carries. The engine's own
// self-test is the per-ecosystem canary: the driver gives "clean" or "findings" only
// when every ecosystem it found was scanned with its canary flagged.
func boxSCARaw(res secscan.Result, err error, exports []osvdb.ExportFile, seconds int) dashapi.BoxStepRaw {
	cov := res.Coverage
	raw := dashapi.BoxStepRaw{
		Step: "sca", Ran: true, EngineOutcome: string(cov.Outcome), EngineReason: cov.Reason,
		EngineCanary: cov.Outcome == secscan.OutcomeClean || cov.Outcome == secscan.OutcomeFindings,
		Engine:       "osv-scanner", Version: res.Engine.Version, Digest: res.Engine.Digest,
		Files: cov.FilesScanned, Seconds: seconds, Notes: append([]string(nil), cov.Notes...),
	}
	if err != nil && raw.EngineOutcome == "" {
		raw.EngineOutcome, raw.EngineReason = "failed", "engine_failed"
	}
	if n := boxSCANote(exports); n != "" {
		raw.Notes = append(raw.Notes, n)
	}
	for _, f := range res.Findings {
		raw.Findings = append(raw.Findings, boxDepFindingOf(f))
	}
	return raw
}

// boxRunSCA runs the existing driver over the tree in the box and returns what it said.
func boxRunSCA(ctx context.Context, r *assessBoxRun, s *boxSession) dashapi.BoxStepRaw {
	in, code, _ := r.w.scaIn(r.cfg, boxSCAEcosystemsOf(r.m.Files))
	if code != "" {
		return boxNotRun("sca", code)
	}
	start := time.Now()
	if err := s.prepareSCA(ctx, in); err != nil {
		reason := "upload_failed"
		switch {
		case errors.Is(err, errBoxEngineUnpinned):
			reason = "driver_unverified"
		case errors.Is(err, errBoxNotInstalled):
			reason = "not_installed"
		case errors.Is(err, errBoxSCAData):
			reason = "database_missing"
		}
		return boxNotRun("sca", reason)
	}
	res, err := s.scanSCA(ctx, in)
	return boxSCARaw(res, err, in.Exports, int(time.Since(start).Seconds()))
}
