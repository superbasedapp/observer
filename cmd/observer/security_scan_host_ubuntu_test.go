//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os && !sbo_omit_security_scan_host

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sechost"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
)

// An Ubuntu 26.04 host, as its os-release and dpkg status read. libc6 is
// already at the canary advisory's fixed version; linux-libc-dev is the
// kernel headers package the kernel rule leaves out.
const (
	ubuntu2604OSRelease = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nVERSION=\"26.04 LTS (Resolute Raccoon)\"\nVERSION_CODENAME=resolute\nID=ubuntu\nID_LIKE=debian\n"
	ubuntu2604Status    = "Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.43-2ubuntu2.8\n\n" +
		"Package: curl\nStatus: install ok installed\nVersion: 8.18.0-1ubuntu2\n\n" +
		"Package: libssl3t64\nStatus: install ok installed\nSource: openssl\nVersion: 3.5.3-1ubuntu1\n\n" +
		"Package: python3.14\nStatus: install ok installed\nVersion: 3.14.2-1\n\n" +
		"Package: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.3.dfsg+really1.3.1-1ubuntu1\n\n" +
		"Package: linux-libc-dev\nStatus: install ok installed\nSource: linux\nVersion: 6.17.0-5.5\n\n"
)

// ubuntuRecord is one advisory of the release file, in the shape the OSV
// bucket publishes Ubuntu records today: a severity block with "source",
// which the osv-schema binding osv-scalibr 0.5.3 pins does not know.
type ubuntuRecord struct {
	id, pkg, severity, fixed string
}

func (r ubuntuRecord) json() string {
	events := `[{"introduced":"0"}]`
	if r.fixed != "" {
		events = `[{"introduced":"0"},{"fixed":"` + r.fixed + `"}]`
	}
	sev := ""
	if r.severity != "" {
		sev = `"severity":[{"type":"Ubuntu","score":"` + r.severity + `","source":"SELF"}],`
	}
	return `{"id":"` + r.id + `","modified":"2026-12-01T00:00:00Z",` + sev +
		`"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"` + r.pkg + `"},"ranges":[{"type":"ECOSYSTEM","events":` + events + `}]}]}`
}

var ubuntu2604Records = []ubuntuRecord{
	{id: "UBUNTU-CVE-2026-1001", pkg: "curl", severity: "medium"},
	{id: "UBUNTU-CVE-2026-1002", pkg: "openssl", severity: "high", fixed: "3.5.3-1ubuntu2"},
	{id: "UBUNTU-CVE-2026-1003", pkg: "python3.14", severity: "low"},
	{id: "UBUNTU-CVE-2026-1004", pkg: "zlib", severity: "negligible", fixed: "1:1.3.dfsg+really1.3.1-1ubuntu0"},
	{id: "UBUNTU-CVE-2026-1005", pkg: "linux", severity: "critical"},
	{id: "UBUNTU-CVE-2026-1006", pkg: "python3.14", severity: "medium", fixed: "3.14.2-1"},
}

// The release's canary (depscan.osCanaries "Ubuntu:26.04:LTS"): no
// severity block, which is why the first self-test passed while every
// record with one was dropped.
const ubuntu2604Canary = `{"id":"USN-9730-1","modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"glibc"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.43-2ubuntu2.8"}]}]}]}`

func ubuntu2604Zip(t *testing.T, extra ...string) []byte {
	t.Helper()
	recs := []string{ubuntu2604Canary}
	for _, r := range ubuntu2604Records {
		recs = append(recs, r.json())
	}
	return osvZip(t, append(recs, extra...)...)
}

// installUbuntuRelease installs the file through the store's real install
// path (InstallOS: the record repair, the epoch with its counts) and has
// the scan use it as it is.
func installUbuntuRelease(t *testing.T, e *depsScanEnv, r osvdb.OSRelease, zip []byte) osvdb.Epoch {
	t.Helper()
	src := filepath.Join(e.db.OSFeedDir(), "download.zip")
	writeImageFile(t, src, zip)
	ep, err := e.db.InstallOS(r, src, osvdb.OSInstall{IssuedAt: "2026-12-01T00:00:00Z", Source: osvdb.SourceFeed}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	prev := osReleaseEnsure
	osReleaseEnsure = func(context.Context, *depsScanEnv, osvdb.OSRelease) (string, string) { return ep.LastModified, "" }
	t.Cleanup(func() { osReleaseEnsure = prev })
	return ep
}

// dpkgAffected is the independent answer: for each installed package and
// each advisory of its source package, dpkg --compare-versions decides
// whether the installed version is below the fixed one (an advisory with
// no fix covers every version). The kernel headers package is left out, as
// the kernel rule does.
func dpkgAffected(t *testing.T) []string {
	t.Helper()
	dpkg, err := exec.LookPath("dpkg")
	if err != nil {
		t.Skip("dpkg not on PATH: the independent check needs it")
	}
	type inst struct{ name, source, version string }
	var pkgs []inst
	for _, block := range strings.Split(strings.TrimSpace(ubuntu2604Status), "\n\n") {
		var p inst
		for _, line := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(line, ": ")
			switch k {
			case "Package":
				p.name = v
			case "Source":
				p.source = v
			case "Version":
				p.version = v
			}
		}
		if p.source == "" {
			p.source = p.name
		}
		pkgs = append(pkgs, p)
	}
	var out []string
	for _, p := range pkgs {
		if p.source == "linux" {
			continue
		}
		for _, r := range ubuntu2604Records {
			if r.pkg != p.source {
				continue
			}
			affected := r.fixed == ""
			if !affected {
				affected = exec.Command(dpkg, "--compare-versions", p.version, "lt", r.fixed).Run() == nil //nolint:gosec // G204: fixed test inputs
			}
			if affected {
				out = append(out, p.source+"@"+p.version)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestScanHostUbuntu2604ListsUnfixedAdvisories is the lane's end-to-end
// check: a host scan of an Ubuntu 26.04 host whose release file carries
// severity blocks with "source" lists its advisories with their Ubuntu
// severities, marks those with no fix, and agrees with dpkg's own
// version comparison. A deliberately unreadable record then makes the
// release partly checked, never clean.
func TestScanHostUbuntu2604ListsUnfixedAdvisories(t *testing.T) {
	e := hostTestEnv(t)
	ctx := context.Background()
	r, ok := osvdb.ReleaseFor("ubuntu", "26.04")
	if !ok {
		t.Fatal("no Ubuntu 26.04 row")
	}
	ep := installUbuntuRelease(t, e, r, ubuntu2604Zip(t))
	if ep.Repaired != len(ubuntu2604Records) || ep.Unreadable != 0 {
		t.Fatalf("install repaired %d, unreadable %d; want %d and 0", ep.Repaired, ep.Unreadable, len(ubuntu2604Records))
	}
	if err := requireHostScanSelected(e); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "ubuntu-host")
	writeImageFile(t, filepath.Join(folder, sechost.HeaderFile), hostStream(t, "6.17.0-5-generic", hostMachineID, map[string]string{
		"etc/os-release": ubuntu2604OSRelease, "var/lib/dpkg/status": ubuntu2604Status,
	}))
	rep, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Release != "Ubuntu 26.04 LTS" {
		t.Fatalf("release %q, want the words Ubuntu 26.04 LTS", rep.Release)
	}
	if rep.Result.Coverage.Outcome != secscan.OutcomeFindings {
		t.Fatalf("coverage %+v", rep.Result.Coverage)
	}
	got := map[string]string{}
	noFix := map[string]bool{}
	var pkgs []string
	for _, f := range rep.Result.Findings {
		_, coord, _ := strings.Cut(f.EvidenceRedacted, " ")
		got[f.Rule.ID] = string(f.Severity)
		noFix[f.Rule.ID] = f.HasNoFix()
		pkgs = append(pkgs, coord)
	}
	slices.Sort(pkgs)
	pkgs = slices.Compact(pkgs)
	want := map[string]string{
		"UBUNTU-CVE-2026-1001": "medium",
		"UBUNTU-CVE-2026-1002": "high",
		"UBUNTU-CVE-2026-1003": "low",
	}
	if len(got) != len(want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
	for id, sev := range want {
		if got[id] != sev {
			t.Errorf("%s severity %q, want %q (the Ubuntu severity block)", id, got[id], sev)
		}
	}
	if !noFix["UBUNTU-CVE-2026-1001"] || !noFix["UBUNTU-CVE-2026-1003"] || noFix["UBUNTU-CVE-2026-1002"] {
		t.Errorf("no-fix marks %v: curl and python3.14 have no fix, openssl has one", noFix)
	}
	if indep := dpkgAffected(t); !slices.Equal(pkgs, indep) {
		t.Fatalf("scan found %v, dpkg --compare-versions says %v", pkgs, indep)
	}
	res := hostScanResultOf(rep)
	if res.FixNow != 1 || res.NoFix != 2 {
		t.Fatalf("fix counts %d now, %d none; want 1 and 2", res.FixNow, res.NoFix)
	}

	// The same release file with one record nothing can read (a timestamp
	// that is not one): the release is partly checked, with the count and
	// the download-again action, and the findings still listed.
	ep = installUbuntuRelease(t, e, r, ubuntu2604Zip(t, `{"id":"UBUNTU-CVE-2026-1999","modified":"not a time","affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"curl"}}]}`))
	// The export names an unreadable record by its file (a published
	// export names each file after its record id).
	if ep.Unreadable != 1 || len(ep.UnreadableIDs) != 1 || ep.UnreadableIDs[0] != "7.json" {
		t.Fatalf("epoch unreadable %d %v", ep.Unreadable, ep.UnreadableIDs)
	}
	again, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	cov := again.Result.Coverage
	if cov.Outcome == secscan.OutcomeClean || len(again.Result.Findings) != 3 {
		t.Fatalf("with an unreadable record: %+v, %d findings", cov, len(again.Result.Findings))
	}
	if !slices.ContainsFunc(cov.Skipped, func(s secscan.Skip) bool { return s.Reason == depscan.ReasonUnreadableRecords }) {
		t.Fatalf("skipped %+v: no unreadable_records gap", cov.Skipped)
	}
	if !slices.Contains(cov.Notes, "1 advisory records of the Ubuntu:26.04:LTS database could not be read, so it was checked against the rest; download it again.") {
		t.Fatalf("notes %v", cov.Notes)
	}
	if slices.Contains(cov.Scanned, "Ubuntu:26.04:LTS") {
		t.Fatalf("a partly checked release is listed as checked in full: %v", cov.Scanned)
	}
	card := hostScanResultOf(again)
	if card.Reason != depscan.ReasonUnreadableRecords || !card.DownloadAgain || card.Action == "" {
		t.Fatalf("hosts card %+v", card)
	}
}

// A release file installed as published (not through the repair) with
// severity blocks the matcher cannot read fails the second self-test, and
// the host reads "not scanned" with the reason and the action in words,
// never clean. The release is marked for "Download again".
func TestScanHostUbuntu2604DroppedRecordsFailSelfTest(t *testing.T) {
	e := hostTestEnv(t)
	ctx := context.Background()
	r, _ := osvdb.ReleaseFor("ubuntu", "26.04")
	installRelease(t, e, r, ubuntu2604Zip(t))
	// The epoch an install as published records (no repair ran).
	if _, err := e.db.InstallOS(r, writeTemp(t, e.db.OSFeedDir(), ubuntu2604Zip(t)), osvdb.OSInstall{IssuedAt: "2026-12-01T00:00:00Z", Source: osvdb.SourceFeed}, time.Now()); err != nil {
		t.Fatal(err)
	}
	writeImageFile(t, e.db.OSZipPath(r), ubuntu2604Zip(t))
	if err := requireHostScanSelected(e); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "ubuntu-host")
	writeImageFile(t, filepath.Join(folder, sechost.HeaderFile), hostStream(t, "6.17.0-5-generic", hostMachineID, map[string]string{
		"etc/os-release": ubuntu2604OSRelease, "var/lib/dpkg/status": ubuntu2604Status,
	}))
	rep, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	card := hostScanResultOf(rep)
	if card.Outcome == string(secscan.OutcomeClean) || card.Reason != depscan.ReasonRecordsDropped || !card.DownloadAgain {
		b, _ := json.Marshal(card)
		t.Fatalf("hosts card %s", b)
	}
	if !strings.Contains(card.ReasonText, "failed its self-test") || strings.Contains(card.ReasonText, "no_ecosystem_scanned") {
		t.Fatalf("reason in words %q", card.ReasonText)
	}
	keys, err := e.db.MarkRedownload()
	if err != nil || !slices.Contains(keys, osvdb.OSEpochKey(r)) {
		t.Fatalf("download again marks %v %v", keys, err)
	}
}

func writeTemp(t *testing.T, dir string, b []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, "export-*.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	return f.Name()
}
