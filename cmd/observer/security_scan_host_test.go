//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os && !sbo_omit_security_scan_host

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/sechost"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// hostStream is what the host scan command prints: the header, then a
// plain tar of the files.
func hostStream(t *testing.T, kernel, machineID string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(sechost.Marker + "\n" + kernel + "\n" + machineID + "\n")
	tw := tar.NewWriter(&buf)
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[name]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[name]))
	}
	_ = tw.Close()
	return buf.Bytes()
}

const (
	hostKernel    = "6.1.0-27-amd64"
	hostMachineID = "0123456789abcdef0123456789abcdef"
	// The running kernel, an older installed kernel and one old library.
	hostStatusOld = "Package: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.2.13.dfsg-1\n\n" +
		"Package: linux-image-6.1.0-27-amd64\nStatus: install ok installed\nSource: linux\nVersion: 6.1.115-1\n\n" +
		"Package: linux-image-6.1.0-26-amd64\nStatus: install ok installed\nSource: linux\nVersion: 6.1.112-1\n\n"
	hostLinuxDSA = `{"id":"DSA-9998-1","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2099-0002"],
"affected":[{"package":{"ecosystem":"Debian:12","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.1.119-1"}]}]}]}`
)

func hostTestEnv(t *testing.T) *depsScanEnv {
	t.Helper()
	e := imageTestEnv(t)
	e.cfg.Components.Add = append(e.cfg.Components.Add, hostComponent)
	return e
}

// A planted old package on a host is found; after the upgrade a rescan of
// the same host closes it. The running kernel is checked, the other
// installed kernel is named as not checked.
func TestScanHostFindsPlantedOldPackage(t *testing.T) {
	e := hostTestEnv(t)
	ctx := context.Background()
	debian, _ := osvdb.ReleaseFor("debian", "12")
	installRelease(t, e, debian, osvZip(t, imgDSA5514, imgZlib, hostLinuxDSA))
	if err := requireHostScanSelected(e); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "observer-host")
	writeImageFile(t, filepath.Join(folder, sechost.HeaderFile), hostStream(t, hostKernel, hostMachineID, map[string]string{
		"etc/os-release": imgDebian12, "var/lib/dpkg/status": hostStatusOld,
	}))
	rep, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Result
	if res.Coverage.Outcome != secscan.OutcomeFindings || rep.Kernel != hostKernel || rep.Release != "Debian 12" {
		t.Fatalf("report %+v", rep)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Rule.ID+" "+f.EvidenceRedacted)
	}
	slices.Sort(got)
	want := []string{"CVE-2099-0001 Debian:12 zlib@1:1.2.13.dfsg-1", "CVE-2099-0002 Debian:12 linux@6.1.115-1"}
	if !slices.Equal(got, want) {
		t.Fatalf("findings %v, want %v (the running kernel only)", got, want)
	}
	notes := strings.Join(res.Coverage.Notes, "\n")
	if !strings.Contains(notes, "running kernel "+hostKernel+" was checked") || !strings.Contains(notes, "Other installed kernels and kernel packages were not checked: 1 left out (linux-image-6.1.0-26-amd64)") {
		t.Fatalf("kernel notes: %s", notes)
	}
	sub, ok, err := e.st.SecSubject(ctx, rep.RootHash)
	if err != nil || !ok || sub.Kind != "host" || sub.Label != "observer-host" {
		t.Fatalf("subject %+v %v %v", sub, ok, err)
	}
	// The host is upgraded: the same host (same machine id) rescanned
	// closes both.
	writeImageFile(t, filepath.Join(folder, sechost.HeaderFile), hostStream(t, "6.1.0-28-amd64", hostMachineID, map[string]string{
		"etc/os-release": imgDebian12,
		"var/lib/dpkg/status": "Package: zlib1g\nStatus: install ok installed\nSource: zlib\nVersion: 1:1.2.13.dfsg-2\n\n" +
			"Package: linux-image-6.1.0-28-amd64\nStatus: install ok installed\nSource: linux\nVersion: 6.1.119-1\n\n",
	}))
	again, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.RootHash != rep.RootHash || again.Result.Coverage.Outcome != secscan.OutcomeClean || again.Closed != 2 {
		t.Fatalf("rescan %+v", again)
	}
	open, _ := e.st.ListSecFindings(ctx, store.SecFindingFilter{ProjectRootHash: rep.RootHash, Status: policy.FindingStatusOpen, Limit: 10})
	if len(open) != 0 {
		t.Fatalf("open after the upgrade: %v", open)
	}
}

// A system outside the release table reads "not scanned", never clean, and
// is still recorded by name.
func TestScanHostUnsupportedReadsNotScanned(t *testing.T) {
	e := hostTestEnv(t)
	ctx := context.Background()
	work := t.TempDir()
	stream := writeImageFile(t, filepath.Join(work, "leap", sechost.HeaderFile), hostStream(t, "6.4.0-150600-default", "", map[string]string{
		"etc/os-release": "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n", "usr/lib/sysimage/rpm/rpmdb.sqlite": "db",
	}))
	root := filepath.Join(work, "archroot")
	writeImageFile(t, filepath.Join(root, "etc", "os-release"), []byte("ID=arch\n"))
	for _, folder := range []string{filepath.Dir(stream), root} {
		rep, err := e.scanHost(ctx, hostTarget{Kind: hostTargetFolder, Folder: folder}, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		cov := rep.Result.Coverage
		if cov.Outcome != secscan.OutcomeNotScanned || cov.Reason != depscan.ReasonDistroNotSupported || len(rep.Result.Findings) != 0 {
			t.Fatalf("%s: %+v", folder, cov)
		}
		if _, ok, _ := e.st.SecSubject(ctx, rep.RootHash); !ok {
			t.Fatalf("%s: the host is not recorded", folder)
		}
		if got := hostScanResultOf(rep); got.Outcome != "not_scanned" || got.ReasonText == "" {
			t.Fatalf("page result %+v", got)
		}
	}
}
