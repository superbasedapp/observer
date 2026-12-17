//go:build !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os

package scalibrfacade

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvrecord"
)

// TestOSVFilesReadableTable is the operator's check of the published files
// (lane sec-osv-records): for every OS release file under
// SBO_OS_RELEASE_FILES (the names `vendorsign osvosexport` writes,
// "Ubuntu-26.04-LTS.zip") and every language export under
// SBO_OSV_LANG_FILES (<dir>/<ecosystem>/all.zip, the osv-scalibr layout),
// it prints the records, how many the pinned reader drops as written, how
// many the repair rewrites and how many stay unreadable; for a release it
// also runs the second self-test (a record with a severity block, from the
// file itself) against the file as published and as repaired. Run:
//
//	SBO_OS_RELEASE_FILES=<dir> SBO_OSV_LANG_FILES=<dir> \
//	  go test ./internal/secscan/scalibrfacade -run TestOSVFilesReadableTable -v
//
// It fails when a repaired release file's self-test misses, or any file
// still holds unreadable records.
func TestOSVFilesReadableTable(t *testing.T) {
	osDir, langDir := os.Getenv("SBO_OS_RELEASE_FILES"), os.Getenv("SBO_OSV_LANG_FILES")
	if osDir == "" && langDir == "" {
		t.Skip("SBO_OS_RELEASE_FILES and SBO_OSV_LANG_FILES not set: needs the published files")
	}
	var rows []string
	add := func(format string, a ...any) { rows = append(rows, fmt.Sprintf(format, a...)) }
	add("| file | records | dropped as published | repaired | unreadable | severity record | self-test as published | self-test repaired |")
	add("|---|---:|---:|---:|---:|---|---|---|")
	if osDir != "" {
		for _, r := range osvdb.OSReleases {
			src := filepath.Join(osDir, r.ExportArtifact())
			if _, err := os.Stat(src); err != nil {
				add("| %s | missing | | | | | | |", r.ExportArtifact())
				continue
			}
			st, fixed := repairCopy(t, src)
			raw := probeRelease(t, r, src, fixed)
			rep := probeRelease(t, r, fixed, fixed)
			add("| %s | %d | %d | %d | %d | %s | %s | %s |", r.ExportArtifact(), st.Records, st.Repaired+st.Unreadable, st.Repaired, st.Unreadable, rep.id, raw.verdict(), rep.verdict())
			if rep.ran && !rep.hit {
				t.Errorf("%s: the repaired file's second self-test missed %s", r.Label(), rep.id)
			}
			if st.Unreadable > 0 {
				t.Errorf("%s: %d records stay unreadable (%v)", r.Label(), st.Unreadable, st.Examples)
			}
		}
	}
	if langDir != "" {
		ecos := append([]string(nil), depscan.Ecosystems()...)
		sort.Strings(ecos)
		for _, eco := range ecos {
			src := filepath.Join(langDir, eco, "all.zip")
			if _, err := os.Stat(src); err != nil {
				continue
			}
			st, _ := repairCopy(t, src)
			add("| %s | %d | %d | %d | %d | | | |", eco, st.Records, st.Repaired+st.Unreadable, st.Repaired, st.Unreadable)
			if st.Unreadable > 0 {
				t.Errorf("%s: %d records stay unreadable (%v)", eco, st.Unreadable, st.Examples)
			}
		}
	}
	t.Log("\n" + strings.Join(rows, "\n"))
}

// repairCopy checks src and writes its repaired copy to a temporary file.
func repairCopy(t *testing.T, src string) (osvrecord.Stats, string) {
	t.Helper()
	zr, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()
	rep, err := osvrecord.CheckExport(&zr.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "all.zip")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := osvrecord.WriteRepaired(&zr.Reader, rep, f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return rep.Stats, out
}

// probeResult is one run of the second self-test.
type probeResult struct {
	id       string
	ran, hit bool
}

func (p probeResult) verdict() string {
	switch {
	case !p.ran:
		return "no severity record"
	case p.hit:
		return "loaded"
	}
	return "DROPPED"
}

// probeRelease runs the second self-test the scan child runs
// (scalibrchild's severityProbe) over one release file: the sample is
// taken from the repaired reading of the records (sampleFrom; the sample
// skips a record even the repair cannot read), so the same record is
// asked for in the file as published and as repaired.
func probeRelease(t *testing.T, r osvdb.OSRelease, file, sampleFrom string) probeResult {
	t.Helper()
	c, ok := depscan.OSCanaryFor(r.Label())
	if !ok {
		t.Fatalf("%s has no canary row", r.Label())
	}
	zr, err := zip.OpenReader(sampleFrom)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := osvrecord.SeveritySample(&zr.Reader, r.Label())
	_ = zr.Close()
	if !ok {
		return probeResult{}
	}
	db := t.TempDir()
	if err := os.MkdirAll(filepath.Join(db, "osv-scalibr", r.Base), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(db, "osv-scalibr", r.Base, "all.zip")); err != nil {
		t.Fatal(err)
	}
	p := OSCanary{Kind: c.Kind, Name: s.Package, Version: s.Version}
	if p.Version == "" {
		p.Version = c.Version
	}
	if c.Kind != "rpm" {
		p.Source = s.Package
	}
	release := map[string]string{"ID": r.Distro, "VERSION_ID": r.Version}
	res, err := MatchOS(context.Background(), &Inventory{impl: &osImpl{release: release}}, OSMatchRequest{Probe: &p, ProbeID: s.ID}, MatchOptions{DBDir: db})
	if err != nil {
		t.Fatal(err)
	}
	return probeResult{id: s.ID, ran: true, hit: res.ProbeHit}
}
