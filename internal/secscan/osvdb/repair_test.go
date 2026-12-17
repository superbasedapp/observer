package osvdb

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secscan/osvrecord"
)

// ubuntuRec is a record the pinned reader refuses as written (severity
// carries "source"), the defect seen on Ubuntu 26.04.
func ubuntuRec(id string) string {
	return `{"id":"` + id + `","modified":"2026-12-01T00:00:00Z","severity":[{"type":"Ubuntu","score":"medium","source":"SELF"}],"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"curl"}}]}`
}

func zipBytes(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(e[1]))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readableByMatcher counts the entries the pinned reader reads.
func readableByMatcher(t *testing.T, path string) (ok, bad int) {
	t.Helper()
	for _, b := range zipEntries(t, path) {
		if osvrecord.Check([]byte(b)) == nil {
			ok++
		} else {
			bad++
		}
	}
	return ok, bad
}

// TestInstallRepairsAndCountsUnreadable: a downloaded export is repaired
// for both engines before it is installed, and a record that cannot be
// repaired is counted with the epoch, not hidden.
func TestInstallRepairsAndCountsUnreadable(t *testing.T) {
	s := Open(t.TempDir())
	body := zipBytes(t, [][2]string{
		{"UBUNTU-1.json", ubuntuRec("UBUNTU-1")},
		{"UBUNTU-2.json", ubuntuRec("UBUNTU-2")},
		{"OK-1.json", `{"id":"OK-1"}`},
		{"BAD-1.json", `{"id":"BAD-1","modified":"yesterday"}`},
	})
	r := &fakeRemote{body: map[string][]byte{"Ubuntu": body}}
	if _, err := s.Refresh(context.Background(), r, []string{"Ubuntu"}, t0); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"osv-scalibr", "osv-scanner"} {
		if ok, bad := readableByMatcher(t, s.zipPath(sub, "Ubuntu")); ok != 3 || bad != 1 {
			t.Fatalf("%s: %d readable, %d not; want 3 and 1", sub, ok, bad)
		}
	}
	e := mustEpochs(t, s)["Ubuntu"]
	if e.RepairVersion != osvrecord.Version || e.Records != 4 || e.Repaired != 2 || e.Unreadable != 1 || len(e.UnreadableIDs) != 1 || e.UnreadableIDs[0] != "BAD-1.json" {
		t.Fatalf("epoch %+v", e)
	}
	if !strings.Contains(e.String(), " repair=1") {
		t.Fatalf("a repaired export must rescan: %q", e.String())
	}
}

// TestRepairInstalledOnceOnUpgrade: an export installed before the repair
// existed is repaired on the next pass, keeps its source checksum, gets
// a new osv-scanner copy, and is not touched again.
func TestRepairInstalledOnceOnUpgrade(t *testing.T) {
	s := Open(t.TempDir())
	writeExport(t, s, "Ubuntu", map[string]string{"UBUNTU-1.json": ubuntuRec("UBUNTU-1"), "OK-1.json": `{"id":"OK-1"}`})
	scanner := s.zipPath("osv-scanner", "Ubuntu")
	if err := os.MkdirAll(filepath.Dir(scanner), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(s.zipPath("osv-scalibr", "Ubuntu"), scanner); err != nil {
		t.Fatal(err)
	}
	old := Epoch{Ecosystem: "Ubuntu", LastModified: "x", CRC32C: "src==", Size: 1, FetchedAt: t0, CheckedAt: t0}
	if err := s.writeEpochs(map[string]Epoch{"Ubuntu": old}); err != nil {
		t.Fatal(err)
	}
	done, err := s.RepairInstalled(t0)
	if err != nil || len(done) != 1 {
		t.Fatalf("RepairInstalled = %v, %v", done, err)
	}
	for _, p := range []string{s.zipPath("osv-scalibr", "Ubuntu"), scanner} {
		if ok, bad := readableByMatcher(t, p); ok != 2 || bad != 0 {
			t.Fatalf("%s: %d readable, %d not", p, ok, bad)
		}
	}
	e := mustEpochs(t, s)["Ubuntu"]
	if e.CRC32C != "src==" || e.Repaired != 1 || e.RepairVersion != osvrecord.Version {
		t.Fatalf("epoch %+v", e)
	}
	if again, _ := s.RepairInstalled(t0); len(again) != 0 {
		t.Fatalf("repaired twice: %v", again)
	}
}

// TestDeltaCountsUnreadableFromReplacedRecords: an incremental update over
// a checked export works out the unreadable count from the records it
// replaces, without checking the whole file again.
func TestDeltaCountsUnreadableFromReplacedRecords(t *testing.T) {
	s := Open(t.TempDir())
	d := newDeltaRemote(t)
	var entries [][2]string
	for i := range 40 {
		id := fmt.Sprintf("R-%d", i)
		entries = append(entries, [2]string{EntryName(id), string(rec(id, "base"))})
	}
	entries[1][1] = `{"id":"R-1","modified":"bad"}`
	d.body["npm"] = zipBytes(t, entries)
	ctx := context.Background()
	if _, err := s.Refresh(ctx, d, []string{"npm"}, t0); err != nil {
		t.Fatal(err)
	}
	if e := mustEpochs(t, s)["npm"]; e.Unreadable != 1 || e.Records != 40 {
		t.Fatalf("base epoch %+v", e)
	}
	// R-1 is fixed upstream and NEW-1 arrives with an unknown field.
	at := newestBase.Add(time.Hour)
	d.records["R-1"] = rec("R-1", "fixed")
	d.records["NEW-1"] = []byte(ubuntuRec("NEW-1"))
	d.mods = append([]Modified{{ID: "NEW-1", At: at}, {ID: "R-1", At: at}}, d.mods...)
	if rep, err := s.Refresh(ctx, d, []string{"npm"}, t0.Add(time.Hour)); err != nil || rep.Incremental["npm"] == 0 {
		t.Fatalf("delta %+v %v", rep, err)
	}
	e := mustEpochs(t, s)["npm"]
	if e.Unreadable != 0 || e.Records != 41 || e.Repaired != 1 {
		t.Fatalf("delta epoch %+v", e)
	}
	if ok, bad := readableByMatcher(t, s.zipPath("osv-scalibr", "npm")); ok != 41 || bad != 0 {
		t.Fatalf("%d readable, %d not", ok, bad)
	}
}

func mustEpochs(t *testing.T, s Store) map[string]Epoch {
	t.Helper()
	eps, err := s.Epochs()
	if err != nil {
		t.Fatal(err)
	}
	return eps
}
