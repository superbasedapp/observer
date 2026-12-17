package osvrecord

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"testing"
)

// ubuntuRecord is the shape of a current Ubuntu OSV record: its severity
// entry carries "source", which the pinned binding does not know.
const ubuntuRecord = `{
  "schema_version": "1.7.3",
  "id": "UBUNTU-CVE-2026-0001",
  "modified": "2026-12-01T10:00:00Z",
  "published": "2026-11-20T10:00:00Z",
  "summary": "curl: a flaw",
  "upstream": ["CVE-2026-0001"],
  "severity": [{"type": "Ubuntu", "score": "medium", "source": "SELF"}],
  "affected": [{
    "package": {"ecosystem": "Ubuntu:26.04:LTS", "name": "curl", "purl": "pkg:deb/ubuntu/curl@8.18.0-1ubuntu2?arch=source&distro=resolute"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
    "versions": ["8.18.0-1ubuntu1", "8.18.0-1ubuntu2"],
    "ecosystem_specific": {"binaries": [{"binary_name": "curl", "binary_version": "8.18.0-1ubuntu2"}], "availability": "No subscription required"}
  }],
  "database_specific": {"anything": {"source": "kept", "nested": [1, 2.50, "x"]}}
}`

// TestRepairMakesAnUbuntuRecordReadable is the defect itself: the strict
// reader the matcher runs refuses the record, the repair makes it
// readable, and nothing but the unknown field changes.
func TestRepairMakesAnUbuntuRecordReadable(t *testing.T) {
	if Check([]byte(ubuntuRecord)) == nil {
		t.Fatal("the strict reader read a record with severity.source; this test no longer shows the defect")
	}
	out, oc, err := Repair([]byte(ubuntuRecord))
	if oc != Repaired || err != nil {
		t.Fatalf("Repair = %v, %v; want Repaired", oc, err)
	}
	if err := Check(out); err != nil {
		t.Fatalf("the repaired record still does not read: %v\n%s", err, out)
	}
	var got, want map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ubuntuRecord), &want); err != nil {
		t.Fatal(err)
	}
	sev := want["severity"].([]any)[0].(map[string]any)
	delete(sev, "source")
	if a, b := mustJSON(got), mustJSON(want); a != b {
		t.Fatalf("the repair changed more than severity.source:\n got %s\nwant %s", a, b)
	}
	// A Struct field's contents are kept whole, even a key named like a
	// removed field.
	if !bytes.Contains(out, []byte(`"source": "kept"`)) {
		t.Fatalf("database_specific was rewritten: %s", out)
	}
}

// TestReadableAndUnreadableRecordsAreKept: a readable record is returned
// as the same bytes, and one the repair cannot make readable is kept as it
// was and reported, never dropped or half-rewritten.
func TestReadableAndUnreadableRecordsAreKept(t *testing.T) {
	ok := `{"id":"GHSA-x","modified":"2026-01-01T00:00:00Z","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	out, oc, err := Repair([]byte(ok))
	if oc != Readable || err != nil || string(out) != ok {
		t.Fatalf("Repair(readable) = %q, %v, %v", out, oc, err)
	}
	bad := `{"id":"X-1","modified":"not a time","severity":[{"type":"Ubuntu","score":"low","source":"SELF"}]}`
	out, oc, err = Repair([]byte(bad))
	if oc != Unreadable || err == nil || string(out) != bad {
		t.Fatalf("Repair(unreadable) = %q, %v, %v; want the record unchanged and Unreadable", out, oc, err)
	}
	// An enum name the binding does not know is removed the way the
	// reader's DiscardUnknown leaves it unset.
	enum := `{"id":"X-2","modified":"2026-01-01T00:00:00Z","severity":[{"type":"CVSS_V9","score":"9.9"}]}`
	if _, oc, err = Repair([]byte(enum)); oc != Repaired || err != nil {
		t.Fatalf("Repair(unknown enum) = %v, %v; want Repaired", oc, err)
	}
}

// TestExportRepairCopiesTheRestRaw checks a whole export: the counts, and
// that only the repaired entry is written anew.
func TestExportRepairCopiesTheRestRaw(t *testing.T) {
	src := buildZip(t, map[string]string{
		"UBUNTU-CVE-2026-0001.json": ubuntuRecord,
		"GHSA-ok.json":              `{"id":"GHSA-ok","modified":"2026-01-01T00:00:00Z"}`,
		"BROKEN.json":               `{"id":`,
		"README.txt":                "not a record",
	})
	zr, err := zip.NewReader(bytes.NewReader(src), int64(len(src)))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := CheckExport(zr)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Records != 3 || rep.Repaired != 1 || rep.Unreadable != 1 || len(rep.Examples) != 1 || rep.Examples[0] != "BROKEN.json" {
		t.Fatalf("stats = %+v", rep.Stats)
	}
	var out bytes.Buffer
	if err := WriteRepaired(zr, rep, &out); err != nil {
		t.Fatal(err)
	}
	nz, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	again, err := CheckExport(nz)
	if err != nil {
		t.Fatal(err)
	}
	if again.Records != 3 || again.Repaired != 0 || again.Unreadable != 1 {
		t.Fatalf("after the rewrite: %+v", again.Stats)
	}
	for i, f := range nz.File {
		if f.Name != zr.File[i].Name {
			t.Fatalf("entry %d is %s, was %s", i, f.Name, zr.File[i].Name)
		}
		if f.Name != "UBUNTU-CVE-2026-0001.json" && f.CRC32 != zr.File[i].CRC32 {
			t.Fatalf("%s changed", f.Name)
		}
	}
}

func buildZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"BROKEN.json", "GHSA-ok.json", "README.txt", "UBUNTU-CVE-2026-0001.json"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entries[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
