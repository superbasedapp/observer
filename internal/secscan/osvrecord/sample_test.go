package osvrecord

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// TestSeveritySampleSkipsRecordsTheMatcherDrops: a withdrawn record and one
// even Repair cannot read are never the sample, since the matcher returns
// neither (the unreadable one stays in the repaired file); a record Repair
// can fix is the sample, so a file not yet repaired fails the self-test and
// gets "download again". Each row puts its record before a readable one.
func TestSeveritySampleSkipsRecordsTheMatcherDrops(t *testing.T) {
	rec := func(id, extra string) string {
		return fmt.Sprintf(`{"id":%q,"modified":"2026-01-01T00:00:00Z"%s,"severity":[{"type":"Ubuntu","score":"low"}],`+
			`"affected":[{"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"curl"},"versions":["8.18.0-1ubuntu1"]}]}`, id, extra)
	}
	const next = "UBUNTU-CVE-2026-0009"
	cases := []struct {
		name    string
		first   string  // the record before the readable one
		outcome Outcome // what Repair does with first
		want    string  // the sample's id
	}{
		{
			name:    "withdrawn record is skipped",
			first:   rec("UBUNTU-CVE-2026-0001", `,"withdrawn":"2026-02-01T00:00:00Z"`),
			outcome: Readable,
			want:    next,
		},
		{
			name:    "record Repair cannot read is skipped",
			first:   strings.Replace(rec("UBUNTU-CVE-2026-0002", ""), "2026-01-01T00:00:00Z", "not a time", 1),
			outcome: Unreadable,
			want:    next,
		},
		{
			name:    "record Repair can fix is sampled",
			first:   rec("UBUNTU-CVE-2026-0003", `,"x_not_in_schema":"1"`),
			outcome: Repaired,
			want:    "UBUNTU-CVE-2026-0003",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, o, _ := Repair([]byte(tc.first)); o != tc.outcome {
				t.Fatalf("the fixture no longer has the shape this row needs: Repair outcome %d, want %d", o, tc.outcome)
			}
			zr := sampleZip(t, tc.first, rec(next, ""))
			s, ok := SeveritySample(zr, "Ubuntu")
			if !ok || s.ID != tc.want || s.Package != "curl" || s.Version != "8.18.0-1ubuntu1" {
				t.Fatalf("sample = %+v, %v; want %s", s, ok, tc.want)
			}
		})
	}
}

// sampleZip is an export holding records, one entry each, in order.
func sampleZip(t *testing.T, records ...string) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, r := range records {
		w, err := zw.Create(fmt.Sprintf("record-%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}
