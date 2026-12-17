package main

import (
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secscan/osvrecord"
)

// TestOSVExportRepairsRecordsForReleasedAgents: records released agents
// cannot read as written (severity.source) are published readable, base
// and delta, and a record that cannot be repaired refuses the run unless
// -allow-unreadable.
func TestOSVExportRepairsRecordsForReleasedAgents(t *testing.T) {
	f := newOSVFixture(t)
	sev := `,"severity":[{"type":"Ubuntu","score":"low","source":"SELF"}]}`
	recs := map[string]string{"A.json": `{"id":"A"` + sev, "B.json": `{"id":"B"}`}
	osvWriteEco(t, f.in, "Hex", osvZip(t, recs, osvT0), nil)
	r1, err := buildOSVExport(f.opts(osvT0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if e := r1.Ecosystems[0]; e.Repaired != 1 || e.Unreadable != 0 {
		t.Fatalf("counts %+v", e)
	}
	// A later change arrives in the delta, repaired too.
	recs["C.json"] = `{"id":"C"` + sev
	osvWriteEco(t, f.in, "Hex", osvZip(t, recs, osvT0.Add(time.Hour)), nil)
	if _, err := buildOSVExport(f.opts(osvT0.Add(time.Hour), 1)); err != nil {
		t.Fatal(err)
	}
	res := f.verify(t, osvT0.Add(time.Hour), nil)
	merged := applyDelta(t, f, res.Manifest, "Hex")
	if len(merged) != 3 {
		t.Fatalf("merged %d records", len(merged))
	}
	for n, b := range merged {
		if err := osvrecord.Check([]byte(b)); err != nil {
			t.Fatalf("%s is published unreadable: %v", n, err)
		}
	}

	recs["D.json"] = `{"id":"D","modified":"yesterday"}`
	osvWriteEco(t, f.in, "Hex", osvZip(t, recs, osvT0.Add(2*time.Hour)), nil)
	o := f.opts(osvT0.Add(2*time.Hour), 1)
	if _, err := buildOSVExport(o); err == nil || !strings.Contains(err.Error(), "Hex.zip: 1 of 4 records cannot be read") {
		t.Fatalf("an unreadable record must refuse the run: %v", err)
	}
	o.AllowUnreadable = true
	r3, err := buildOSVExport(o)
	if err != nil || r3.Ecosystems[0].Unreadable != 1 {
		t.Fatalf("with -allow-unreadable: %+v %v", r3, err)
	}
}
