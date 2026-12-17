package secassess

import "testing"

// TestOriginProblem: row V14 tests each log record's origin against the run's
// listed addresses, one row per rule.
func TestOriginProblem(t *testing.T) {
	two := []NamedOrigin{{"frontend", "http://localhost:3000"}, {"API", "http://localhost:4000"}}
	rec := func(origin string, sent bool) ProbeRecord {
		r := ProbeRecord{Sent: sent, Origin: origin}
		if !sent {
			r.Refused = "off_target"
		}
		return r
	}
	cases := []struct {
		name  string
		addrs []NamedOrigin
		recs  []ProbeRecord
		bad   bool
	}{
		{"one address, no origin anywhere", nil, []ProbeRecord{rec("", true)}, false},
		{"one address, a record names an origin", nil, []ProbeRecord{rec("http://localhost:3000", true)}, true},
		{"several, every request names a listed address", two, []ProbeRecord{rec("http://localhost:3000", true), rec("http://localhost:4000", true)}, false},
		{"several, a request names an unlisted address", two, []ProbeRecord{rec("http://localhost:3000", true), rec("http://localhost:9999", true)}, true},
		{"several, a request that was sent names none", two, []ProbeRecord{rec("", true)}, true},
		{"several, a refused request names none", two, []ProbeRecord{rec("", false)}, false},
		{"several, a refused request names an unlisted address", two, []ProbeRecord{rec("http://localhost:9999", false)}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := ProbeFacts{Mode: HelperOn, LogState: LogFileOK, Addresses: c.addrs, Log: ProbeLog{Records: c.recs}}
			if got := f.originProblem() != ""; got != c.bad {
				t.Fatalf("originProblem = %q, want bad=%v", f.originProblem(), c.bad)
			}
			wantState := LogFileOK
			if c.bad {
				wantState = LogFileInconsistent
			}
			if got := f.logState(); got != wantState {
				t.Errorf("logState = %q, want %q", got, wantState)
			}
		})
	}
}

// TestEvidenceNamesTheAddress: a finding backed by a request to the API names
// the API, not the front end.
func TestEvidenceNamesTheAddress(t *testing.T) {
	pf := ProbeFacts{
		Mode: HelperOn, LogState: LogFileOK, Addresses: []NamedOrigin{{"frontend", "http://localhost:3000"}, {"API", "http://localhost:4000"}},
		Log: ProbeLog{Records: []ProbeRecord{
			{ID: "p1", Sent: true, Status: 200, Origin: "http://localhost:3000"},
			{ID: "p2", Sent: true, Status: 200, Origin: "http://localhost:4000"},
		}},
	}
	b := evBase{state: LogFileOK, byID: pf.Log.byID()}
	c := &evCtx{attack: b.byID["p2"], cited: []string{"p1", "p2"}}
	if got := evidenceAddress(pf, b, c); got != "API" {
		t.Errorf("address = %q, want API", got)
	}
	c = &evCtx{cited: []string{"p1"}}
	if got := evidenceAddress(pf, b, c); got != "frontend" {
		t.Errorf("address = %q, want frontend (the first cited request that reached its target)", got)
	}
	if got := evidenceAddress(ProbeFacts{}, b, c); got != "" {
		t.Errorf("a run of one address names %q", got)
	}
}
