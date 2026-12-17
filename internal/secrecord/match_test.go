package secrecord

import (
	"testing"
	"time"
)

func ex(flow string, n int, method, path string, status int, at time.Time) Exchange {
	e := Exchange{Flow: flow, N: n, TS: at.UTC().Format(time.RFC3339Nano), State: StateComplete, Req: &Request{Method: method, Path: path}}
	if status > 0 {
		e.Resp = &Answer{Status: status}
	}
	return e
}

// TestMatchProbes is the table of how a log line stands against the recording.
func TestMatchProbes(t *testing.T) {
	at := testNow
	rec := &Parsed{Lines: 9, End: &End{}, Stats: &Stats{}, Exchanges: []Exchange{
		ex("f1", 1, "GET", "/a", 200, at),
		ex("f1", 2, "GET", "/a", 200, at.Add(time.Second)),
		ex("f2", 1, "GET", "/b", 403, at.Add(2*time.Second)),
		ex("f3", 1, "GET", "/c", 0, at.Add(3*time.Second)),
		ex("f4", 1, "GET", "/old", 302, at.Add(4*time.Second)),
		ex("f4", 2, "GET", "/new", 200, at.Add(5*time.Second)),
		ex("f5", 1, "GET", "/q?token=[REDACTED]&x=1", 200, at.Add(6*time.Second)),
	}}
	clean := LabelFor(ModeOn, "", rec)
	rows := []struct {
		name  string
		label Label
		key   ProbeKey
		want  string
	}{
		{"held", clean, ProbeKey{Method: "GET", Path: "/a", Status: 200, TS: at}, MatchHeld},
		{"status differs", clean, ProbeKey{Method: "GET", Path: "/b", Status: 200, TS: at}, MatchStatusDiffers},
		{"request only", clean, ProbeKey{Method: "GET", Path: "/c", Status: 200, TS: at}, MatchRequestOnly},
		{"redirect chain held", clean, ProbeKey{Method: "GET", Path: "/old", Status: 200, Hops: 1, TS: at}, MatchHeld},
		{"redirect chain without its last step", clean, ProbeKey{Method: "GET", Path: "/old", Status: 500, Hops: 1, TS: at}, MatchRequestOnly},
		{"hidden query value", clean, ProbeKey{Method: "GET", Path: "/q?token=[REDACTED]&x=1", Status: 200, TS: at}, MatchHeld},
		{"none", clean, ProbeKey{Method: "POST", Path: "/never", Status: 200, TS: at}, MatchNone},
	}
	for _, r := range rows {
		got := MatchProbes(rec, r.label, []ProbeKey{r.key})[0]
		if got.State != r.want {
			t.Errorf("%s: %q, want %q", r.name, got.State, r.want)
		}
	}
	// An exchange answers one probe: the third identical log line has nothing.
	three := MatchProbes(rec, clean, []ProbeKey{
		{ID: "p1", Method: "GET", Path: "/a", Status: 200, TS: at},
		{ID: "p2", Method: "GET", Path: "/a", Status: 200, TS: at.Add(time.Second)},
		{ID: "p3", Method: "GET", Path: "/a", Status: 200, TS: at.Add(2 * time.Second)},
	})
	if three[0].State != MatchHeld || three[1].State != MatchHeld || three[2].State != MatchNone || three[1].N != 2 {
		t.Errorf("one exchange for two probes: %+v", three)
	}
	// What cannot be found reads by how far the recording can be trusted.
	unread := LabelFor(ModeOn, "", &Parsed{Lines: 3, End: &End{}, Stats: &Stats{}, Flows: []FlowNote{{Kind: FlowTLS}}})
	incomplete := LabelFor(ModeOn, "", &Parsed{Lines: 3, End: &End{}, Stats: &Stats{KernelDrops: 1}})
	none := ProbeKey{Method: "GET", Path: "/x", Status: 200, TS: at}
	if got := MatchProbes(rec, unread, []ProbeKey{none})[0].State; got != MatchNotReadable {
		t.Errorf("with unreadable flows: %q", got)
	}
	if got := MatchProbes(rec, incomplete, []ProbeKey{none})[0].State; got != MatchUnknown {
		t.Errorf("incomplete: %q", got)
	}
	if got := MatchProbes(nil, LabelFor(ModeOff, "", nil), []ProbeKey{none})[0].State; got != MatchUnknown {
		t.Errorf("no recording: %q", got)
	}
	if got := MatchProbes(&Parsed{Problem: ProblemChain, Lines: 1}, LabelFor(ModeOn, "", &Parsed{Problem: ProblemChain}), []ProbeKey{{Method: "GET", Path: "/a", Status: 200}})[0].State; got != MatchUnknown {
		t.Errorf("damaged: %q", got)
	}
}

// TestMatchProbesByPort is the several-address rule: a request the agent's log
// sent to one port is held only by an exchange the recorder saw on that port.
func TestMatchProbesByPort(t *testing.T) {
	at := testNow
	a := ex("f1", 1, "GET", "/health", 200, at)
	a.Server = "127.0.0.1:3000"
	b := ex("f2", 1, "GET", "/health", 200, at.Add(time.Second))
	b.Server = "127.0.0.1:4000"
	rec := &Parsed{Lines: 5, End: &End{}, Stats: &Stats{}, Exchanges: []Exchange{a, b}}
	label := LabelFor(ModeOn, "", rec)
	got := MatchProbes(rec, label, []ProbeKey{
		{ID: "p1", Method: "GET", Path: "/health", Status: 200, TS: at, Port: 4000},
		{ID: "p2", Method: "GET", Path: "/health", Status: 200, TS: at, Port: 4000},
		{ID: "p3", Method: "GET", Path: "/health", Status: 200, TS: at, Port: 3000},
	})
	if got[0].State != MatchHeld || got[0].Flow != "f2" {
		t.Errorf("port 4000 request: %+v", got[0])
	}
	if got[1].State != MatchNone {
		t.Errorf("a second request to port 4000 has no exchange left: %+v", got[1])
	}
	if got[2].State != MatchHeld || got[2].Flow != "f1" {
		t.Errorf("port 3000 request: %+v", got[2])
	}
	for in, want := range map[string]int{"127.0.0.1:3000": 3000, "[::1]:4000": 4000, "x": 0, "1.2.3.4:99999": 0} {
		if g := ServerPort(in); g != want {
			t.Errorf("ServerPort(%q) = %d, want %d", in, g, want)
		}
	}
}
