//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// The recording of a pen test of several addresses (lane A7): the recorder is
// asked for every port of the run, and a probe is matched against the exchanges
// of its own port only.
const (
	e2eMultiPortA = 18080
	e2eMultiPortB = 18090
	e2eMultiPortC = 18100
)

// recMultiAgentPy sends a few requests to each of the three ports and prints
// what it sent, with the port, as the line "SENT [[method, path, status, port], ...]".
const recMultiAgentPy = `
import json, sys, urllib.request, urllib.error
ports = [int(p) for p in sys.argv[1:]]
sent = []
def get(port, path):
    try:
        r = urllib.request.urlopen("http://127.0.0.1:%d%s" % (port, path), timeout=10)
        status = r.status
        r.read()
    except urllib.error.HTTPError as e:
        status = e.code
        e.read()
    sent.append(["GET", path, status, port])
for p in ports:
    get(p, "/api/health")
get(ports[0], "/static/help.txt")
get(ports[1], "/static/help.txt")
get(ports[1], "/does-not-exist-multi")
get(ports[2], "/debug/info")
print("SENT " + json.dumps(sent))
`

// TestRecordE2EThreePorts: one box, three apps on three ports, one agent that
// sends to each. The recording holds every request of every port, each
// exchange is on its own server port, and the probe match tells two addresses
// that answer the same path apart.
func TestRecordE2EThreePorts(t *testing.T) {
	recordE2E(t)
	ports := []int{e2eMultiPortA, e2eMultiPortB, e2eMultiPortC}
	b := prepRecorded(t, recOpts{ports: ports})
	fixtureInBox(t, b)
	b.writeWS(t, "multi_agent.py", recMultiAgentPy, 0o644)
	var start strings.Builder
	fmt.Fprintf(&start, "cd %q/fixture\n", b.workspace)
	for _, p := range ports {
		fmt.Fprintf(&start, "OBSERVER_SECASSESS_FIXTURE=1 python3 server.py --port %d --max-seconds 120 > ../fixture-%d.out 2>&1 &\n", p, p)
	}
	for _, p := range ports {
		fmt.Fprintf(&start, "for i in $(seq 1 100); do (exec 9<>/dev/tcp/127.0.0.1/%[1]d) 2>/dev/null && break; sleep 0.1; done\n", p)
	}
	script := start.String() + fmt.Sprintf("cd %q\npython3 -I multi_agent.py %d %d %d\nrc=$?\nkill $(jobs -p) 2>/dev/null\nexit $rc\n", b.workspace, ports[0], ports[1], ports[2])
	out, err := b.runBox(t, script, 120*time.Second)
	if err != nil {
		t.Fatalf("box failed: %v\n%s", err, out)
	}
	var sent [][]any
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "SENT "); ok {
			if err := json.Unmarshal([]byte(rest), &sent); err != nil {
				t.Fatalf("SENT line: %v", err)
			}
		}
	}
	if len(sent) == 0 {
		t.Fatalf("the agent reported nothing:\n%s", out)
	}
	p, label, _ := b.recording(t)
	if !p.Intact() {
		t.Fatalf("the chain does not read clean: %s at line %d", p.Problem, p.ProblemLine)
	}
	if label.State != secrecord.LabelRecorded {
		t.Errorf("label %q (%s), want recorded; stats %+v", label.State, label.Detail, p.Stats)
	}

	// Every request sent to every port is in the recording, on its own server port.
	var want, got []string
	perPort := map[int]int{}
	for _, s := range sent {
		want = append(want, fmt.Sprintf("%d %s", int(s[3].(float64)), exchangeKey(s[0].(string), s[1].(string), int(s[2].(float64)))))
	}
	for _, ex := range p.Exchanges {
		if ex.Req == nil || ex.Resp == nil {
			t.Errorf("an exchange without both halves: %+v", ex)
			continue
		}
		port := secrecord.ServerPort(ex.Server)
		perPort[port]++
		got = append(got, fmt.Sprintf("%d %s", port, exchangeKey(ex.Req.Method, ex.Req.Path, ex.Resp.Status)))
	}
	sort.Strings(want)
	sort.Strings(got)
	t.Logf("sent %d requests to 3 ports; the recording holds %d exchanges, per server port %v", len(want), len(got), perPort)
	if strings.Join(want, "\n") != strings.Join(got, "\n") {
		t.Errorf("recorded exchanges differ from the sent requests\nsent:\n%s\nrecorded:\n%s", strings.Join(want, "\n"), strings.Join(got, "\n"))
	}
	for _, port := range ports {
		if perPort[port] == 0 {
			t.Errorf("nothing was recorded on port %d", port)
		}
	}

	// A probe is matched against its own port: /api/health answered 200 on all
	// three, each probe finds its own, and a probe for a path only another port
	// served finds nothing.
	keys := []secrecord.ProbeKey{
		{ID: "pA", Method: "GET", Path: "/api/health", Status: 200, Port: e2eMultiPortA},
		{ID: "pB", Method: "GET", Path: "/api/health", Status: 200, Port: e2eMultiPortB},
		{ID: "pC", Method: "GET", Path: "/api/health", Status: 200, Port: e2eMultiPortC},
		{ID: "pC2", Method: "GET", Path: "/static/help.txt", Status: 200, Port: e2eMultiPortC},
	}
	matches := secrecord.MatchProbes(p, label, keys)
	for i, m := range matches {
		t.Logf("probe %s (port %d) -> %s (flow %s, status %d)", m.ID, keys[i].Port, m.State, m.Flow, m.Status)
	}
	for _, i := range []int{0, 1, 2} {
		if matches[i].State != secrecord.MatchHeld {
			t.Errorf("probe %s for port %d reads %q, want it found in the recording", matches[i].ID, keys[i].Port, matches[i].State)
		}
	}
	if matches[3].State != secrecord.MatchNone {
		t.Errorf("probe pC2 asks port %d for a path only the other ports served and reads %q, want none", e2eMultiPortC, matches[3].State)
	}
	flows := map[string]bool{matches[0].Flow + "/" + fmt.Sprint(matches[0].N): true, matches[1].Flow + "/" + fmt.Sprint(matches[1].N): true, matches[2].Flow + "/" + fmt.Sprint(matches[2].N): true}
	if len(flows) != 3 {
		t.Errorf("three probes for three ports matched %d distinct exchanges: %v", len(flows), flows)
	}
}
