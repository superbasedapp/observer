package policy

import "testing"

// TestExpandedRoutePathOnlyOnNodePorts pins review R4-S2 (v1.49.2 lane
// GUARD round 5, lead ruling): the expanded-path reading (R3-S5) denies a
// loopback write only when it goes to this node's own dashboard or proxy
// port, or when the guard cannot tell which port it goes to. The same
// line to a developer's own server on another loopback port is an
// ordinary call: no R-165 deny and no ask from any row.
func TestExpandedRoutePathOnlyOnNodePorts(t *testing.T) {
	t.Parallel()
	// The review's dev-server lines and their kin: ordinary calls, allowed
	// outright (no row denies or asks).
	for _, line := range []string{
		`curl -X POST "http://localhost:3000/api/$P"`,
		`curl -d "$J" "http://localhost:8080/$ROUTE"`,
		`curl -X PUT "http://localhost:3000/api/$RESOURCE/$ID" -d @body.json`,
		`curl -X POST "http://localhost:3000/$(cat route.txt)"`,
		`http POST "localhost:3000/$P"`,
		`curl -X POST "http://127.0.0.1:5173/api/guard/$P"`,
		`curl -X POST "https://localhost:8443/api/$P"`,
		`curl -X POST "http://[::1]:3000/api/$P"`,
		`curl -X DELETE "http://localhost:3000/api/items/$ID"`,
	} {
		t.Run(line, func(t *testing.T) {
			t.Parallel()
			for _, mode := range []Mode{ModeObserve, ModeEnforce} {
				e, err := New(Config{Mode: mode, Home: "/home/u"})
				if err != nil {
					t.Fatal(err)
				}
				v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1"})
				if v.Decision != DecisionAllow {
					t.Errorf("%s: want allow, got %s %s (%q)", mode, v.RuleID, v.Decision, v.Reason)
				}
			}
		})
	}
	runCLICases(t, []cliCase{
		// The node's own ports: still denied.
		{"the dashboard port", `curl -X POST "http://localhost:8081/api/guard/$P"`, "R-165", DecisionDeny},
		{"the proxy port", `curl -X POST "http://127.0.0.1:8820/api/$P"`, "R-165", DecisionDeny},
		{"the dashboard port on IPv6 loopback", `curl -X POST "http://[::1]:8081/api/$P"`, "R-165", DecisionDeny},
		{"the dashboard port with a substitution", `curl -X POST "http://localhost:8081/$(cat route.txt)"`, "R-165", DecisionDeny},
		{"HTTPie to the dashboard port", `http POST "localhost:8081/$P"`, "R-165", DecisionDeny},
		// The Observer CLI only reaches the local dashboard (V1492-GUARD-30).
		{"observer api with an expanded path", `observer api post "$P"`, "R-165", DecisionDeny},
		{"observer api with a substituted path", `observer api post "$(echo /api/guard/approvals)"`, "R-165", DecisionDeny},
		{"observer api get with an expanded path", `observer api get "$P"`, "", DecisionAllow},
		// A host the guard cannot decode is the network row's (fail closed).
		{"a percent-encoded port colon", `curl -X POST "http://127.0.0.1%3a8081/api/$P"`, "R-174", DecisionDeny},

		// A port the guard cannot read, or a request that may go somewhere
		// other than its URL's port: denied.
		{"a variable port", `curl -X POST "http://localhost:$PORT/api/$P"`, "R-165", DecisionDeny},
		{"a glob port", `curl -X POST "http://localhost:{3000,8081}/api/$P"`, "R-165", DecisionDeny},
		{"a proxy option", `curl -x http://127.0.0.1:8081 -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"a proxy variable on the unit", `http_proxy=http://127.0.0.1:8081 curl -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"a proxy export on the line", `export http_proxy=http://127.0.0.1:8081; curl -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"--connect-to keeping the host", `curl --connect-to :3000::8081 -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"--connect-to a loopback address", `curl --connect-to ::127.0.0.1:8081 -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"a unix socket", `curl --unix-socket /tmp/s -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"HTTPie through a proxy", `http --proxy=http:http://127.0.0.1:8081 POST "localhost:3000/$P"`, "R-165", DecisionDeny},
		// V1492-GUARD-39: a client that follows a redirect may reach the
		// node's ports through a server on another port.
		{"curl -L", `curl -L -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"curl --location", `curl --location -X POST "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"wget follows by default", `wget --post-data=x "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
		{"a PowerShell web cmdlet", `Invoke-RestMethod -Method Post "http://localhost:3000/api/$P"`, "R-165", DecisionDeny},
	})
}

// TestExpandedRouteUploadToAnotherPort: R3-S5's upload line on port 80,
// which is not this node's, is the upload row's ask, not R-165's deny.
func TestExpandedRouteUploadToAnotherPort(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Mode: ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatal(err)
	}
	v := e.Evaluate(Event{Kind: KindShellExec, Target: `curl -d @a.json http://localhost/$(id -u)`, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1"})
	if v.RuleID != "R-171" || v.Decision != DecisionAsk {
		t.Errorf("want R-171 ask, got %s %s (%q)", v.RuleID, v.Decision, v.Reason)
	}
}

// TestExpandedRoutePathConfiguredPorts pins the configured side of R4-S2:
// the node's ports are the ones its boundary reports (Config.NodePorts),
// not the shipped defaults, once it reports any.
func TestExpandedRoutePathConfiguredPorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		ports []int
		line  string
		deny  bool
	}{
		{"a configured dashboard port", []int{9090, 8820}, `curl -X POST "http://localhost:9090/api/guard/$P"`, true},
		{"a configured proxy port", []int{8081, 18820}, `curl -X POST "http://127.0.0.1:18820/$(cat r)"`, true},
		{"the default dashboard port, moved away", []int{9090, 8820}, `curl -X POST "http://localhost:8081/api/guard/$P"`, false},
		{"another loopback port", []int{9090, 8820}, `curl -X POST "http://localhost:3000/api/guard/$P"`, false},
		{"no answer reads the defaults", nil, `curl -X POST "http://localhost:8081/api/guard/$P"`, true},
		{"an empty answer reads the defaults", []int{}, `curl -X POST "http://localhost:8820/api/$P"`, true},
		// A literal guard route is a guard grant route on any loopback
		// port: the narrowing is the expanded reading's only.
		{"a literal guard route on another port", []int{9090, 8820}, `curl -X POST http://localhost:3000/api/guard/approvals/x/approve`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var np func() []int
			if tc.ports != nil {
				ports := tc.ports
				np = func() []int { return ports }
			}
			e, err := New(Config{Mode: ModeEnforce, Home: "/home/u", NodePorts: np})
			if err != nil {
				t.Fatal(err)
			}
			v := e.Evaluate(Event{Kind: KindShellExec, Target: tc.line, Dialect: DialectPosix, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
			denied := v.RuleID == "R-165" && v.Decision == DecisionDeny
			if denied != tc.deny {
				t.Errorf("%q with ports %v: want deny %v, got %s %s (%q)", tc.line, tc.ports, tc.deny, v.RuleID, v.Decision, v.Reason)
			}
		})
	}
}

// TestURLPorts pins the port reader the narrowing uses.
func TestURLPorts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		url   string
		ports []int
		ok    bool
	}{
		{"http://localhost/x", []int{80}, true},
		{"https://localhost/x", []int{443}, true},
		{"http://localhost:/x", []int{80}, true},
		{"http://127.0.0.1:8081/x", []int{8081}, true},
		{"http://127.0.0.1:08081/x", []int{8081}, true},
		{"http://[::1]:8820/x", []int{8820}, true},
		{"http://[::1]/x", []int{80}, true},
		{"http://a@127.0.0.1:3000@b:8081/x", []int{8081}, true},
		{"http://a@b@[::1]:8820/x", []int{8820}, true},
		{"http://localhost:$port/x", nil, false},
		{"http://localhost:{1,2}/x", nil, false},
		{"http://localhost:+8081/x", nil, false},
		{"http://localhost:99999/x", nil, false},
		{"http://[::1/x", nil, false},
	} {
		ports, ok := urlPorts(tc.url)
		if ok != tc.ok || len(ports) != len(tc.ports) {
			t.Errorf("urlPorts(%q) = %v, %v; want %v, %v", tc.url, ports, ok, tc.ports, tc.ok)
			continue
		}
		for _, p := range tc.ports {
			found := false
			for _, q := range ports {
				found = found || q == p
			}
			if !found {
				t.Errorf("urlPorts(%q) = %v; want %v", tc.url, ports, tc.ports)
			}
		}
	}
}
