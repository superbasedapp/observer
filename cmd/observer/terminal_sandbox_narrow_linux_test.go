//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
)

// TestBwrapNarrowedRunOnAnInternetMachine (F8) is the live proof, run through
// the real launch path (sandboxRuntime.Prepare -> host helper -> bwrap -> guest
// helper) on a machine whose sandbox network is set to internet: a run that
// asks to narrow itself gets a box that reaches the model proxy and nothing
// else (no egress gateway, no proxy environment, no public address), while the
// machine's setting stays internet, and a launch that does not ask still gets
// the gateway exactly as before.
func TestBwrapNarrowedRunOnAnInternetMachine(t *testing.T) {
	bwrapUsableForTest(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH (needed for the socket probes) - skipping")
	}
	if err := exec.Command("bwrap", "--ro-bind", "/", "/", "--unshare-net", "--", "true").Run(); err != nil {
		t.Skipf("bwrap cannot create a network namespace here (%v) - skipping", err)
	}

	for _, tc := range []struct {
		name        string
		narrow      string
		wantTier    string
		wantGateway bool
	}{
		{"narrowed for this run", "proxy_only", "proxy_only", false},
		{"asked for nothing", "", "internet", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxyPort, proxyHits := pongListener(t)
			cfg := config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: "internet"}
			res, rt, home, _, _ := prepLiveRun(t, cfg, proxyPort, tc.narrow, nil)
			if rt.egress.Mode != sandbox.EgressInternet {
				t.Fatalf("the machine's setting is %s, want internet", rt.egress.Mode)
			}
			if got := res.Isolation.EgressTier; got != tc.wantTier {
				t.Errorf("the run's isolation record says tier %q, want %q", got, tc.wantTier)
			}
			gw := sandbox.GatewayPort(proxyPort)
			script := fmt.Sprintf(`
probe() { (exec 4<>/dev/tcp/$1/$2) 2>/dev/null && echo "REACH $1:$2" || echo "NOREACH $1:$2"; }
probe 127.0.0.1 %[1]d
probe 127.0.0.1 %[2]d
probe 1.1.1.1 443
probe 8.8.8.8 53
if [ -n "$HTTPS_PROXY" ]; then echo "PROXYENV $HTTPS_PROXY"; else echo "NOPROXYENV"; fi
`, proxyPort, gw)
			out, err := runSandboxed(t, res.WrapArgv, home, script)
			if err != nil {
				t.Fatalf("sandboxed script failed: %v\n%s", err, out)
			}
			lines := map[string]bool{}
			sc := bufio.NewScanner(strings.NewReader(out))
			for sc.Scan() {
				lines[strings.TrimSpace(sc.Text())] = true
			}
			want := func(line string) {
				t.Helper()
				if !lines[line] {
					t.Errorf("missing %q in sandbox output:\n%s", line, out)
				}
			}
			// The model proxy is reachable on both; a public address on neither
			// (the internet tier reaches out only through the gateway).
			want("REACH 127.0.0.1:" + strconv.Itoa(proxyPort))
			if proxyHits.Load() == 0 {
				t.Errorf("the host proxy saw no connection")
			}
			want("NOREACH 1.1.1.1:443")
			want("NOREACH 8.8.8.8:53")
			if tc.wantGateway {
				want("REACH 127.0.0.1:" + strconv.Itoa(gw))
				want(fmt.Sprintf("PROXYENV http://127.0.0.1:%d", gw))
			} else {
				want("NOREACH 127.0.0.1:" + strconv.Itoa(gw))
				want("NOPROXYENV")
			}
		})
	}
}
