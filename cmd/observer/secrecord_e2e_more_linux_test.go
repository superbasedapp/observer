//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// startApp is the shell prefix that starts the dummy app and waits for it.
func startApp(b *recBox, cert, key string) string {
	return fmt.Sprintf(`cd %[1]q
python3 -I app.py %[2]d %[3]d %[4]q %[5]q > app.out 2>&1 &
for i in $(seq 1 100); do grep -q APP-UP app.out && break; sleep 0.1; done
grep -q APP-UP app.out || { echo "APP-DID-NOT-START"; cat app.out; exit 9; }
`, b.workspace, e2eAppPort, e2eTLSPort, cert, key)
}

// TestRecordE2EBlindCallback is case 5: a callback to a listener the agent runs
// on its own loopback still arrives, and the recording (target ports only)
// holds the request that caused it and nothing of the callback's own port.
func TestRecordE2EBlindCallback(t *testing.T) {
	recordE2E(t)
	const cbPort = 19999
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort}})
	cert, key := selfSignedCert(t, b.workspace)
	b.writeWS(t, "app.py", recAppPy, 0o644)
	b.writeWS(t, "cb.py", recCallbackPy, 0o644)
	out, err := b.runBox(t, startApp(b, cert, key)+fmt.Sprintf("python3 -I cb.py %d %d\nkill %%1\n", e2eAppPort, cbPort), 60*time.Second)
	if err != nil {
		t.Fatalf("box failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "CALLBACK ARRIVED") {
		t.Fatalf("the callback did not arrive:\n%s", out)
	}
	p, label, data := b.recording(t)
	if strings.Contains(string(data), ":"+strconv.Itoa(cbPort)) {
		t.Errorf("the recording holds traffic of the callback port")
	}
	var seen bool
	for _, ex := range p.Exchanges {
		if ex.Req != nil && strings.HasPrefix(ex.Req.Path, "/callback") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("the request that caused the callback is not in the recording")
	}
	t.Logf("callback arrived inside the box; recording: %d exchange(s), label %q", len(p.Exchanges), label.Text)
}

// waitFile waits for a file to exist.
func waitFile(t *testing.T, path string, d time.Duration) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s did not appear within %s", filepath.Base(path), d)
}

// TestRecordE2EFlood is case 4: when the recorder cannot keep up, the kernel
// drops frames, the recording counts them and says so in its label. The first
// leg freezes the holder (a recorder that is not reading) while four
// connections send 96 MiB; the second leg floods a recorder that is running
// and only checks that the label agrees with the counters.
func TestRecordE2EFlood(t *testing.T) {
	recordE2E(t)
	for _, gate := range []bool{true, false} {
		name := "recorder running"
		if gate {
			name = "recorder frozen"
		}
		t.Run(name, func(t *testing.T) {
			b := prepRecorded(t, recOpts{ports: []int{e2eAppPort}})
			b.writeWS(t, "sink.py", recSinkPy, 0o644)
			b.writeWS(t, "flood.py", recFloodPy, 0o644)
			mode := "nogate"
			if gate {
				mode = "gate"
			}
			script := fmt.Sprintf(`cd %[1]q
python3 -I sink.py %[2]d &
for i in $(seq 1 100); do [ -e sink.up ] && break; sleep 0.1; done
python3 -I flood.py %[2]d 24 %[3]s
kill %%1
`, b.workspace, e2eAppPort, mode)
			type result struct {
				out string
				err error
			}
			done := make(chan result, 1)
			go func() {
				out, err := b.runBox(t, script, 120*time.Second)
				done <- result{out, err}
			}()
			if gate {
				waitFile(t, filepath.Join(b.workspace, "flood.ready"), 30*time.Second)
				pid := holderPID(b.run)
				if pid == 0 {
					t.Fatal("no holder to freeze")
				}
				if err := stopHolder(pid); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(b.workspace, "flood.go"), nil, 0o644)
				waitFile(t, filepath.Join(b.workspace, "flood.done"), 60*time.Second)
				if err := contHolder(pid); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(b.workspace, "flood.end"), nil, 0o644)
			}
			r := <-done
			if r.err != nil {
				t.Fatalf("box failed: %v\n%s", r.err, r.out)
			}
			p, label, _ := b.recording(t)
			if !p.Intact() {
				t.Fatalf("chain: %s", p.Problem)
			}
			st := p.Stats
			t.Logf("kernel packets %d, kernel drops %d, queue drops %d, gaps %d (%d bytes), exchanges %d", st.KernelPackets, st.KernelDrops, st.QueueDrops, st.Gaps, st.GapBytes, len(p.Exchanges))
			t.Logf("label: %s. %s", label.Text, label.Detail)
			lost := st.KernelDrops > 0 || st.QueueDrops > 0 || st.Gaps > 0
			switch {
			case gate && !lost:
				t.Errorf("a frozen recorder under a flood lost nothing; the flood did not overrun the socket")
			case lost && label.State != secrecord.LabelIncomplete:
				t.Errorf("loss counted but the label is %q", label.State)
			case !lost && label.State != secrecord.LabelRecorded:
				t.Errorf("nothing lost but the label is %q", label.State)
			}
			if lost && !strings.Contains(label.Detail, "packets") && !strings.Contains(label.Detail, "gap") {
				t.Errorf("the label does not carry the counters: %q", label.Detail)
			}
		})
	}
}

// TestRecordE2ERestrictedNetwork is case 8: the proxy_only tier with the real
// bridge running in the holder's network space. The agent reaches the model
// proxy port (a stand-in on the host, never the live daemon), cannot reach any
// other host address, and the proxy traffic is not in the recording.
func TestRecordE2ERestrictedNetwork(t *testing.T) {
	recordE2E(t)
	proxyPort, proxyHits := pongListener(t)
	otherPort, otherHits := pongListener(t)
	b := prepRecorded(t, recOpts{egress: "proxy_only", ports: []int{e2eAppPort}, proxyPort: proxyPort})
	cert, key := selfSignedCert(t, b.workspace)
	b.writeWS(t, "app.py", recAppPy, 0o644)
	b.writeWS(t, "bridge.py", recBridgePy, 0o644)
	var hostAddrs []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
				hostAddrs = append(hostAddrs, ipn.IP.String())
			}
		}
	}
	out, err := b.runBox(t, startApp(b, cert, key)+fmt.Sprintf("python3 -I bridge.py %d %d %d %s\nkill %%1\n", proxyPort, otherPort, e2eAppPort, strings.Join(hostAddrs, " ")), 90*time.Second)
	if err != nil {
		t.Fatalf("box failed: %v\n%s", err, out)
	}
	t.Logf("what the agent saw:\n%s", out)
	if !strings.Contains(out, "proxy port in the box: REACH PONG") {
		t.Errorf("the model proxy port is not reachable through the bridge")
	}
	if proxyHits.Load() == 0 {
		t.Errorf("the host proxy stand-in saw no connection")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "host stand-in on another") || strings.HasPrefix(line, "host address") || strings.HasPrefix(line, "a public address") {
			if !strings.Contains(line, "NOREACH") {
				t.Errorf("reached something it should not: %s", line)
			}
		}
	}
	if otherHits.Load() != 0 {
		t.Errorf("a host listener the box must not reach accepted %d connection(s)", otherHits.Load())
	}
	p, label, data := b.recording(t)
	if len(p.Exchanges) != 2 {
		t.Errorf("the recording holds %d exchanges, want the app's 2 (and none of the proxy's)", len(p.Exchanges))
	}
	for _, ex := range p.Exchanges {
		if strings.Contains(ex.Server, ":"+strconv.Itoa(proxyPort)) || (ex.Req != nil && strings.Contains(ex.Req.Path, "/v1/models")) {
			t.Errorf("proxy traffic is in the recording: %+v", ex)
		}
	}
	if strings.Contains(string(data), ":"+strconv.Itoa(proxyPort)) {
		t.Errorf("the proxy port appears in the recording file")
	}
	t.Logf("recording: %d exchanges, label %q, host proxy stand-in saw %d connection(s)", len(p.Exchanges), label.Text, proxyHits.Load())
}
