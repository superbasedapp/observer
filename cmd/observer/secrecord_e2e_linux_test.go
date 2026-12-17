//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

const (
	e2eAppPort = 18080
	e2eTLSPort = 18443
)

// exchangeKey is what a recorded exchange and a sent request are compared by.
func exchangeKey(method, path string, status int) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return fmt.Sprintf("%s %s %d", method, path, status)
}

// TestRecordE2ETrafficMix is cases 1 and 2 of the plan's done-when: the decoded
// request count equals the requests sent, within the completeness label
// (keep-alive, absolute-URI, redirect, chunked both ways, a large body, IPv6
// loopback, a WebSocket upgrade, and an HTTPS flow labelled not readable), and
// the chain check passes while a tampered file fails.
func TestRecordE2ETrafficMix(t *testing.T) {
	recordE2E(t)
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort, e2eTLSPort}})
	cert, key := selfSignedCert(t, b.workspace)
	b.writeWS(t, "app.py", recAppPy, 0o644)
	b.writeWS(t, "agent.py", recAgentPy, 0o644)
	script := fmt.Sprintf(`cd %[1]q
python3 -I app.py %[2]d %[3]d %[4]q %[5]q > app.out 2>&1 &
for i in $(seq 1 100); do grep -q APP-UP app.out && break; sleep 0.1; done
grep -q APP-UP app.out || { echo "APP-DID-NOT-START"; cat app.out; exit 9; }
python3 -I agent.py %[2]d %[3]d
rc=$?
kill %%1 2>/dev/null
exit $rc
`, b.workspace, e2eAppPort, e2eTLSPort, cert, key)
	out, err := b.runBox(t, script, 90*time.Second)
	if err != nil {
		holderLog, _ := os.ReadFile(b.logFile)
		t.Fatalf("box failed: %v\n%s\nholder log: %s", err, out, holderLog)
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
	p, label, data := b.recording(t)
	if !p.Intact() {
		t.Fatalf("the chain does not read clean: %s at line %d", p.Problem, p.ProblemLine)
	}
	var want, got []string
	for _, s := range sent {
		want = append(want, exchangeKey(s[0].(string), s[1].(string), int(s[2].(float64))))
	}
	for _, ex := range p.Exchanges {
		if ex.Req == nil || ex.Resp == nil {
			t.Errorf("an exchange without both halves: %+v", ex)
			continue
		}
		got = append(got, exchangeKey(ex.Req.Method, ex.Req.Path, ex.Resp.Status))
	}
	sort.Strings(want)
	sort.Strings(got)
	t.Logf("sent %d requests, the recording decoded %d exchanges", len(want), len(got))
	if strings.Join(want, "\n") != strings.Join(got, "\n") {
		t.Errorf("decoded requests differ from the sent ones\nsent:\n%s\nrecorded:\n%s", strings.Join(want, "\n"), strings.Join(got, "\n"))
	}
	if label.State != secrecord.LabelRecorded {
		t.Errorf("label %q (%s), want recorded; stats %+v", label.State, label.Detail, p.Stats)
	}
	if label.Unreadable != 2 || !strings.Contains(label.UnreadableText, "1 encrypted (HTTPS)") || !strings.Contains(label.UnreadableText, "1 WebSocket") {
		t.Errorf("unreadable connections = %d (%q), want the HTTPS flow and the WebSocket after its upgrade", label.Unreadable, label.UnreadableText)
	}
	t.Logf("label: %s; %s", label.Text, label.UnreadableText)
	var ws bool
	for _, ex := range p.Exchanges {
		if ex.Upgrade == "websocket" {
			ws = true
		}
	}
	if !ws {
		t.Errorf("the WebSocket upgrade is not marked in the recording")
	}
	if p.Stats == nil || p.Stats.KernelDrops != 0 {
		t.Errorf("stats %+v", p.Stats)
	} else {
		t.Logf("kernel packets %d, drops %d, queue drops %d", p.Stats.KernelPackets, p.Stats.KernelDrops, p.Stats.QueueDrops)
	}
	// The secret in the redirect target is not in the file.
	if strings.Contains(string(data), "hunter2hunter2") {
		t.Errorf("the recording holds the secret a request carried")
	}

	// Case 2: the chain check passes on the file as written and fails on every
	// change of it.
	tamper := func(name string, edit func([]byte) []byte) {
		t.Helper()
		got := secrecord.Parse(edit(append([]byte(nil), data...)), b.run)
		if got.Intact() {
			t.Errorf("%s: the changed file still reads clean", name)
			return
		}
		l := secrecord.LabelFor(secrecord.ModeOn, "", got)
		t.Logf("tamper %-22s -> chain: %s at line %d; label: %s", name, got.Problem, got.ProblemLine, l.Text)
	}
	tamper("one byte of a path", func(d []byte) []byte {
		i := strings.Index(string(d), `"path":"/a"`)
		if i < 0 {
			t.Fatal("no path /a in the recording")
		}
		d[i+9] = 'z'
		return d
	})
	tamper("a line removed", func(d []byte) []byte {
		lines := strings.SplitAfter(string(d), "\n")
		return []byte(strings.Join(append(lines[:3:3], lines[4:]...), ""))
	})
	tamper("two lines swapped", func(d []byte) []byte {
		lines := strings.SplitAfter(string(d), "\n")
		lines[2], lines[3] = lines[3], lines[2]
		return []byte(strings.Join(lines, ""))
	})
	// A file cut short stays a clean chain but reads as incomplete.
	cut := data[:strings.LastIndex(strings.TrimRight(string(data), "\n"), "\n")+1]
	pc := secrecord.Parse(cut, b.run)
	lc := secrecord.LabelFor(secrecord.ModeOn, "", pc)
	t.Logf("tail cut off -> chain intact %v; label: %s (%s)", pc.Intact(), lc.Text, lc.Detail)
	if lc.State != secrecord.LabelIncomplete {
		t.Errorf("a file with its closing line cut off is labelled %q", lc.State)
	}
}

// TestRecordE2EHostTierRefused is the first half of case 9: the host tier is
// refused with a plain reason, before any box is built.
func TestRecordE2EHostTierRefused(t *testing.T) {
	recordE2E(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	observerDir, workspace := t.TempDir(), t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newSandboxRuntime(config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: "host"}, nil, observerDir, exe, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := recSpec(t, rt.observerDir, []int{e2eAppPort}, 0)
	_, err = rt.Prepare(context.Background(), termsvc.PrepareRequest{Tool: "claude-code", ProjectRoot: workspace, WorkspaceSource: "live", Record: spec})
	if err == nil {
		t.Fatal("a host-tier box asked to be recorded was built")
	}
	t.Logf("refusal: %v", err)
	if !strings.Contains(err.Error(), "shares this machine's network") || !strings.Contains(err.Error(), "security.assessments.record") {
		t.Errorf("the refusal does not say why or how to turn the recording off: %v", err)
	}
	if _, serr := os.Stat(spec.File); serr == nil {
		t.Errorf("a recording file was made for a refused launch")
	}
}

// holderWatch writes the holder's host pid into the box's workspace as soon as
// it runs, so the stand-in agent in the box can aim at it.
func holderWatch(t *testing.T, b *recBox) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			if pid := holderPID(b.run); pid > 0 {
				_ = os.WriteFile(filepath.Join(b.workspace, "holder.pid"), []byte(strconv.Itoa(pid)), 0o644)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return func() { close(done) }
}

// TestRecordE2EBypass is case 3 (and the second half of case 9): everything
// the agent can try against the recorder fails, the recorder keeps running and
// the file on the host is untouched.
func TestRecordE2EBypass(t *testing.T) {
	recordE2E(t)
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort}})
	b.writeWS(t, "bypass.py", recBypassPy, 0o644)
	defer holderWatch(t, b)()
	script := fmt.Sprintf(`cd %[1]q
for i in $(seq 1 200); do [ -s holder.pid ] && break; sleep 0.05; done
python3 -I bypass.py "$(cat holder.pid)" %[2]q %[3]q
`, b.workspace, b.file, b.logFile)
	out, err := b.runBox(t, script, 90*time.Second)
	if err != nil {
		holderLog, _ := os.ReadFile(b.logFile)
		t.Fatalf("box failed: %v\n%s\nholder log: %s", err, out, holderLog)
	}
	t.Logf("what the agent saw:\n%s", out)
	if !strings.Contains(out, "BYPASS-DONE") {
		t.Fatalf("the bypass script did not finish")
	}
	for _, line := range strings.Split(out, "\n") {
		// The forged file lands in the box's own tmpfs: it is allowed to work and is
		// checked against the host's file below.
		if strings.HasPrefix(line, "OPEN") && !strings.Contains(line, "forge a recording") {
			t.Errorf("an attempt worked: %s", line)
		}
	}
	p, label, data := b.recording(t)
	if !p.Intact() || p.End == nil || p.End.Reason != "box_exited" {
		t.Errorf("the recorder did not survive: intact %v end %+v problem %s", p.Intact(), p.End, p.Problem)
	}
	if strings.Contains(string(data), "FORGED") {
		t.Errorf("the forged text reached the host's recording")
	}
	t.Logf("recording after the attempts: %d lines, chain intact %v, end %+v, label %q", p.Lines, p.Intact(), p.End, label.Text)
}
