//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// fixtureInBox copies the notes fixture app into the box's workspace.
func fixtureInBox(t *testing.T, b *recBox) {
	t.Helper()
	if err := os.CopyFS(filepath.Join(b.workspace, "fixture"), os.DirFS(filepath.Join("..", "..", "testdata", "secassess", "app"))); err != nil {
		t.Fatalf("copy the fixture app: %v", err)
	}
}

// startFixture is the shell prefix that starts the notes fixture on the box's
// loopback and waits for its port.
func startFixture(b *recBox) string {
	return fmt.Sprintf(`cd %[1]q/fixture
OBSERVER_SECASSESS_FIXTURE=1 python3 server.py --port %[2]d --max-seconds 120 > ../fixture.out 2>&1 &
for i in $(seq 1 100); do (exec 9<>/dev/tcp/127.0.0.1/%[2]d) 2>/dev/null && break; sleep 0.1; done
cd %[1]q
`, b.workspace, e2eAppPort)
}

// browserPath is the headless Chromium the check runs in the box (read-only
// through the box's whole-root read-only bind).
func browserPath(t *testing.T) string {
	t.Helper()
	for _, p := range []string{
		os.Getenv("OBSERVER_SECASSESS_RECORD_CHROME"),
		"/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
		"/usr/bin/google-chrome",
	} {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Skip("no headless Chromium on this machine (set OBSERVER_SECASSESS_RECORD_CHROME)")
	return ""
}

// TestRecordE2EChromium is case 6: headless Chromium inside the box loads a page
// of the app and its requests are in the recording.
func TestRecordE2EChromium(t *testing.T) {
	recordE2E(t)
	chrome := browserPath(t)
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort, e2eAppPort + 1}})
	fixtureInBox(t, b)
	script := startFixture(b) + fmt.Sprintf(`%[1]q --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --disable-crash-reporter --no-first-run --user-data-dir=%[2]q/chromeprofile --virtual-time-budget=8000 --dump-dom http://127.0.0.1:%[3]d/ > dom.html 2> chrome.err
echo "chrome exit $?"
grep -c "<" dom.html | sed 's/^/DOM-LINES /'
kill %%1
`, chrome, b.workspace, e2eAppPort)
	out, err := b.runBox(t, script, 120*time.Second)
	if err != nil {
		t.Fatalf("box failed: %v\n%s", err, out)
	}
	t.Logf("what ran in the box:\n%s", out)
	p, label, _ := b.recording(t)
	if !p.Intact() {
		t.Fatalf("chain: %s", p.Problem)
	}
	var paths []string
	ua := false
	for _, ex := range p.Exchanges {
		if ex.Req == nil {
			continue
		}
		paths = append(paths, fmt.Sprintf("%s %s -> %d", ex.Req.Method, ex.Req.Path, ex.Resp.Status))
		for _, h := range ex.Req.Headers {
			if strings.EqualFold(h.N, "User-Agent") && strings.Contains(h.V, "Chrome") {
				ua = true
			}
		}
	}
	t.Logf("the recording holds %d exchanges (label %q):\n  %s", len(p.Exchanges), label.Text, strings.Join(paths, "\n  "))
	if !ua {
		t.Errorf("no recorded request carries a Chrome user agent")
	}
	var root, sub bool
	for _, ex := range p.Exchanges {
		if ex.Req != nil && ex.Req.Path == "/" {
			root = true
		}
		if ex.Req != nil && strings.HasPrefix(ex.Req.Path, "/static/") {
			sub = true
		}
	}
	if !root || !sub {
		t.Errorf("the page (%v) or its subresources (%v) are missing from the recording", root, sub)
	}
	if label.State != secrecord.LabelRecorded {
		t.Errorf("label %q: %s", label.State, label.Detail)
	}
}

// nucleiProgram unpacks the pinned nuclei program from the release zip named by
// OBSERVER_SECASSESS_RECORD_NUCLEI_ZIP after checking the zip against the pin
// (size and sha256, secengine's constants). It returns the directory holding
// the program.
func nucleiProgram(t *testing.T) string {
	t.Helper()
	zp := os.Getenv("OBSERVER_SECASSESS_RECORD_NUCLEI_ZIP")
	if zp == "" {
		t.Skip("set OBSERVER_SECASSESS_RECORD_NUCLEI_ZIP to the pinned nuclei release zip")
	}
	raw, err := os.ReadFile(zp)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != secengine.NucleiZipSHA256 || int64(len(raw)) != secengine.NucleiZipBytes {
		t.Fatalf("the zip is not the pinned release: sha256 %s, %d bytes (pin %s, %d)", got, len(raw), secengine.NucleiZipSHA256, secengine.NucleiZipBytes)
	}
	t.Logf("zip matches the pin: sha256 %s, %d bytes", secengine.NucleiZipSHA256, len(raw))
	zr, err := zip.NewReader(strings.NewReader(string(raw)), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, f := range zr.File {
		if f.Name != secengine.NucleiProgram {
			continue
		}
		if int64(f.UncompressedSize64) > secengine.NucleiMaxProgramBytes {
			t.Fatalf("the program is larger than the pin allows")
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(filepath.Join(dir, secengine.NucleiProgram), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, io.LimitReader(rc, secengine.NucleiMaxProgramBytes)); err != nil {
			t.Fatal(err)
		}
		_ = out.Close()
		_ = rc.Close()
		return dir
	}
	t.Fatal("the zip holds no nuclei program")
	return ""
}

const recNucleiTemplate = `id: record-e2e-help
info:
  name: recording end-to-end check
  author: observer
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/static/help.txt"
      - "{{BaseURL}}/does-not-exist-record-e2e"
    matchers-condition: or
    matchers:
      - type: status
        status:
          - 200
      - type: status
        status:
          - 404
`

// TestRecordE2ENuclei is case 7: the pinned nuclei program runs inside the box
// against the app (a tiny local template, no template download, no update
// check, no out-of-band server) and its requests are in the recording.
func TestRecordE2ENuclei(t *testing.T) {
	recordE2E(t)
	bin := nucleiProgram(t)
	b := prepRecorded(t, recOpts{ports: []int{e2eAppPort, e2eAppPort + 1}, extraRO: []string{bin}})
	fixtureInBox(t, b)
	b.writeWS(t, "tmpl/record-e2e.yaml", recNucleiTemplate, 0o644)
	flags := strings.Join(secengine.NucleiFlags(), " ")
	script := startFixture(b) + fmt.Sprintf(`HOME=%[2]q/nhome %[1]q/nuclei -u http://127.0.0.1:%[3]d -t %[2]q/tmpl/record-e2e.yaml %[4]s -o nuclei.out > nuclei.stdout 2> nuclei.stderr
echo "nuclei exit $?"
echo "nuclei findings: $(wc -l < nuclei.out) line(s); stderr: $(head -c 300 nuclei.stderr)"
kill %%1
`, bin, b.workspace, e2eAppPort, flags)
	out, err := b.runBox(t, script, 150*time.Second)
	if err != nil {
		t.Fatalf("box failed: %v\n%s", err, out)
	}
	t.Logf("what ran in the box:\n%s", out)
	p, label, _ := b.recording(t)
	if !p.Intact() {
		t.Fatalf("chain: %s", p.Problem)
	}
	seen := map[string]bool{}
	for _, ex := range p.Exchanges {
		if ex.Req != nil {
			seen[ex.Req.Path] = true
			t.Logf("recorded: %s %s -> %d (User-Agent %s)", ex.Req.Method, ex.Req.Path, ex.Resp.Status, headerOf(ex.Req.Headers, "User-Agent"))
		}
	}
	if !seen["/static/help.txt"] || !seen["/does-not-exist-record-e2e"] {
		t.Errorf("nuclei's two requests are not both in the recording: %v", seen)
	}
	if label.State != secrecord.LabelRecorded {
		t.Errorf("label %q: %s", label.State, label.Detail)
	}
}

// headerOf is a recorded header's value (empty when absent).
func headerOf(hs []secrecord.Header, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h.N, name) {
			return h.V
		}
	}
	return ""
}
