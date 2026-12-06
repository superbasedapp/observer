package docextractproc

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// TestChildFileLimits (D-3): the child holds at most ChildMaxFiles open
// descriptors and writes no file.
func TestChildFileLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix rlimits; Windows bounds the child by its job object")
	}
	res, unread := newRunner(self(t), "fds").Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, limits(5*time.Second))
	if unread != "" {
		t.Fatalf("fds: unread %q", unread)
	}
	var opened int
	if _, err := fmt.Sscanf(res.Text, "opened=%d", &opened); err != nil || opened+3 > ChildMaxFiles {
		t.Fatalf("the child opened %q more descriptors past its stdin, stdout and stderr; the bound is %d in all", res.Text, ChildMaxFiles)
	}
	res, unread = newRunner(self(t), "fsize").Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, limits(5*time.Second))
	if unread != "" || res.Text != "written=false" {
		t.Fatalf("fsize: %q (unread %q), want the write refused", res.Text, unread)
	}
}

// TestAnswerAtTheDeadlineIsRead (nit): a child that exited 0 with its
// answer is read even when the parent's deadline passed while it reaped
// it (the race read it as time).
func TestAnswerAtTheDeadlineIsRead(t *testing.T) {
	ok := exec.Command(self(t), "-test.run=^$") //nolint:gosec // G204: the test binary itself, running no test
	if err := ok.Run(); err != nil {
		t.Fatal(err)
	}
	e := endingOf(true, ok.ProcessState, -1, time.Second)
	e.wellFormed = true
	if e.deadline || outcome(e) != "" {
		t.Fatalf("a child that exited 0 at the deadline: %+v, outcome %q, want read", e, outcome(e))
	}
	// A child the deadline killed is still time.
	hang := exec.Command(self(t), "-test.run=^$") //nolint:gosec // G204: the test binary itself
	if err := hang.Start(); err != nil {
		t.Fatal(err)
	}
	_ = hang.Process.Kill()
	_ = hang.Wait()
	if e := endingOf(true, hang.ProcessState, -1, time.Second); !e.deadline || outcome(e) != docextract.ReasonTime {
		t.Fatalf("a child killed at the deadline: %+v, want time", e)
	}
}

// TestSubMillisecondDeadline (nit): less than a millisecond left is time,
// never a request with deadline 0 (which the child refused, read as
// bytes); a request rounds the time left up.
func TestSubMillisecondDeadline(t *testing.T) {
	lim := docextract.DefaultLimits()
	lim.Deadline = time.Now().Add(900 * time.Microsecond)
	if _, unread := newRunner(self(t), "ok").Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, lim); unread != docextract.ReasonTime {
		t.Fatalf("0.9 ms left: unread %q, want time", unread)
	}
	for left, want := range map[time.Duration]int64{time.Millisecond: 1, 1500 * time.Microsecond: 2, 2 * time.Second: 2000} {
		if got := deadlineMS(left); got != want {
			t.Errorf("deadlineMS(%s) = %d, want %d", left, got, want)
		}
	}
}

// TestCPUKillTable (D-5) pins one case per row of the CPU-kill table: a
// Windows job's CPU kill reads as time.
func TestCPUKillTable(t *testing.T) {
	const limit = 3 * time.Second
	cases := []struct {
		name string
		e    cpuEvidence
		want bool
	}{
		{"the job ended a process for a limit", cpuEvidence{limitKills: 1, exitOnly: true, nonZero: true, cpu: time.Millisecond, limit: limit}, true},
		{"the job ended none for a limit", cpuEvidence{limitKills: 0, exitOnly: true, nonZero: true, cpu: limit, limit: limit}, false},
		{"SIGKILL at the CPU bound", cpuEvidence{limitKills: -1, sigkill: true, cpu: limit, limit: limit}, true},
		{"a kill reported as an exit code at the CPU bound", cpuEvidence{limitKills: -1, exitOnly: true, nonZero: true, cpu: limit - 200*time.Millisecond, limit: limit}, true},
		{"not the CPU bound", cpuEvidence{limitKills: -1, sigkill: true, cpu: time.Second, limit: limit}, false},
	}
	if len(cases) != len(cpuRules) {
		t.Fatalf("%d cases for %d rules", len(cases), len(cpuRules))
	}
	for i, c := range cases {
		if cpuRules[i].name != c.name || cpuLimitEnded(c.e) != c.want {
			t.Errorf("row %d %q: got %v, want %v (rule %q)", i, c.name, cpuLimitEnded(c.e), c.want, cpuRules[i].name)
		}
	}
	// A Windows CPU kill as the outcome table sees it: unread time.
	e := ending{started: true, cpuLimit: cpuLimitEnded(cases[0].e)}
	if outcome(e) != docextract.ReasonTime {
		t.Fatalf("a job CPU kill: outcome %q, want time", outcome(e))
	}
}

// TestStderrExcerpt: the first line, bounded, printable ASCII only.
func TestStderrExcerpt(t *testing.T) {
	for in, want := range map[string]string{
		"fatal error: runtime: out of memory\n\ngoroutine 1": "fatal error: runtime: out of memory",
		"panic: x\x00\x1b[31m":                               "panic: x??[31m",
		strings.Repeat("a", 500):                             strings.Repeat("a", maxStderrExcerpt),
		"":                                                   "",
	} {
		if got := stderrExcerpt([]byte(in)); got != want {
			t.Errorf("stderrExcerpt(%q) = %q, want %q", in, got, want)
		}
	}
}

// logCapture replaces the log seams for one test.
type logCapture struct {
	mu    sync.Mutex
	warns []string
	errs  []string
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	c := &logCapture{}
	oldW, oldE := logEnding, logError
	logEnding = func(msg string, args ...any) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.warns = append(c.warns, fmt.Sprint(append([]any{msg}, args...)...))
	}
	logError = func(msg string, args ...any) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.errs = append(c.errs, fmt.Sprint(append([]any{msg}, args...)...))
	}
	t.Cleanup(func() { logEnding, logError = oldW, oldE })
	return c
}

// TestNonReadEndingsAreLoggedAndCounted (D-1): each non-read ending is
// counted by its outcome row and logged with the exit status and the first
// stderr line, at most once per row per logEvery, never with file content.
func TestNonReadEndingsAreLoggedAndCounted(t *testing.T) {
	logs := captureLogs(t)
	before := CurrentStatus().Endings["crashed or out of memory"]
	const secret = "file text that must never be logged"
	r := newRunner(self(t), "stderr")
	for i := 0; i < 3; i++ {
		if _, unread := r.Extract(docextract.Input{Data: []byte(secret), Format: docextract.FormatText}, limits(5*time.Second)); unread != docextract.ReasonBytes {
			t.Fatalf("unread %q, want bytes", unread)
		}
	}
	if got := CurrentStatus().Endings["crashed or out of memory"] - before; got != 3 {
		t.Fatalf("counted %d crashes, want 3", got)
	}
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if len(logs.warns) != 1 {
		t.Fatalf("%d log lines for 3 endings in a minute, want 1: %q", len(logs.warns), logs.warns)
	}
	line := logs.warns[0]
	for _, want := range []string{"crashed or out of memory", "exit status 2", "fatal error: runtime: out of memory"} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, secret) || strings.Contains(line, "second line") {
		t.Errorf("log line %q carries file content or more than the first stderr line", line)
	}
}

// TestSelfCheck (D-1): the start-up check reads through a working child
// and names the cause of a failing one in one error line with the switch.
func TestSelfCheck(t *testing.T) {
	if err := newRunner(self(t)).selfCheck(); err != nil {
		t.Fatalf("a working child: %v", err)
	}
	for mode, want := range map[string]string{"crash": "crashed or out of memory", "garbage": "not well formed"} {
		if err := newRunner(self(t), mode).selfCheck(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want it to name %q", mode, err, want)
		}
	}
	if err := newRunner("/nonexistent/observer").selfCheck(); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Errorf("no binary: %v", err)
	}

	logs := captureLogs(t)
	defer setInstalled(nil, "", "")
	setInstalled(newRunner(self(t), "crash"), ModeProcess, "")
	if s := CurrentStatus(); s.Mode != ModeProcess || s.Check != CheckNotRun {
		t.Fatalf("before the check: %+v", s)
	}
	StartSelfCheck(0)
	deadline := time.Now().Add(20 * time.Second)
	for {
		logs.mu.Lock()
		n := len(logs.errs)
		logs.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	logs.mu.Lock()
	defer logs.mu.Unlock()
	if len(logs.errs) != 1 || !strings.Contains(logs.errs[0], ModeEnv+"="+ModeInProcess) || !strings.Contains(logs.errs[0], "crashed") {
		t.Fatalf("start-up check errors %q, want one line naming the cause and the switch", logs.errs)
	}
	if s := CurrentStatus(); !strings.Contains(s.Check, "crashed") {
		t.Fatalf("status after a failed check: %+v", s)
	}
	setInstalled(nil, ModeInProcess, "")
	if err := SelfCheck(); err != nil {
		t.Fatalf("in process there is no child to check: %v", err)
	}
}

// TestRealBinaryChild (D-1) runs a real read (text, docx, pdf) through the
// child of each binary named in SBO_DOCEXTRACT_CHILD_BINARIES (a
// colon-separated list of built observer, observer-org and
// observer-aigateway): the child's answer is the in-process read, and the
// mean cost of a child read over an in-process one is logged. (Peak RSS is
// measured outside Go: a child's ru_maxrss here would include this test
// process's own RSS at exec.) Skipped when unset (the
// handback records the measured figures; rerun it on a release build).
func TestRealBinaryChild(t *testing.T) {
	list := os.Getenv("SBO_DOCEXTRACT_CHILD_BINARIES")
	if list == "" {
		t.Skip("SBO_DOCEXTRACT_CHILD_BINARIES not set")
	}
	files := []struct {
		name string
		in   docextract.Input
		want string
	}{
		{"text", docextract.Input{Data: []byte("a plain text attachment"), Format: docextract.FormatText}, "a plain text attachment"},
		{"docx", docextract.Input{Data: minimalDOCX(t, "a word document"), Format: docextract.FormatDOCX}, "a word document"},
		{"pdf", docextract.Input{Data: minimalPDF("a pdf page"), Format: docextract.FormatPDF}, "a pdf page"},
		// Large legitimate files near the inflation bound: the read must
		// end in the child (partial at the character bound), never as an
		// out-of-memory exit under the child's hard memory bound.
		{"docx-60MiB", docextract.Input{Data: minimalDOCX(t, strings.Repeat("lorem ipsum dolor sit amet ", 60<<20/27)), Format: docextract.FormatDOCX}, "lorem ipsum"},
		{"pdf-60MiB", docextract.Input{Data: flatePDF(t, strings.Repeat("BT /F1 12 Tf 72 720 Td (lorem ipsum dolor) Tj ET\n", 60<<20/48)), Format: docextract.FormatPDF}, "lorem ipsum"},
	}
	for _, bin := range strings.Split(list, ":") {
		r := newRunner(bin)
		r.args = nil
		if err := r.selfCheck(); err != nil {
			t.Fatalf("%s: start-up check: %v", bin, err)
		}
		for _, f := range files {
			n := 20
			if len(f.in.Data) > 1<<20 || strings.Contains(f.name, "MiB") {
				n = 3
			}
			var child time.Duration
			for i := 0; i < n; i++ {
				start := time.Now()
				lim := limits(5 * time.Second)
				res, e := r.run(f.in, lim.MaxChars, 5*time.Second)
				child += time.Since(start)
				want := docextract.Extract(f.in, limits(5*time.Second))
				if outcome(e) != "" || res != want || !strings.Contains(want.Text, f.want) && want.Status == docextract.StatusRead {
					t.Fatalf("%s %s: child %+v, in process %+v (ending %+v)", bin, f.name, res, want, e)
				}
			}
			start := time.Now()
			for i := 0; i < n; i++ {
				docextract.Extract(f.in, limits(5*time.Second))
			}
			inProc := time.Since(start)
			d := time.Duration(n)
			t.Logf("%s %s (%d bytes): child read %s, in process %s, spawn cost %s (mean of %d)",
				bin, f.name, len(f.in.Data), (child / d).Round(10*time.Microsecond), (inProc / d).Round(time.Microsecond),
				((child - inProc) / d).Round(10*time.Microsecond), n)
		}
	}
}

// minimalDOCX is a one-paragraph Word document.
func minimalDOCX(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"word/document.xml":   `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`,
	} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// minimalPDF is a one-page PDF showing text in a standard font.
func minimalPDF(text string) []byte {
	content := "BT /F1 12 Tf 72 720 Td (" + text + ") Tj ET"
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// TestStartUpCountsAgainstTheRead (D-1 measurement): the binary's own
// start-up ran before the child reads, so the child's wall deadline is the
// parent's (never later than left after the parent wrote) and its CPU
// bound sits above the CPU its start-up used (a 1.3 s start-up under a
// bound of left plus 1 s left the read almost nothing, or killed it).
func TestStartUpCountsAgainstTheRead(t *testing.T) {
	start := time.Now()
	q := request{DeadlineMS: 2000, DeadlineUnixMS: start.Add(-600 * time.Millisecond).Add(2 * time.Second).UnixMilli()}
	if got := childDeadline(start, q); got.After(start.Add(1400*time.Millisecond + time.Millisecond)) {
		t.Fatalf("child deadline %s after start, want the parent's (1.4 s)", got.Sub(start))
	}
	if got := childDeadline(start, request{DeadlineMS: 2000}); !got.Equal(start.Add(2 * time.Second)) {
		t.Fatalf("no wall deadline: %s", got.Sub(start))
	}
	for _, c := range []struct {
		used, d time.Duration
		want    uint64
	}{{0, 3 * time.Second, 3}, {1300 * time.Millisecond, 3 * time.Second, 5}, {100 * time.Millisecond, 1500 * time.Millisecond, 2}} {
		if got := cpuLimitSeconds(c.used, c.d); got != c.want {
			t.Errorf("cpuLimitSeconds(%s, %s) = %d, want %d", c.used, c.d, got, c.want)
		}
	}
	var b bytes.Buffer
	if err := writeRequest(&b, docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, 10, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	q2, _, err := readRequest(&b, 10)
	if err != nil || q2.DeadlineUnixMS < time.Now().Add(time.Second).UnixMilli() {
		t.Fatalf("request %+v (%v): want the wall deadline carried", q2, err)
	}
}

// flatePDF is a one-page PDF whose content stream is content, Flate
// compressed.
func flatePDF(t *testing.T, content string) []byte {
	t.Helper()
	var z bytes.Buffer
	w, err := zlib.NewWriterLevel(&z, zlib.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	stream := z.String()
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(stream), stream),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\n%%%%EOF\n", len(objs)+1)
	return b.Bytes()
}
