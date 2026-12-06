package docextractproc

import (
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
	"github.com/marmutapp/superbased-observer/internal/promptturn"
)

// TestMain makes this test binary the child when a runner starts it: with
// ChildArg alone it is the real child (RunChild); with a further argument
// it is a fake child that misbehaves in the named way, after setting the
// same limits the real child sets.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == ChildArg {
		if len(os.Args) == 2 {
			os.Exit(RunChild(os.Stdin, os.Stdout))
		}
		os.Exit(fakeChild(os.Args[2]))
	}
	os.Exit(m.Run())
}

// fakeChild misbehaves as named, under the child's own limits.
func fakeChild(mode string) int {
	runtime.GOMAXPROCS(1)
	if err := setChildLimits(); err != nil {
		return exitLimits
	}
	q, _, err := readRequest(os.Stdin, docextract.DefaultMaxInputBytes)
	if err != nil {
		return exitBadRequest
	}
	switch mode {
	case "hang":
		time.Sleep(time.Hour)
	case "oom":
		// Past RLIMIT_DATA: the Go runtime exits (out of memory).
		var keep [][]byte
		for i := 0; i < 4096; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(j)
			}
			keep = append(keep, b)
		}
		fmt.Fprint(os.Stdout, len(keep))
	case "cpu":
		// The real child's CPU bound, spent on several threads so it runs
		// out before the parent's wall-clock kill: the kernel's kill.
		if err := setCPULimit(time.Duration(q.DeadlineMS)*time.Millisecond + time.Second); err != nil {
			return exitLimits
		}
		runtime.GOMAXPROCS(4)
		for i := 0; i < 3; i++ {
			go spin()
		}
		spin()
	case "garbage":
		fmt.Fprint(os.Stdout, "not a result")
	case "huge":
		fmt.Fprint(os.Stdout, strings.Repeat("x", 64<<20))
	case "crash":
		panic("crash")
	case "lies":
		// Well-formed JSON whose status is outside the vocabulary.
		fmt.Fprintf(os.Stdout, `{"v":%d,"status":"owned","text":"x"}`, ProtocolVersion)
	case "fds":
		// Open descriptors until the bound stops it.
		opened := 0
		for i := 0; i < 32; i++ {
			f, err := os.Open(os.DevNull)
			if err != nil {
				break
			}
			defer f.Close()
			opened++
		}
		fmt.Fprintf(os.Stdout, `{"v":%d,"status":"read","text":"opened=%d"}`, ProtocolVersion, opened)
	case "fsize":
		// Write one byte to a new regular file.
		dir, err := os.MkdirTemp("", "sbo-fsize")
		if err != nil {
			return 9
		}
		defer os.RemoveAll(dir)
		werr := os.WriteFile(dir+"/f", []byte("x"), 0o600)
		fmt.Fprintf(os.Stdout, `{"v":%d,"status":"read","text":"written=%t"}`, ProtocolVersion, werr == nil)
	case "ok":
		fmt.Fprintf(os.Stdout, `{"v":%d,"status":"read","text":"ok"}`, ProtocolVersion)
	case "stderr":
		fmt.Fprint(os.Stderr, "fatal error: runtime: out of memory\n\x00second line")
		return 2
	case "env":
		fmt.Fprintf(os.Stdout, `{"v":%d,"status":"read","text":%q}`, ProtocolVersion, strings.Join(os.Environ(), ";"))
	}
	return exitOK
}

func spin() {
	for x := 0; ; x++ {
		_ = x * x
	}
}

// self is the test binary (the child image).
func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func limits(d time.Duration) docextract.Limits {
	lim := docextract.DefaultLimits()
	lim.Deadline = time.Now().Add(d)
	return lim
}

// TestChildReadsLikeInProcess: the child's read is the in-process read.
func TestChildReadsLikeInProcess(t *testing.T) {
	r := newRunner(self(t))
	for _, in := range []docextract.Input{
		{Data: []byte("plain text, read"), Format: docextract.FormatText},
		{Data: []byte("<p>an <b>html</b> page</p><!-- a comment -->"), Format: docextract.FormatHTML},
		{Data: []byte(`{\rtf1 rich {\b text}\par more}`), Format: docextract.FormatRTF},
		{Data: []byte("%PDF-1.7 not really"), Format: docextract.FormatPDF},
	} {
		got, unread := r.Extract(in, limits(5*time.Second))
		want := docextract.Extract(in, limits(5*time.Second))
		if unread != "" || got != want {
			t.Errorf("%s: child %+v (unread %q), in process %+v", in.Format, got, unread, want)
		}
	}
}

// TestChildFailuresAreUnread: every way a child can fail is unread, with
// the reason the outcome table names, never read.
func TestChildFailuresAreUnread(t *testing.T) {
	cases := []struct {
		mode string
		d    time.Duration
		want string
		os   string
	}{
		{"hang", 300 * time.Millisecond, docextract.ReasonTime, ""},
		{"oom", 10 * time.Second, docextract.ReasonBytes, "linux"},
		{"cpu", 2 * time.Second, docextract.ReasonTime, "linux"},
		{"garbage", 5 * time.Second, docextract.ReasonBytes, ""},
		{"huge", 5 * time.Second, docextract.ReasonBytes, ""},
		{"crash", 5 * time.Second, docextract.ReasonBytes, ""},
		{"lies", 5 * time.Second, docextract.ReasonBytes, ""},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			if c.os != "" && runtime.GOOS != c.os {
				t.Skipf("the %s bound is enforced on %s", c.mode, c.os)
			}
			if c.mode == "cpu" && runtime.NumCPU() < 3 {
				t.Skip("the CPU kill needs CPU time to outrun the wall clock")
			}
			start := time.Now()
			res, unread := newRunner(self(t), c.mode).Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, limits(c.d))
			took := time.Since(start)
			if unread != c.want || res.Text != "" {
				t.Fatalf("got %+v unread %q, want unread %q and no text", res, unread, c.want)
			}
			if took > c.d+Grace+2*time.Second {
				t.Fatalf("took %s, past the deadline and the grace", took)
			}
			t.Logf("unread:%s in %s", unread, took.Round(time.Millisecond))
		})
	}
}

// TestChildGetsNoEnvironment: no variable of the parent's reaches the
// child (a secret in the server's environment never does).
func TestChildGetsNoEnvironment(t *testing.T) {
	t.Setenv("SBO_TEST_SECRET", "do-not-leak")
	res, unread := newRunner(self(t), "env").Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, limits(5*time.Second))
	if unread != "" || strings.Contains(res.Text, "do-not-leak") {
		t.Fatalf("child environment %q (unread %q)", res.Text, unread)
	}
	if runtime.GOOS != "windows" && res.Text != "" {
		t.Fatalf("child environment %q, want empty", res.Text)
	}
}

// TestOversizeInputNeverStarts: a file past the input bound is answered
// too large without a child.
func TestOversizeInputNeverStarts(t *testing.T) {
	r := newRunner("/nonexistent/never-started")
	res, unread := r.Extract(docextract.Input{Data: make([]byte, docextract.DefaultMaxInputBytes+1), Format: docextract.FormatText}, limits(time.Second))
	if unread != "" || res.Status != docextract.StatusTooLarge {
		t.Fatalf("got %+v unread %q", res, unread)
	}
	if _, unread := r.Extract(docextract.Input{Data: []byte("x"), Format: docextract.FormatText}, limits(time.Second)); unread != docextract.ReasonTime {
		t.Fatalf("a child that cannot start: unread %q, want time", unread)
	}
}

// TestOutcomeTable pins one case per row of the outcome table.
func TestOutcomeTable(t *testing.T) {
	ok := ending{started: true, exited0: true, wellFormed: true}
	with := func(f func(*ending)) ending { e := ok; f(&e); return e }
	cases := []struct {
		name string
		e    ending
		want string
	}{
		{"not started", ending{}, docextract.ReasonTime},
		{"killed at the deadline", with(func(e *ending) { e.deadline = true; e.exited0 = false }), docextract.ReasonTime},
		{"stopped at the CPU bound", with(func(e *ending) { e.cpuLimit = true; e.exited0 = false }), docextract.ReasonTime},
		{"answer past the bound", with(func(e *ending) { e.oversize = true }), docextract.ReasonBytes},
		{"crashed or out of memory", with(func(e *ending) { e.exited0 = false }), docextract.ReasonBytes},
		{"answer not well formed", with(func(e *ending) { e.wellFormed = false }), docextract.ReasonBytes},
		{"read", ok, ""},
	}
	if len(cases) != len(outcomeRules) {
		t.Fatalf("%d cases for %d rules", len(cases), len(outcomeRules))
	}
	for i, c := range cases {
		if outcomeRules[i].name != c.name || outcome(c.e) != c.want {
			t.Errorf("row %d %q: got %q, want %q (rule %q)", i, c.name, outcome(c.e), c.want, outcomeRules[i].name)
		}
	}
}

// TestCacheHitNeverSpawns: with the child runner installed, a file the
// cache remembers is answered without starting a child.
func TestCacheHitNeverSpawns(t *testing.T) {
	r := newRunner(self(t))
	spawns := 0
	promptturn.SetFileExtractor(func(in docextract.Input, lim docextract.Limits) (docextract.Result, string) {
		spawns++
		return r.Extract(in, lim)
	})
	defer promptturn.SetFileExtractor(nil)
	cache := promptturn.NewFileCache(0, 0)
	files := []promptturn.AttachedFile{{Filename: "a.txt", MediaType: "text/plain", Data: base64.StdEncoding.EncodeToString([]byte("the plan"))}}
	first := promptturn.ReadAttachedFiles(files, promptturn.ViewOptions{Cache: cache})
	second := promptturn.ReadAttachedFiles(files, promptturn.ViewOptions{Cache: cache})
	if spawns != 1 || len(first.Texts) != 1 || first.Texts[0] != "the plan" || len(second.Texts) != 1 {
		t.Fatalf("spawns %d, first %+v, second %+v", spawns, first, second)
	}
}

// TestSpawnCost measures what one child read of a small file costs over an
// in-process read (the handback and docs/admission-setup.md state it).
func TestSpawnCost(t *testing.T) {
	r := newRunner(self(t))
	r.env = append(r.env, raceChildEnv...)
	in := docextract.Input{Data: []byte("a small attachment"), Format: docextract.FormatText}
	const n = 20
	start := time.Now()
	for i := 0; i < n; i++ {
		if _, unread := r.Extract(in, limits(5*time.Second)); unread != "" {
			t.Fatalf("unread %q", unread)
		}
	}
	per := time.Since(start) / n
	t.Logf("one child read of a small file: %s (mean of %d)", per.Round(10*time.Microsecond), n)
	if per > time.Second {
		t.Fatalf("a child read costs %s", per)
	}
}

// TestDispatch: only ChildArg in the first place makes a child start.
func TestDispatch(t *testing.T) {
	for _, args := range [][]string{{"observer"}, {"observer", "serve"}, {"observer", "serve", ChildArg}} {
		if _, ok := Dispatch(args); ok {
			t.Errorf("%q dispatched as a child", args)
		}
	}
}

// TestExtractorMode: the switch selects in process; the default is the
// child runner.
func TestExtractorMode(t *testing.T) {
	f, mode, err := Extractor(func(string) string { return " in_process " })
	if f != nil || mode != ModeInProcess || err != nil {
		t.Fatalf("switch: %v %q %v", f != nil, mode, err)
	}
	f, mode, err = Extractor(func(string) string { return "" })
	if f == nil || mode != ModeProcess || err != nil {
		t.Fatalf("default: %v %q %v", f != nil, mode, err)
	}
}
