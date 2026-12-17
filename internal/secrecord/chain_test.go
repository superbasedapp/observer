package secrecord

import (
	"bytes"
	"strings"
	"testing"
)

func sample(t *testing.T, cap int64) (*bytes.Buffer, *Writer) {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf, "run1", cap)
	at := testNow
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(w.Append(LineStart, at, Start{V: 1, Run: "run1", Ports: []uint16{8080}, CapBytes: cap, Tap: "af_packet_lo", Host: "linux"}))
	c := newConn(t, 41100, target)
	c.open().send(true, get("/a")).send(false, ok("a")).send(true, get("/b")).send(false, ok("b")).closeBoth()
	ex, _, ctr := run(t, []uint16{target}, c)
	for _, e := range ex {
		must(w.Append(KindExchange, at, e))
	}
	must(w.Append(LineStats, at, NewStats(ctr, TapCounts{Packets: 20}, w)))
	must(w.Append(LineEnd, at, End{Reason: "box_exited"}))
	return &buf, w
}

// TestChainTamper checks that an intact file reads clean and that each kind of
// edit (a changed byte, a removed line, a swapped pair, a cut tail, a foreign
// run) is found.
func TestChainTamper(t *testing.T) {
	buf, _ := sample(t, 0)
	good := buf.String()
	if p := Parse([]byte(good), "run1"); !p.Intact() || p.End == nil || len(p.Exchanges) != 2 || p.Stats == nil || p.Lines != 5 {
		t.Fatalf("intact file: %+v", p)
	}
	lines := strings.Split(strings.TrimSuffix(good, "\n"), "\n")
	join := func(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }
	rows := []struct {
		name string
		data []byte
		run  string
		want string
	}{
		{"a changed byte", []byte(strings.Replace(good, `"/b"`, `"/c"`, 1)), "run1", ProblemChain},
		{"a removed line", join(append(append([]string{}, lines[:2]...), lines[3:]...)), "run1", ProblemChain},
		{"two lines swapped", join([]string{lines[0], lines[2], lines[1], lines[3], lines[4]}), "run1", ProblemChain},
		{"another run", []byte(good), "run2", ProblemRun},
		{"not a line", append([]byte(good), []byte("hello\n")...), "run1", ProblemBadLine},
		{"a line after the end", join(append(append([]string{}, lines...), lines[4])), "run1", ProblemChain},
	}
	for _, row := range rows {
		if p := Parse(row.data, row.run); p.Problem != row.want {
			t.Errorf("%s: problem %q, want %q", row.name, p.Problem, row.want)
		}
	}
	// A cut tail keeps the chain (it is a prefix) but has no end line.
	cut := Parse(join(lines[:3]), "run1")
	if !cut.Intact() || cut.End != nil {
		t.Fatalf("cut tail: %+v", cut)
	}
	if l := LabelFor(ModeOn, "", cut); l.State != LabelIncomplete {
		t.Fatalf("a cut file labelled %q", l.State)
	}
}

// TestCapKeepsTheEnd fills the cap and checks that the stats and the end line
// still close the file and that the cap is announced once.
func TestCapKeepsTheEnd(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf, "run1", 3000)
	_ = w.Append(LineStart, testNow, Start{V: 1, Run: "run1"})
	c := newConn(t, 41101, target).open()
	for i := 0; i < 40; i++ {
		c.send(true, get("/p")).send(false, ok(strings.Repeat("y", 200)))
	}
	r := NewRecorder(Config{Ports: []uint16{target}, Redact: testRedact})
	for _, f := range c.frames {
		for _, it := range r.Frame(f, testNow) {
			_ = w.Append(it.Kind, testNow, it.Data)
		}
	}
	_ = w.Append(LineStats, testNow, NewStats(r.Counters(), TapCounts{}, w))
	_ = w.Append(LineEnd, testNow, End{Reason: "box_exited"})
	p := Parse(buf.Bytes(), "run1")
	if !p.Intact() || p.End == nil || !p.Capped || w.Dropped() == 0 || strings.Count(buf.String(), `"kind":"capped"`) != 1 {
		t.Fatalf("capped file: intact=%v end=%v capped=%v dropped=%d", p.Intact(), p.End != nil, p.Capped, w.Dropped())
	}
	if l := LabelFor(ModeOn, "", p); l.State != LabelIncomplete || !strings.Contains(l.Detail, "size limit") {
		t.Fatalf("capped label %+v", l)
	}
}

// TestEndReasonOf: an end line gives one of the two known reasons, whatever the
// caller passes, so no free text can reach it.
func TestEndReasonOf(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{EndBoxExited, EndBoxExited},
		{EndStopped, EndStopped},
		{"", EndStopped},
		{"the app printed password=hunter2", EndStopped},
	} {
		if got := EndReasonOf(c.in); got != c.want {
			t.Errorf("EndReasonOf(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
