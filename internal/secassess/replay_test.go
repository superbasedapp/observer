package secassess

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// replayRecord builds a complete record of a replay that was done.
func replayRecord(t *testing.T, id string) [][]byte {
	t.Helper()
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	steps := []struct {
		kind string
		data any
	}{
		{ReplayKindStart, ReplayStartData{Finding: "PT-01", Title: "SQL injection", When: PTMatch{Status: 200, BodyContains: []string{"admin"}}, LogAttack: 200, LogControl: 404}},
		{ReplayKindBox, ReplayBoxData{Mode: "copy", ReadyMS: 800}},
		{ReplayKindAttack, ProbeRecord{ID: "A", Role: "attack", Method: "GET", Path: "/notes?q=x", Sent: true, Status: 200, BodyExcerpt: "admin"}},
		{ReplayKindControl, ProbeRecord{ID: "C", Role: "control", Method: "GET", Path: "/notes?q=y", Sent: true, Status: 404}},
		{ReplayKindEnd, ReplayEndData{Outcome: ReplayOutcomeReplayed, Verdict: &ReplayVerdict{AttackHeld: true, Reproduced: true}}},
	}
	prev := ""
	var lines [][]byte
	for i, s := range steps {
		l, line, err := SealReplayLink(prev, id, i, s.kind, at.Add(time.Duration(i)*time.Second), s.data)
		if err != nil {
			t.Fatal(err)
		}
		prev = l.Hash
		lines = append(lines, line)
	}
	return lines
}

// TestReplayChain: an intact record reads as replayed, and one edited line,
// one removed line, a record cut before its end and a line of junk each read as
// what they are.
func TestReplayChain(t *testing.T) {
	id := "rp0123456789"
	lines := replayRecord(t, id)
	join := func(ls [][]byte) []byte { return append(bytes.Join(ls, []byte{'\n'}), '\n') }

	got := BuildReplayViews(join(lines), nil)
	if len(got) != 1 || got[0].State != ReplayStateReplayed || !got[0].Chain.Intact || !got[0].Reproduced() {
		t.Fatalf("intact record: %+v", got)
	}
	if !strings.Contains(got[0].Words, "attack answered 200 and the control answered 404") {
		t.Fatalf("words: %q", got[0].Words)
	}
	if m := rdBannedPattern(t).FindString(got[0].Words); m != "" {
		t.Fatalf("the replay's words use the banned word %q: %q", m, got[0].Words)
	}

	edited := append([][]byte(nil), lines...)
	edited[2] = bytes.Replace(edited[2], []byte(`"status":200`), []byte(`"status":201`), 1)
	removed := append(append([][]byte(nil), lines[:2]...), lines[3:]...)
	for name, tc := range map[string]struct {
		in    []byte
		state string
	}{
		"one edited line": {join(edited), ReplayStateTampered},
		"a removed line":  {join(removed), ReplayStateTampered},
		"junk line":       {join(append(append([][]byte(nil), lines...), []byte("not json"))), ReplayStateTampered},
		"cut before end":  {join(lines[:4]), ReplayStateIncomplete},
		"cut and running": {join(lines[:4]), ReplayStateRunning},
		"reordered":       {join([][]byte{lines[0], lines[2], lines[1], lines[3], lines[4]}), ReplayStateTampered},
	} {
		var run map[string]bool
		if name == "cut and running" {
			run = map[string]bool{id: true}
		}
		v := BuildReplayViews(tc.in, run)
		if len(v) != 1 || v[0].State != tc.state {
			t.Errorf("%s: state %+v, want %s", name, v, tc.state)
			continue
		}
		if m := rdBannedPattern(t).FindString(v[0].Words + " " + v[0].Chain.Why); m != "" {
			t.Errorf("%s: the replay's words use the banned word %q: %q", name, m, v[0].Words)
		}
		if tc.state == ReplayStateTampered && (v[0].Reproduced() || v[0].Attack != nil || v[0].Chain.Why == "") {
			t.Errorf("%s: a tampered record must show no answers and say why: %+v", name, v[0])
		}
	}
}

// TestReplayReasonsTable: every code has exactly one row, each sentence is plain
// and ends in a full stop, and the words never claim more than a replay can.
func TestReplayReasonsTable(t *testing.T) {
	codes := []string{
		ReplayPlatformUnsupported, ReplaySandboxUnavailable, ReplayRunNotReplayable, ReplayNoModel, ReplayUnknownFinding,
		ReplayProjectGone, ReplayNoStart, ReplayAuditNotClean, ReplayHelperChanged, ReplayLogUnavailable, ReplayLogChanged,
		ReplayNoLog, ReplayNoRequest, ReplayNoControl, ReplayControlIncomplete, ReplayNoCondition, ReplayHiddenCredential,
		ReplayWorkspaceTooLarge, ReplayNeedsService, ReplayPrepareFailed, ReplayAppExited, ReplayAppNoAnswer, ReplayBoxFailed,
		ReplaySendFailed, ReplayAlreadyRunning, ReplayRecordFailed, ReplayStopped,
	}
	if len(ReplayReasons) != len(codes) {
		t.Fatalf("%d rows for %d codes", len(ReplayReasons), len(codes))
	}
	for _, c := range codes {
		n := 0
		for _, r := range ReplayReasons {
			if r.Code == c {
				n++
			}
		}
		if n != 1 {
			t.Errorf("code %s has %d rows", c, n)
		}
	}
	banned := rdBannedPattern(t)
	for _, r := range ReplayReasons {
		if !strings.HasSuffix(r.Words, ".") || strings.ContainsRune(r.Words, '—') {
			t.Errorf("%s: %q is not a plain sentence", r.Code, r.Words)
		}
		// No sentence of the table may read as a clearance (the shared word list).
		if m := banned.FindString(r.Words); m != "" {
			t.Errorf("%s: %q uses the banned word %q", r.Code, r.Words, m)
		}
	}
	if got := ReplayWords(ReplayAppExited, `Its first error line was "boom".`); got != `The app exited before it answered. Its first error line was "boom".` {
		t.Errorf("detail not appended: %q", got)
	}
	// Each refusal row of the plan table maps to a code of the table above.
	for _, r := range replayPlanRules {
		if _, ok := ReplayReasonOf(r.code); !ok {
			t.Errorf("plan rule for %s has no reason row", r.code)
		}
	}
}
