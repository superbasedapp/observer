package secrecord

import (
	"strings"
	"testing"
)

func parsedWith(st Stats, end bool, flows ...FlowNote) *Parsed {
	p := &Parsed{Lines: 3, Stats: &st, Flows: flows}
	if end {
		p.End = &End{Reason: "box_exited"}
	}
	return p
}

// TestLabelRules is the table of label rows, one case per row.
func TestLabelRules(t *testing.T) {
	rows := []struct {
		row   string
		mode  string
		why   string
		p     *Parsed
		state string
		has   string
	}{
		{"L1", ModeOff, "", nil, LabelNotRecorded, "switched off"},
		{"L2", ModeRefused, "The box shares this machine's network.", nil, LabelNotRecorded, "shares this machine"},
		{"L3", ModeUnavailable, "Recording is not available on this system.", nil, LabelNotRecorded, "not available on this system"},
		{"L4 none", ModeNone, "", nil, LabelNotRecorded, "without a recording"},
		{"L4 missing", ModeOn, "", nil, LabelNotRecorded, "file is missing"},
		{"L5", ModeOn, "", &Parsed{Lines: 2, Problem: ProblemChain, ProblemLine: 3}, LabelDamaged, "line 3"},
		{"L6", ModeOn, "", parsedWith(Stats{}, false), LabelIncomplete, "no closing line"},
		{"L7 kernel drops", ModeOn, "", parsedWith(Stats{KernelDrops: 12, KernelPackets: 4031}, true), LabelIncomplete, "12 of 4,031 packets"},
		{"L7 gap", ModeOn, "", parsedWith(Stats{Gaps: 1, GapBytes: 4096}, true), LabelIncomplete, "1 gap"},
		{"L7 midstream", ModeOn, "", parsedWith(Stats{Midstream: 2}, true), LabelIncomplete, "start of 2 connections"},
		{"L7 queue", ModeOn, "", parsedWith(Stats{QueueDrops: 3}, true), LabelIncomplete, "could not keep up"},
		{"L7 cap", ModeOn, "", &Parsed{Lines: 3, Capped: true, End: &End{}, Stats: &Stats{Dropped: 9}}, LabelIncomplete, "size limit"},
		{"L8", ModeOn, "", parsedWith(Stats{KernelPackets: 100}, true), LabelRecorded, ""},
	}
	for _, r := range rows {
		got := LabelFor(r.mode, r.why, r.p)
		if got.State != r.state || !strings.Contains(got.Detail, r.has) {
			t.Errorf("%s: %+v, want state %q detail with %q", r.row, got, r.state, r.has)
		}
		if r.state == LabelNotRecorded && got.Text != "Not recorded" {
			t.Errorf("%s: text %q", r.row, got.Text)
		}
	}
}

// TestUnreadableDoesNotMakeItIncomplete says HTTPS and HTTP/2 are listed, not a
// loss, and the label still names them.
func TestUnreadableDoesNotMakeItIncomplete(t *testing.T) {
	p := parsedWith(Stats{}, true, FlowNote{Kind: FlowTLS}, FlowNote{Kind: FlowH2}, FlowNote{Kind: FlowGap})
	l := LabelFor(ModeOn, "", p)
	if l.State != LabelRecorded || l.Unreadable != 2 || !strings.Contains(l.UnreadableText, "HTTPS") || !strings.Contains(l.UnreadableText, "HTTP/2") {
		t.Fatalf("%+v", l)
	}
}

// TestNoBannedWords keeps "verified" and "confirmed" out of every label text.
func TestNoBannedWords(t *testing.T) {
	var all []string
	for _, r := range []struct {
		mode string
		p    *Parsed
	}{
		{ModeOff, nil},
		{ModeRefused, nil},
		{ModeUnavailable, nil},
		{ModeNone, nil},
		{ModeOn, nil},
		{ModeOn, &Parsed{Lines: 1, Problem: ProblemShape, ProblemLine: 1}},
		{ModeOn, parsedWith(Stats{KernelDrops: 1, Gaps: 1, Midstream: 1, Evicted: 1, Fragments: 1, Malformed: 1, QueueDrops: 1, Dropped: 1, Capped: true}, true, FlowNote{Kind: FlowTLS})},
	} {
		l := LabelFor(r.mode, "", r.p)
		all = append(all, l.Text, l.Detail, l.UnreadableText)
	}
	for _, kind := range []string{FlowTLS, FlowH2, FlowWebSocket, FlowTunnel, FlowOther} {
		all = append(all, flowWords(kind))
	}
	for _, s := range all {
		low := strings.ToLower(s)
		if strings.Contains(low, "verified") || strings.Contains(low, "confirmed") || strings.ContainsRune(s, '—') {
			t.Errorf("banned word or dash in %q", s)
		}
	}
}
