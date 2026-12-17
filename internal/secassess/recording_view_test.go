package secassess

import (
	"strings"
	"testing"
)

// TestRecordingInExports: both exports carry the run's recording view, and a run
// that was not recorded says so in them (the export never reads as a clean run).
func TestRecordingInExports(t *testing.T) {
	recorded := &RecordingView{
		State: RecordingRecorded, Text: "Recorded by Observer outside the box", ChainIntact: true, Note: RecordingNote,
		Counters: &RecordingCounters{Requests: 3, Connections: 2, KernelPackets: 40},
		Probes: []RecordingProbe{
			{ID: "p1", State: "held", Words: "The recording holds this request and an answer with status 200.", Status: 200},
			{ID: "p2", State: "none", Words: "The recording is whole and holds no such request."},
		},
	}
	none := &RecordingView{State: RecordingNotRecorded, Text: "Not recorded", Detail: "Recording was switched off in the settings for this run.", Note: RecordingNote}
	for _, c := range []struct {
		name string
		v    *RecordingView
		want []string
	}{
		{"recorded", recorded, []string{"Recording from outside the box", "Recorded by Observer outside the box", "hash chain holds", "Requests decoded: 3 in 2 connections", "request and answer held", "not seen"}},
		{"not recorded", none, []string{"Not recorded", "switched off in the settings"}},
	} {
		md := RenderMarkdown(ExportMeta{Recording: c.v}, Result{})
		for _, w := range c.want {
			if !strings.Contains(md, w) {
				t.Errorf("%s: the Markdown export lacks %q:\n%s", c.name, w, md)
			}
		}
		js, err := RenderExportJSON(ExportMeta{Recording: c.v}, Result{})
		if err != nil || !strings.Contains(string(js), `"recording"`) || !strings.Contains(string(js), c.v.Text) {
			t.Errorf("%s: the JSON export lacks the recording: %v", c.name, err)
		}
	}
	if md := RenderMarkdown(ExportMeta{}, Result{}); strings.Contains(md, "Recording from outside the box") {
		t.Error("a run with no recording view has a recording section")
	}
	if got, n := ShownRecording(&RecordingView{HolderLog: "token abc"}, func(s string) string { return strings.ReplaceAll(s, "abc", "[REDACTED]") }); n != 1 || strings.Contains(got.HolderLog, "abc") {
		t.Errorf("display redaction of the holder log: %+v %d", got, n)
	}
}
