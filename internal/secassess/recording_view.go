package secassess

import (
	"strconv"
	"strings"
)

// What the live recording (lane A3) shows outside the model answer: the plain
// view of a run's recording, built by the dashboard from the recording's own
// hash-chained file (internal/secrecord), and its sections of the Markdown and
// JSON exports. The view is a carrier of words and counts. It decodes nothing
// and reads no file: this package stays pure, and the package that decodes the
// recording (secrecord) does not import this one.

// RecordingNote says what the recording shows and does not, in one place for
// the screen and the exports. The words are the sentences the plan promised: it
// shows that a request went out on the app's port, and it never replaces the
// replay.
const RecordingNote = "Observer recorded the traffic to the app's port from outside the box, in a file the agent could not see or change. It records only that port: traffic to any other port is dropped by the kernel filter before Observer sees it and is not counted. It shows that a request went out and what came back on that port. It does not show that the app itself answered, it cannot read encrypted (HTTPS), HTTP/2 or unix socket traffic, and a recording that lost packets says so. It adds to a replay in a fresh box and never replaces one."

// RecordingNoteSeveral is the note of a recording of several addresses: the same
// words with the several ports named instead of one.
const RecordingNoteSeveral = "Observer recorded the traffic to the app's ports (the addresses listed here) from outside the box, in a file the agent could not see or change. It records only those ports: traffic to any other port is dropped by the kernel filter before Observer sees it and is not counted. It shows that a request went out and what came back on one of those ports. It does not show that the app itself answered, it cannot read encrypted (HTTPS), HTTP/2 or unix socket traffic, and a recording that lost packets says so. It adds to a replay in a fresh box and never replaces one."

// RecordedAddress is one address the recorder was asked to follow: the name the
// person gave it and its port.
type RecordedAddress struct {
	Name string `json:"name"`
	Port int    `json:"port"`
}

// RecordingCounters are the counts of a recording, as the recorder wrote them
// in its last stats line.
type RecordingCounters struct {
	// KernelPackets and KernelDrops are the packet socket's own counters for the
	// traffic on the app's port.
	KernelPackets int64 `json:"kernel_packets"`
	KernelDrops   int64 `json:"kernel_drops"`
	// QueueDrops are frames the recorder had to drop because the decoder fell
	// behind.
	QueueDrops int64 `json:"queue_drops"`
	// Connections and Requests are what the decoder made of the traffic.
	Connections int64 `json:"connections"`
	Requests    int64 `json:"requests"`
	// Gaps counts holes in the byte stream of a connection, GapBytes how many
	// bytes they hold; Midstream the connections whose start was missed and
	// Evicted the ones given up for lack of room.
	Gaps      int64 `json:"gaps"`
	GapBytes  int64 `json:"gap_bytes"`
	Midstream int64 `json:"midstream"`
	Evicted   int64 `json:"evicted"`
	// Fragments and Malformed are split packets and frames that did not read.
	Fragments int64 `json:"fragments"`
	Malformed int64 `json:"malformed"`
	// OtherPort counts frames of a port the recorder was not asked to keep that
	// still reached it. The kernel filter drops other ports (the model
	// connection among them) before Observer sees them, so this is normally 0
	// and is not a count of that traffic.
	OtherPort int64 `json:"other_port"`
	// DroppedLines is how many lines the size limit kept out of the file.
	DroppedLines int64 `json:"dropped_lines"`
}

// RecordingProbe is how one request of the agent's own log stands against the
// recording.
type RecordingProbe struct {
	// ID is the probe's id in the agent's log.
	ID string `json:"id"`
	// State is one of the match states (held, status_differs, request_only,
	// none, not_readable, unknown) and Words says it in a sentence.
	State string `json:"state"`
	Words string `json:"words"`
	// Status is the status the recording holds for the request, 0 when none.
	Status int `json:"status,omitempty"`
}

// The recording states a view carries (the label's).
const (
	RecordingRecorded    = "recorded"
	RecordingIncomplete  = "incomplete"
	RecordingDamaged     = "damaged"
	RecordingNotRecorded = "not_recorded"
)

// RecordingView is a run's recording as a finding's evidence and the exports
// show it. A run with no recording still has one: its state is not_recorded and
// says why, so "not recorded" is never left to read as clean.
type RecordingView struct {
	// State is recorded, incomplete, damaged or not_recorded; Text is the
	// label, Detail the sentence that says why when it is not a clean recording.
	State  string `json:"state"`
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
	// Words is the label as one line: "Not recorded: <reason>" for a run with no
	// recording, Text for any other. A reader that shows one line shows this one,
	// so a run that is not recorded never reads as recorded or as clear.
	Words string `json:"words,omitempty"`
	// Code is the closed reason code of a recording that is not whole (the
	// secrecord codes); "" for a whole one. The screen reads the fix of the
	// reason from it.
	Code string `json:"code,omitempty"`
	// Unreadable counts the connections the recording lists but cannot read,
	// and UnreadableText says so in words.
	Unreadable     int    `json:"unreadable,omitempty"`
	UnreadableText string `json:"unreadable_text,omitempty"`
	// ChainIntact says the file's hash chain read clean to its last line;
	// ChainWhy says what failed when it did not.
	ChainIntact bool   `json:"chain_intact"`
	ChainWhy    string `json:"chain_why,omitempty"`
	// Counters are present when the file holds a stats line.
	Counters *RecordingCounters `json:"counters,omitempty"`
	// Addresses names every address the recorder followed, by the name the person
	// gave it, when the run has several; empty for a run of one address (the
	// recording's note then speaks of the app's port).
	Addresses []RecordedAddress `json:"addresses,omitempty"`
	// Probes is how each request of the agent's own log stands against the
	// recording (present for a run with a request helper log).
	Probes []RecordingProbe `json:"probes,omitempty"`
	// HolderLog is the end of the recorder's own message log (what it printed
	// to stderr), scrubbed, empty when it printed nothing.
	HolderLog string `json:"holder_log,omitempty"`
	// Note says what a recording shows and does not (RecordingNote).
	Note string `json:"note"`
}

// ShownRecording returns the view as it is shown while display redaction is on:
// the recorder's own message log goes through redact, and it returns how many
// strings the redactor changed. Every other text in the view is one Observer
// wrote. A nil redact (hiding is off) returns the view as it is.
func ShownRecording(in *RecordingView, redact func(string) string) (*RecordingView, int) {
	if in == nil || redact == nil || in.HolderLog == "" {
		return in, 0
	}
	out := *in
	if t := redact(out.HolderLog); t != out.HolderLog {
		out.HolderLog = t
		return &out, 1
	}
	return in, 0
}

// mdRecording writes the recording's section of the Markdown export: the label,
// the reading, the counts and how each request of the agent's own log stands.
func mdRecording(w *mdWriter, m ExportMeta) {
	v := m.Recording
	if v == nil {
		return
	}
	w.heading(2, "Recording from outside the box")
	if v.State == RecordingNotRecorded && v.Words != "" {
		// The words hold the reason: it is not written a second time.
		w.para(mdText(strings.TrimSuffix(v.Words, ".")) + ".")
	} else {
		w.para(mdText(v.Text) + ".")
		if v.Detail != "" {
			w.para(mdText(v.Detail))
		}
	}
	if v.UnreadableText != "" {
		w.para(mdText(v.UnreadableText))
	}
	if len(v.Addresses) > 0 {
		w.para(mdText("Addresses recorded: " + RecordedAddressWords(v.Addresses) + "."))
	}
	chain := "The recording's hash chain holds to its last line."
	if !v.ChainIntact {
		chain = "The recording's hash chain does not hold"
		if v.ChainWhy != "" {
			chain += ": " + v.ChainWhy
		}
		chain += "."
	}
	if v.State != RecordingNotRecorded {
		w.para(mdText(chain))
	}
	if c := v.Counters; c != nil && v.State != RecordingNotRecorded {
		w.bullet(0, "Requests decoded: "+strconv.FormatInt(c.Requests, 10)+" in "+strconv.FormatInt(c.Connections, 10)+" connections")
		w.bullet(0, "Packets seen on the app's port: "+strconv.FormatInt(c.KernelPackets, 10)+", dropped by the kernel: "+strconv.FormatInt(c.KernelDrops, 10)+", dropped by the recorder: "+strconv.FormatInt(c.QueueDrops, 10))
		w.bullet(0, "Gaps in a connection's bytes: "+strconv.FormatInt(c.Gaps, 10)+" ("+strconv.FormatInt(c.GapBytes, 10)+" bytes)")
		w.blank()
	}
	if len(v.Probes) > 0 {
		rows := make([][]string, 0, len(v.Probes))
		for _, p := range v.Probes {
			status := "none"
			if p.Status > 0 {
				status = strconv.Itoa(p.Status)
			}
			rows = append(rows, []string{mdText(p.ID), recordingStateWords(p.State), status, mdText(p.Words)})
		}
		w.table([]string{"Request in the agent's log", "Recording", "Status in the recording", "Reading"}, rows)
	}
	w.para(mdText(v.Note))
}

// RecordedAddressWords lists the addresses of a recording as "front end (port
// 3000), API (port 4000)".
func RecordedAddressWords(a []RecordedAddress) string {
	parts := make([]string, 0, len(a))
	for _, x := range a {
		parts = append(parts, x.Name+" (port "+strconv.Itoa(x.Port)+")")
	}
	return strings.Join(parts, ", ")
}

// recordingStateWords is a match state in a few words.
func recordingStateWords(state string) string {
	switch state {
	case "held":
		return "request and answer held"
	case "status_differs":
		return "answer differs"
	case "request_only":
		return "request only"
	case "none":
		return "not seen"
	case "not_readable":
		return "may be on an unreadable connection"
	}
	return "cannot say"
}
