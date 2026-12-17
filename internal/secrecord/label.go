package secrecord

import (
	"fmt"
	"strings"
)

// The ways a run can stand as to its recording (RunMode).
const (
	// ModeOn: the recorder was set up for the run.
	ModeOn = "on"
	// ModeOff: the setting that turns recording off was off.
	ModeOff = "off"
	// ModeRefused: the box could not be recorded (the host tier, or a box that
	// shares the machine's network). Why says which.
	ModeRefused = "refused"
	// ModeUnavailable: this system cannot record (not Linux, or the recorder
	// could not be made). Why says which.
	ModeUnavailable = "unavailable"
	// ModeNone: the run was made before recording existed, or is not one that
	// sends requests to the app.
	ModeNone = ""
)

// The states of a label.
const (
	// LabelRecorded: recorded by Observer outside the box.
	LabelRecorded = "recorded"
	// LabelIncomplete: the recording lost something; the counters say what.
	LabelIncomplete = "incomplete"
	// LabelDamaged: the file does not match its own hashes.
	LabelDamaged = "damaged"
	// LabelNotRecorded: there is no recording of this run.
	LabelNotRecorded = "not_recorded"
)

// The closed reason codes of a recording that is not whole (Label.Code, and the
// run's stored code for why a recording was not made). Each has a row in the
// dashboard's table of fixes (web/src/lib/secAssessFixes.ts); a code added here
// without a row fails the test that reads it.
const (
	// CodeOff: the setting that turns recording off was off.
	CodeOff = "record_off"
	// CodeHostTier: the box shares the machine's network, so it cannot be recorded.
	CodeHostTier = "record_host_tier"
	// CodePlatform: this system is not Linux or WSL2.
	CodePlatform = "record_platform"
	// CodeNoRecorder: the sandbox this run uses has no recorder.
	CodeNoRecorder = "record_no_recorder"
	// CodeNoPort: the target has no port number the recorder can follow.
	CodeNoPort = "record_no_port"
	// CodeProbeFailed: the recorder was tried on this machine before the launch
	// and could not start (no user namespace, no packet socket).
	CodeProbeFailed = "record_probe_failed"
	// CodeFileMissing: the recorder was set up but its file is missing.
	CodeFileMissing = "record_file_missing"
	// CodeNone: the run was made without a recording (before recording existed).
	CodeNone = "record_none"
	// CodeDamaged: the file does not match its own hashes.
	CodeDamaged = "record_damaged"
	// CodeNoEnd: the file has no closing line.
	CodeNoEnd = "record_no_end"
	// CodeLost: the recording lost packets, lines or connections.
	CodeLost = "record_lost"
)

// Codes lists every reason code a label or a run can carry, in the order a
// recording meets them.
func Codes() []string {
	return []string{CodeOff, CodeHostTier, CodePlatform, CodeNoRecorder, CodeNoPort, CodeProbeFailed, CodeFileMissing, CodeNone, CodeDamaged, CodeNoEnd, CodeLost}
}

// Label is what a recording is called, in words a person reads.
type Label struct {
	State string `json:"state"`
	// Code is the closed reason code of a recording that is not whole ("" for a
	// whole one); the screen reads its fix from it.
	Code string `json:"code,omitempty"`
	Text string `json:"text"`
	// Words is the label as one line a person reads: Text, and for a run that
	// is not recorded "Not recorded: <reason>", so the reason is never left to a
	// second line a reader may not see.
	Words string `json:"words"`
	// Detail says why, with the counters, in one sentence. Empty for a clean
	// recording.
	Detail string `json:"detail,omitempty"`
	// Unreadable is how many connections the recording lists but cannot read
	// (HTTPS, HTTP/2, not HTTP, a CONNECT tunnel, a WebSocket after its
	// upgrade); UnreadableText says so in words.
	Unreadable     int    `json:"unreadable,omitempty"`
	UnreadableText string `json:"unreadable_text,omitempty"`
}

// The words of the labels. They are the only ones the screens and exports use.
const (
	textRecorded    = "Recorded by Observer outside the box"
	textIncomplete  = "Recording incomplete"
	textDamaged     = "The recording does not match its own hashes"
	textNotRecorded = "Not recorded"
)

// labelRow is one rule of the label table: the first row whose When holds
// decides the label.
type labelRow struct {
	// ID is the row's name in this table (L1 to L8).
	ID   string
	When func(in labelIn) bool
	Make func(in labelIn) (state, text, detail string)
}

type labelIn struct {
	mode, why string
	p         *Parsed
}

var labelRows = []labelRow{
	{"L1", func(in labelIn) bool { return in.mode == ModeOff }, func(in labelIn) (string, string, string) {
		return LabelNotRecorded, textNotRecorded, "Recording was switched off in the settings for this run."
	}},
	{"L2", func(in labelIn) bool { return in.mode == ModeRefused }, func(in labelIn) (string, string, string) {
		return LabelNotRecorded, textNotRecorded, firstSentence(in.why, "This box could not be recorded.")
	}},
	{"L3", func(in labelIn) bool { return in.mode == ModeUnavailable }, func(in labelIn) (string, string, string) {
		return LabelNotRecorded, textNotRecorded, firstSentence(in.why, "Recording is not available on this system.")
	}},
	{"L4", func(in labelIn) bool {
		return in.mode != ModeOn || in.p == nil || in.p.Lines == 0 && in.p.Problem == ""
	}, func(in labelIn) (string, string, string) {
		if in.mode == ModeOn {
			return LabelNotRecorded, textNotRecorded, "The recording file is missing, so nothing can be said about what the agent sent."
		}
		return LabelNotRecorded, textNotRecorded, "This run was made without a recording."
	}},
	{"L5", func(in labelIn) bool { return in.p.Problem != "" }, func(in labelIn) (string, string, string) {
		return LabelDamaged, textDamaged, fmt.Sprintf("The check failed at line %d (%s). What it holds cannot be relied on.", in.p.ProblemLine, problemWords(in.p.Problem))
	}},
	{"L6", func(in labelIn) bool { return in.p.End == nil }, func(in labelIn) (string, string, string) {
		return LabelIncomplete, textIncomplete, "The recording has no closing line: the recorder or the box stopped early, so later traffic may be missing."
	}},
	{"L7", func(in labelIn) bool { return len(lossWords(in.p)) > 0 }, func(in labelIn) (string, string, string) {
		return LabelIncomplete, textIncomplete, "The recording lost " + strings.Join(lossWords(in.p), ", ") + ", so a request may be missing from it."
	}},
	{"L8", func(in labelIn) bool { return true }, func(in labelIn) (string, string, string) {
		return LabelRecorded, textRecorded, ""
	}},
}

// labelCodes is the reason code of each label row (L4 reads CodeNone when the
// run never had a recorder; L8, a whole recording, has none).
var labelCodes = map[string]string{
	"L1": CodeOff, "L2": CodeHostTier, "L3": CodePlatform, "L4": CodeFileMissing,
	"L5": CodeDamaged, "L6": CodeNoEnd, "L7": CodeLost,
}

// LabelFor says how a run's recording stands. mode is the run's RunMode, why
// the plain reason that goes with ModeRefused and ModeUnavailable, p the
// parsed file (nil when there is none).
func LabelFor(mode, why string, p *Parsed) Label {
	in := labelIn{mode: mode, why: why, p: p}
	var out Label
	for _, row := range labelRows {
		if row.When(in) {
			out.State, out.Text, out.Detail = row.Make(in)
			out.Code = labelCodes[row.ID]
			if row.ID == "L4" && in.mode != ModeOn {
				out.Code = CodeNone
			}
			break
		}
	}
	out.Words = wordsOf(out)
	if p != nil && p.Problem == "" && (out.State == LabelRecorded || out.State == LabelIncomplete) {
		out.Unreadable, out.UnreadableText = unreadableWords(p)
	}
	return out
}

// wordsOf is a label as one line: "Not recorded: <reason>" for a run with no
// recording, the label's own text for any other.
func wordsOf(l Label) string {
	if l.State != LabelNotRecorded {
		return l.Text
	}
	d := strings.TrimSpace(l.Detail)
	if d == "" {
		return l.Text
	}
	return l.Text + ": " + strings.TrimSuffix(d, ".")
}

// firstSentence returns why, or def when why is empty.
func firstSentence(why, def string) string {
	why = strings.TrimSpace(why)
	if why == "" {
		return def
	}
	if !strings.HasSuffix(why, ".") {
		why += "."
	}
	return why
}

// ProblemWords says in a sentence what a recording's check found and where, for
// a file whose Problem is set.
func ProblemWords(problem string, line int) string {
	return fmt.Sprintf("line %d: %s", line, problemWords(problem))
}

func problemWords(problem string) string {
	switch problem {
	case ProblemChain:
		return "a line was changed, removed or moved"
	case ProblemBadLine:
		return "a line is not one the recorder writes"
	case ProblemRun:
		return "a line belongs to another run"
	case ProblemShape:
		return "the file's lines are not in the order the recorder writes them"
	case ProblemTooLong:
		return "the file is larger than Observer reads"
	}
	return "unknown problem"
}

// LossWords lists what a recording lost, in words, for the counters it holds.
// Empty means nothing was lost that the counters know of.
func lossWords(p *Parsed) []string {
	var out []string
	st := p.Stats
	if st == nil {
		st = &Stats{}
	}
	if st.KernelDrops > 0 {
		out = append(out, fmt.Sprintf("%s of %s packets the kernel could not hand over", count(st.KernelDrops), count(st.KernelPackets)))
	}
	if st.QueueDrops > 0 {
		out = append(out, fmt.Sprintf("%s frames the recorder could not keep up with", count(st.QueueDrops)))
	}
	if st.Gaps > 0 {
		w := plural(st.Gaps, "gap") + " in what a connection carried"
		if st.GapBytes > 0 {
			w += " (" + count(st.GapBytes) + " bytes)"
		}
		out = append(out, w)
	}
	if st.Midstream > 0 {
		out = append(out, fmt.Sprintf("the start of %s", plural(st.Midstream, "connection")))
	}
	if st.Evicted > 0 {
		out = append(out, fmt.Sprintf("%s given up for lack of room", plural(st.Evicted, "connection")))
	}
	if st.Fragments > 0 {
		out = append(out, fmt.Sprintf("%s", plural(st.Fragments, "split packet")))
	}
	if st.Malformed > 0 {
		out = append(out, fmt.Sprintf("%s it could not read", plural(st.Malformed, "frame")))
	}
	if p.Capped || st.Capped || st.Dropped > 0 {
		out = append(out, fmt.Sprintf("everything after the size limit (%s lines left out)", count(st.Dropped)))
	}
	return out
}

// unreadableWords counts the connections the recording lists as unreadable.
func unreadableWords(p *Parsed) (int, string) {
	by := map[string]int{}
	n := 0
	for _, f := range p.Flows {
		if Unreadable(f.Kind) {
			by[f.Kind]++
			n++
		}
	}
	if n == 0 {
		return 0, ""
	}
	var parts []string
	for _, k := range []string{FlowTLS, FlowH2, FlowWebSocket, FlowTunnel, FlowOther} {
		if by[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", by[k], flowWords(k)))
		}
	}
	return n, fmt.Sprintf("%s not readable in the recording (%s).", plural(int64(n), "connection was", "connections were"), strings.Join(parts, ", "))
}

func flowWords(kind string) string {
	switch kind {
	case FlowTLS:
		return "encrypted (HTTPS)"
	case FlowH2:
		return "HTTP/2"
	case FlowWebSocket:
		return "WebSocket after its upgrade"
	case FlowTunnel:
		return "tunnel"
	}
	return "not HTTP"
}

func plural(n int64, forms ...string) string {
	one := forms[0]
	many := one + "s"
	if len(forms) > 1 {
		many = forms[1]
	}
	if n == 1 {
		return "1 " + one
	}
	return count(n) + " " + many
}

// count writes n with thousands separators.
func count(n int64) string {
	s := fmt.Sprint(n)
	if n < 1000 {
		return s
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	return string(out)
}
