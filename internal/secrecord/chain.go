package secrecord

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// The recording is a file of JSON lines, one per event, each line carrying the
// hash of the line before it, the way the replay record (lane A2) is. A line
// that is edited, removed or reordered, or a record cut short, reads as such
// when it is shown. The chain says the file is as Observer wrote it; it is not
// a signature, and someone who can write the node's data folder can rewrite a
// whole chain (the same limit the run record has).

// The kinds of line in a recording.
const (
	// LineStart opens the file: the run, the ports and the cap.
	LineStart = "start"
	// LineStats holds the counters, written now and then and once at the end.
	LineStats = "stats"
	// LineCapped says the size cap was reached and no more exchanges are kept.
	LineCapped = "capped"
	// LineEnd closes the file. A file without one was cut short.
	LineEnd = "end"
)

// Genesis is the "previous hash" of a recording's first line.
var Genesis = strings.Repeat("0", 64)

// Limits of one recording.
const (
	// DefaultCapBytes is the size cap when the setting says nothing (32 MiB).
	DefaultCapBytes int64 = 32 << 20
	// controlReserve is room kept above the cap for the counters and the
	// closing line, so a full file still ends properly.
	controlReserve int64 = 1 << 20
	// MaxLineBytes is the longest line Parse reads.
	MaxLineBytes = 1 << 20
	// MaxCapBytes is the largest size cap a Writer takes: a larger one is
	// brought down to it, so a file never outgrows MaxFileBytes.
	MaxCapBytes = 256 << 20
	// MaxFileBytes is the largest file Parse reads: the largest cap, the room
	// kept above it for the counters and the closing line, and some slack.
	MaxFileBytes = MaxCapBytes + 4<<20
)

// Link is one line of a recording.
type Link struct {
	Run  string          `json:"run"`
	N    int             `json:"n"`
	Kind string          `json:"kind"`
	TS   string          `json:"ts"`
	Data json.RawMessage `json:"data"`
	Prev string          `json:"prev"`
	Hash string          `json:"hash"`
}

// Sum is the hash the line should carry: SHA-256 (hex) over the previous hash,
// the run id, the line number, the kind, the time and the compact data, each
// followed by a newline.
func (l Link) Sum() string {
	var buf, data bytes.Buffer
	if json.Compact(&data, l.Data) != nil {
		data.Reset()
		data.Write(l.Data)
	}
	for _, p := range []string{l.Prev, l.Run, strconv.Itoa(l.N), l.Kind, l.TS, data.String()} {
		buf.WriteString(p)
		buf.WriteByte('\n')
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// Writer appends sealed lines to a sink. It is not safe for concurrent use.
type Writer struct {
	w       io.Writer
	run     string
	n       int
	prev    string
	written int64
	cap     int64
	capped  bool
	dropped int64
}

// NewWriter builds a Writer that appends to w. Each line goes out in one Write
// call. capBytes <= 0 means DefaultCapBytes.
func NewWriter(w io.Writer, run string, capBytes int64) *Writer {
	if capBytes <= 0 {
		capBytes = DefaultCapBytes
	}
	if capBytes > MaxCapBytes {
		capBytes = MaxCapBytes
	}
	return &Writer{w: w, run: run, prev: Genesis, cap: capBytes}
}

// Capped reports whether the cap was reached, and Dropped how many lines it
// kept out.
func (w *Writer) Capped() bool { return w.capped }

// Dropped is how many exchange and flow lines the cap kept out.
func (w *Writer) Dropped() int64 { return w.dropped }

// Written is how many bytes were appended so far.
func (w *Writer) Written() int64 { return w.written }

// Append seals and writes one line. The kinds LineStart and LineEnd are always
// written; LineStats while the file is within the cap plus the reserve; every
// other kind while the file is within the cap, and once it is not a LineCapped
// line is written and later lines are counted, not written.
func (w *Writer) Append(kind string, at time.Time, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("secrecord.Writer.Append: %w", err)
	}
	size := int64(len(raw)) + 220
	switch kind {
	case LineStart, LineEnd, LineCapped:
	case LineStats:
		if w.written+size > w.cap+controlReserve {
			return nil
		}
	default:
		if w.capped || w.written+size > w.cap {
			w.dropped++
			if !w.capped {
				w.capped = true
				return w.Append(LineCapped, at, map[string]any{"cap_bytes": w.cap, "written_bytes": w.written})
			}
			return nil
		}
	}
	w.n++
	l := Link{Run: w.run, N: w.n, Kind: kind, TS: at.UTC().Format(time.RFC3339Nano), Data: raw, Prev: w.prev}
	l.Hash = l.Sum()
	line, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("secrecord.Writer.Append: %w", err)
	}
	line = append(line, '\n')
	if _, err := w.w.Write(line); err != nil {
		return fmt.Errorf("secrecord.Writer.Append: %w", err)
	}
	w.prev = l.Hash
	w.written += int64(len(line))
	return nil
}

// The words Parsed.Problem takes.
const (
	// ProblemBadLine: a line is blank, too long or not a line of the shape.
	ProblemBadLine = "bad_line"
	// ProblemChain: a line does not carry the hash of the line before it, or
	// its own hash is not the hash of its content, or it is out of order.
	ProblemChain = "chain"
	// ProblemRun: a line names a different run than the one asked for.
	ProblemRun = "run"
	// ProblemShape: the file does not open with a start line, or has a line
	// after the end line, or a line whose data does not read.
	ProblemShape = "shape"
	// ProblemTooLong: the file is larger than Parse reads.
	ProblemTooLong = "too_long"
)

// Start is the data of a start line.
type Start struct {
	V        int      `json:"v"`
	Run      string   `json:"run"`
	Ports    []uint16 `json:"ports"`
	CapBytes int64    `json:"cap_bytes"`
	// Tap names how the frames were taken ("af_packet_lo"), Host the system
	// the recorder ran on.
	Tap  string `json:"tap"`
	Host string `json:"host"`
}

// Stats is the data of a stats line: what the recorder and the tap counted.
type Stats struct {
	Frames     int64            `json:"frames"`
	Segments   int64            `json:"segments"`
	OtherPort  int64            `json:"other_port"`
	NotTCP     int64            `json:"not_tcp"`
	Fragments  int64            `json:"fragments"`
	Malformed  int64            `json:"malformed"`
	Flows      int64            `json:"flows"`
	Exchanges  int64            `json:"exchanges"`
	Gaps       int64            `json:"gaps"`
	GapBytes   int64            `json:"gap_bytes"`
	Midstream  int64            `json:"midstream"`
	Evicted    int64            `json:"evicted"`
	Unreadable map[string]int64 `json:"unreadable"`
	// KernelPackets and KernelDrops are the packet socket's own counters for
	// the filtered traffic; QueueDrops are frames the reader had to drop
	// because the decoder fell behind. Dropped is how many exchange and flow
	// lines the size cap kept out.
	KernelPackets int64 `json:"kernel_packets"`
	KernelDrops   int64 `json:"kernel_drops"`
	QueueDrops    int64 `json:"queue_drops"`
	Dropped       int64 `json:"dropped_lines"`
	Capped        bool  `json:"capped"`
}

// TapCounts are the counters the tap keeps.
type TapCounts struct {
	// Packets and Drops are the packet socket's counters (packets that passed
	// the filter, and packets the kernel dropped for want of room).
	Packets, Drops uint64
	// QueueDrops counts frames dropped between the reader and the decoder.
	QueueDrops uint64
}

// NewStats gathers the counters of a recorder, a tap and a writer.
func NewStats(c Counters, t TapCounts, w *Writer) Stats {
	s := Stats{
		Frames: c.Frames, Segments: c.Segments, OtherPort: c.OtherPort, NotTCP: c.NotTCP, Fragments: c.Fragments,
		Malformed: c.Malformed, Flows: c.Flows, Exchanges: c.Exchanges, Gaps: c.Gaps, GapBytes: c.GapBytes,
		Midstream: c.Midstream, Evicted: c.Evicted, Unreadable: c.Unreadable,
		KernelPackets: int64(t.Packets), KernelDrops: int64(t.Drops), QueueDrops: int64(t.QueueDrops),
	}
	if w != nil {
		s.Dropped, s.Capped = w.Dropped(), w.Capped()
	}
	return s
}

// The reasons an end line gives. They are a closed set: the line holds no free
// text, so nothing the app or the agent said can reach it.
const (
	// EndBoxExited says the box ended and the recorder drained.
	EndBoxExited = "box_exited"
	// EndStopped says the recorder was told to stop.
	EndStopped = "stopped"
)

// EndReasonOf returns reason when it is one of the closed set and EndStopped
// for anything else, so an end line can never carry a made-up text.
func EndReasonOf(reason string) string {
	if reason == EndBoxExited {
		return EndBoxExited
	}
	return EndStopped
}

// End is the data of an end line.
type End struct {
	// Reason is EndBoxExited or EndStopped.
	Reason string `json:"reason"`
	// Exit is the exit status of the box's launcher, -1 when unknown.
	Exit int `json:"exit"`
}

// Parsed is a recording read back.
type Parsed struct {
	Run       string
	Start     *Start
	Exchanges []Exchange
	Flows     []FlowNote
	// Stats is the last stats line, nil when there is none.
	Stats *Stats
	End   *End
	// Capped says a capped line is in the file.
	Capped bool
	Lines  int
	// Problem is "" when the file reads as Observer wrote it, else one of the
	// Problem words; ProblemLine is the line it was found at (1 based).
	Problem     string
	ProblemLine int
	// Started and Ended are the times of the first and the last line.
	Started, Ended time.Time
	// LastHash is the hash of the last good line.
	LastHash string
}

// Intact reports whether the chain read clean to the end of the file.
func (p *Parsed) Intact() bool { return p != nil && p.Problem == "" }

// Parse reads a recording and checks its chain. run is the run id every line
// must name ("" skips that check). It never fails: a file that does not read
// like Observer's carries a Problem, and the lines read up to it are kept.
func Parse(data []byte, run string) *Parsed {
	p := &Parsed{}
	if len(data) > MaxFileBytes {
		p.Problem = ProblemTooLong
		return p
	}
	prev := Genesis
	rest := data
	for n := 1; len(rest) > 0; n++ {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if len(line) == 0 || len(line) > MaxLineBytes {
			p.fail(ProblemBadLine, n)
			return p
		}
		var l Link
		if err := json.Unmarshal(line, &l); err != nil {
			p.fail(ProblemBadLine, n)
			return p
		}
		switch {
		case run != "" && l.Run != run:
			p.fail(ProblemRun, n)
			return p
		case l.N != n || l.Prev != prev || l.Hash != l.Sum():
			p.fail(ProblemChain, n)
			return p
		case p.End != nil:
			p.fail(ProblemShape, n)
			return p
		case (n == 1) != (l.Kind == LineStart):
			p.fail(ProblemShape, n)
			return p
		}
		if !p.take(l) {
			p.fail(ProblemShape, n)
			return p
		}
		prev = l.Hash
		p.Lines, p.LastHash = n, l.Hash
	}
	return p
}

func (p *Parsed) fail(problem string, line int) { p.Problem, p.ProblemLine = problem, line }

// take reads one good line into the parsed form.
func (p *Parsed) take(l Link) bool {
	at, _ := time.Parse(time.RFC3339Nano, l.TS)
	if p.Started.IsZero() {
		p.Started = at
	}
	p.Ended = at
	p.Run = l.Run
	var err error
	switch l.Kind {
	case LineStart:
		var s Start
		err = json.Unmarshal(l.Data, &s)
		p.Start = &s
	case KindExchange:
		var e Exchange
		err = json.Unmarshal(l.Data, &e)
		p.Exchanges = append(p.Exchanges, e)
	case KindFlow:
		var f FlowNote
		err = json.Unmarshal(l.Data, &f)
		p.Flows = append(p.Flows, f)
	case LineStats:
		var s Stats
		err = json.Unmarshal(l.Data, &s)
		p.Stats = &s
	case LineCapped:
		p.Capped = true
	case LineEnd:
		var e End
		err = json.Unmarshal(l.Data, &e)
		p.End = &e
	default:
		return false
	}
	return err == nil
}
