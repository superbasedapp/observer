package docextractproc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// protocol.go - the one request and the one result that cross the pipe, and
// the outcome table that maps how a child ended onto what the caller
// reports. Pure: no exec, no OS limits.

// ProtocolVersion is the request and result version: a child that reads
// another refuses the request (exit code exitBadRequest).
const ProtocolVersion = 1

// ChildArg is the hidden first argument that makes a start of the binary a
// file-extraction child (Dispatch).
const ChildArg = "__sbo-docextract-child"

// ChildMemoryBytes is the child's hard memory bound (RLIMIT_DATA on Linux,
// the job's process memory on Windows): the per-document meter's held bound
// (docextract.DefaultMaxHeldBytes, 128 MiB) with room for the input
// (DefaultMaxInputBytes, 32 MiB), the Go collector's headroom and the
// runtime.
const ChildMemoryBytes = 512 << 20

// ChildSoftMemoryBytes is the Go soft memory limit the child sets
// (debug.SetMemoryLimit): the collector runs hard before the hard bound.
const ChildSoftMemoryBytes = 384 << 20

// ChildMaxFiles is the child's open-descriptor bound (RLIMIT_NOFILE on
// unix): its stdin, stdout and stderr and the Go runtime's own (a poller
// takes two), with room to spare; it opens none of its own.
const ChildMaxFiles = 8

// maxHeaderBytes bounds the request's header line.
const maxHeaderBytes = 4096

// request is the header line of one request; Len bytes of the file follow.
type request struct {
	V          int    `json:"v"`
	Format     string `json:"format"`
	MaxChars   int    `json:"max_chars"`
	DeadlineMS int64  `json:"deadline_ms"`
	// DeadlineUnixMS is the read's deadline on the wall clock (the parent
	// and the child share the host's), so the time the child's start-up
	// took counts against it; 0 in a request that does not carry it.
	DeadlineUnixMS int64 `json:"deadline_unix_ms,omitempty"`
	Len            int   `json:"len"`
}

// childDeadline is when the child's read must stop: left after its start,
// and never later than the parent's wall-clock deadline (the binary's own
// start-up, which ran before start, already spent part of the time).
func childDeadline(start time.Time, q request) time.Time {
	d := start.Add(time.Duration(q.DeadlineMS) * time.Millisecond)
	if q.DeadlineUnixMS > 0 {
		if abs := time.UnixMilli(q.DeadlineUnixMS); abs.Before(d) {
			d = abs
		}
	}
	return d
}

// cpuLimitSeconds is the child's RLIMIT_CPU in whole seconds, rounded up:
// the CPU time it has used (the binary's package initialisation, which can
// take more than a second on several threads) plus d. RLIMIT_CPU counts
// the process's whole life, so a bound of d alone would leave the read less
// than d, or none.
func cpuLimitSeconds(used, d time.Duration) uint64 {
	return uint64((used + d + time.Second - 1) / time.Second)
}

// result is the child's one answer.
type result struct {
	V       int    `json:"v"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Format  string `json:"format,omitempty"`
	Text    string `json:"text,omitempty"`
	Expired bool   `json:"expired,omitempty"`
}

// writeRequest writes the request for in under maxChars and the time left.
func writeRequest(w io.Writer, in docextract.Input, maxChars int, left time.Duration) error {
	h, err := json.Marshal(request{
		V: ProtocolVersion, Format: string(in.Format), MaxChars: maxChars, DeadlineMS: deadlineMS(left),
		DeadlineUnixMS: time.Now().Add(left).UnixMilli(), Len: len(in.Data),
	})
	if err != nil {
		return err
	}
	if _, err := w.Write(append(h, '\n')); err != nil {
		return err
	}
	_, err = w.Write(in.Data)
	return err
}

// deadlineMS is left in whole milliseconds, rounded up: a request never
// carries 0 (the child refuses it) while time is left. The runner answers
// a read with less than a millisecond left as time without a start.
func deadlineMS(left time.Duration) int64 {
	return int64((left + time.Millisecond - 1) / time.Millisecond)
}

// errBadRequest is a request the child refuses.
var errBadRequest = errors.New("docextractproc: bad request")

// readRequest reads one request, its file at most maxInput bytes.
func readRequest(r io.Reader, maxInput int) (request, []byte, error) {
	br := bufio.NewReaderSize(r, maxHeaderBytes)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return request{}, nil, fmt.Errorf("%w: header: %w", errBadRequest, err)
	}
	var q request
	if err := json.Unmarshal(line, &q); err != nil || q.V != ProtocolVersion || q.Len < 0 || q.Len > maxInput || q.MaxChars <= 0 || q.DeadlineMS <= 0 {
		return request{}, nil, fmt.Errorf("%w: header", errBadRequest)
	}
	data := make([]byte, q.Len)
	if _, err := io.ReadFull(br, data); err != nil {
		return request{}, nil, fmt.Errorf("%w: payload: %w", errBadRequest, err)
	}
	return q, data, nil
}

// maxResultBytes bounds the result the parent reads for a char bound: the
// text JSON-escaped (at most six bytes per byte) and the fields around it.
func maxResultBytes(maxChars int) int64 { return 6*int64(maxChars) + 4096 }

// knownFormats is every format a result may name.
var knownFormats = func() map[docextract.Format]bool {
	m := map[docextract.Format]bool{docextract.FormatUnknown: true, docextract.FormatZip: true}
	for _, media := range docextract.MediaTypes() {
		m[docextract.FormatForMedia(media)] = true
	}
	return m
}()

// decodeResult checks the child's answer against the closed vocabularies
// and the char bound: false when it is not one well-formed result.
func decodeResult(b []byte, maxChars int) (docextract.Result, bool) {
	var r result
	if err := json.Unmarshal(b, &r); err != nil || r.V != ProtocolVersion {
		return docextract.Result{}, false
	}
	status := docextract.Status(r.Status)
	okStatus := false
	for _, s := range docextract.Statuses {
		okStatus = okStatus || s == status
	}
	okReason := r.Reason == ""
	for _, s := range docextract.Reasons {
		okReason = okReason || s == r.Reason
	}
	if !okStatus || !okReason || !knownFormats[docextract.Format(r.Format)] || len(r.Text) > maxChars || !utf8.ValidString(r.Text) {
		return docextract.Result{}, false
	}
	return docextract.Result{Text: r.Text, Status: status, Reason: r.Reason, Format: docextract.Format(r.Format), Expired: r.Expired}, true
}

// ending is how a child run ended, as the parent saw it.
type ending struct {
	// started: the child was started (a start that failed is not).
	started bool
	// deadline: the parent killed it at the deadline.
	deadline bool
	// cpuLimit: the OS stopped it at its CPU-time bound.
	cpuLimit bool
	// exited0: it exited with status 0.
	exited0 bool
	// oversize: it wrote more than the result bound.
	oversize bool
	// wellFormed: what it wrote is one result within the bounds.
	wellFormed bool

	// What the log line of a non-read ending carries (never file content):
	// exit is how the process ended as the OS reports it (or why it did
	// not start), stderr a bounded excerpt of its first line of standard
	// error (stderrExcerpt). No memory figure: on Linux a child's reported
	// peak RSS includes the parent's at the moment of exec (vfork), so it
	// would be the server's size, not the child's.
	exit   string
	stderr string
}

// outcomeRule is one row of the outcome table: the first row whose match
// holds gives the reason the file is unread ("" for the last row: the
// result is the read).
type outcomeRule struct {
	name   string
	match  func(ending) bool
	unread string
}

// outcomeRules is the outcome table, walked top-down (CLAUDE.md rule 5).
// Every way a child can fail is unread, never read: a time bound is "time";
// a memory bound, a crash, an answer past the bound or not well formed is
// "bytes" (the runtime's out-of-memory exit and a crash cannot be told
// apart from outside, and either way the file did not read within the
// bounds). A start that failed is "time": the read could not run in the
// file's time.
var outcomeRules = []outcomeRule{
	{"not started", func(e ending) bool { return !e.started }, docextract.ReasonTime},
	{"killed at the deadline", func(e ending) bool { return e.deadline }, docextract.ReasonTime},
	{"stopped at the CPU bound", func(e ending) bool { return e.cpuLimit }, docextract.ReasonTime},
	{"answer past the bound", func(e ending) bool { return e.oversize }, docextract.ReasonBytes},
	{"crashed or out of memory", func(e ending) bool { return !e.exited0 }, docextract.ReasonBytes},
	{"answer not well formed", func(e ending) bool { return !e.wellFormed }, docextract.ReasonBytes},
	{"read", func(ending) bool { return true }, ""},
}

// outcome is the reason a file whose child ended as e is unread, "" when
// the child's result is the read.
func outcome(e ending) string { return ruleFor(e).unread }

// ruleFor is the outcome table's first row that holds for e.
func ruleFor(e ending) outcomeRule {
	for _, r := range outcomeRules {
		if r.match(e) {
			return r
		}
	}
	return outcomeRule{name: "no rule", unread: docextract.ReasonBytes}
}

// cpuEvidence is what the OS tells the parent about how a child ended,
// for one question: did its CPU-time bound end it?
type cpuEvidence struct {
	// limitKills is the number of the child's processes the OS ended for
	// a limit (a Windows job's accounting); -1 when there is none to ask.
	limitKills int
	// sigkill: it was ended by SIGKILL (unix; the kernel's RLIMIT_CPU
	// kill when soft and hard are equal).
	sigkill bool
	// exitOnly: the OS reports a kill as an exit code, never a signal
	// (Windows).
	exitOnly bool
	// nonZero: it exited with a non-zero status.
	nonZero bool
	// cpu is the CPU time it used of the kind its bound counts, limit the
	// bound.
	cpu, limit time.Duration
}

// atCPUBound: the CPU time used is at the bound, less a tenth and a tick
// (the OS checks the bound periodically, and accounting rounds).
func (e cpuEvidence) atCPUBound() bool {
	return e.limit > 0 && e.cpu >= e.limit-e.limit/10-100*time.Millisecond
}

// cpuRule is one row of the CPU-kill table.
type cpuRule struct {
	name    string
	match   func(cpuEvidence) bool
	limited bool
}

// cpuRules maps how a child ended onto "its CPU-time bound ended it",
// walked top-down (CLAUDE.md rule 5). A job's own accounting, where there
// is one, is the answer (of its limits only the CPU time ends a process);
// otherwise a kill whose CPU time reached the bound is the bound's kill.
var cpuRules = []cpuRule{
	{"the job ended a process for a limit", func(e cpuEvidence) bool { return e.limitKills > 0 }, true},
	{"the job ended none for a limit", func(e cpuEvidence) bool { return e.limitKills == 0 }, false},
	{"SIGKILL at the CPU bound", func(e cpuEvidence) bool { return e.sigkill && e.atCPUBound() }, true},
	{"a kill reported as an exit code at the CPU bound", func(e cpuEvidence) bool { return e.exitOnly && e.nonZero && e.atCPUBound() }, true},
	{"not the CPU bound", func(cpuEvidence) bool { return true }, false},
}

// cpuLimitEnded is the CPU-kill table's answer for e.
func cpuLimitEnded(e cpuEvidence) bool {
	for _, r := range cpuRules {
		if r.match(e) {
			return r.limited
		}
	}
	return false
}

// maxStderrExcerpt bounds the stderr excerpt a log line carries.
const maxStderrExcerpt = 160

// stderrExcerpt is the first line of what a child wrote to standard error,
// at most maxStderrExcerpt bytes, anything but printable ASCII replaced by
// '?'. The child writes no file content there (it writes only its one
// result, to stdout); what reaches stderr is the Go runtime's own report
// of a crash or an out-of-memory exit, whose first line names the cause.
func stderrExcerpt(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	}
	if len(b) > maxStderrExcerpt {
		b = b[:maxStderrExcerpt]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		out[i] = c
	}
	return string(out)
}
