package dlprogress

import (
	"context"
	"io"
	"sync"
	"time"
)

// The states of a job.
const (
	// StateRunning is a download in progress.
	StateRunning = "running"
	// StateDone is a download that finished and was installed.
	StateDone = "done"
	// StateFailed is a download that ended with an error (nothing new is
	// installed for the item that failed).
	StateFailed = "failed"
	// StateCancelled is a download the person stopped; the earlier install
	// is as it was.
	StateCancelled = "cancelled"
)

// Progress is one download as the page reads it.
type Progress struct {
	// ID names the download (opengrep, trivy, osv-db, ...).
	ID string `json:"id"`
	// State is running, done, failed or cancelled.
	State string `json:"state"`
	// DoneBytes is what arrived so far.
	DoneBytes int64 `json:"done_bytes"`
	// TotalBytes is what the download comes to, 0 when it is not known;
	// Approx marks it as an estimate (a set of files whose sizes are known
	// only as each one starts).
	TotalBytes int64 `json:"total_bytes,omitempty"`
	Approx     bool  `json:"approx,omitempty"`
	// Item is what is downloading now, when the download is a set (an
	// ecosystem's database); "" otherwise.
	Item string `json:"item,omitempty"`
	// Error is why a failed download failed ("" otherwise).
	Error string `json:"error,omitempty"`
	// StartedAt and EndedAt (zero while running) bound the job.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
}

// Running reports a download in progress.
func (p Progress) Running() bool { return p.State == StateRunning }

// Sink receives one job's bytes.
type Sink interface {
	// Add counts n bytes that arrived.
	Add(n int64)
	// Expect adds n bytes to what the download is expected to come to (a
	// response whose length is known as it starts).
	Expect(n int64)
	// SetItem names what is downloading now.
	SetItem(item string)
}

type job struct {
	p         Progress
	total     int64
	approx    bool
	expected  int64
	cancel    context.CancelFunc
	cancelled bool
}

// Board holds the downloads of one process, one job per id. The zero
// value is not usable; NewBoard makes one.
type Board struct {
	mu   sync.Mutex
	jobs map[string]*job
	now  func() time.Time
}

// NewBoard returns an empty board.
func NewBoard() *Board { return &Board{jobs: map[string]*job{}, now: time.Now} }

// Start opens the job id under parent. total is what the download comes to
// (0 when not known) and approx marks it as an estimate. It returns the
// context the download runs under (it carries the job's Sink and is
// cancelled by Cancel) and finish, which the download calls once with its
// error. ok is false, and nothing is started, while a job of that id runs.
func (b *Board) Start(parent context.Context, id string, total int64, approx bool) (ctx context.Context, finish func(err error), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if j, running := b.jobs[id]; running && j.p.State == StateRunning {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	j := &job{p: Progress{ID: id, State: StateRunning, StartedAt: b.now().UTC()}, total: max(total, 0), approx: approx, cancel: cancel}
	b.jobs[id] = j
	ctx = WithSink(ctx, jobSink{b: b, j: j})
	var once sync.Once
	finish = func(err error) {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			// A download that finished is installed, even when a cancel came
			// after the last byte; only an error after a cancel is cancelled.
			switch {
			case err == nil:
				j.p.State = StateDone
			case j.cancelled:
				j.p.State = StateCancelled
			default:
				j.p.State, j.p.Error = StateFailed, err.Error()
			}
			j.p.Item, j.p.EndedAt = "", b.now().UTC()
			cancel()
		})
	}
	return ctx, finish, true
}

// Cancel stops the running job id; false when none runs.
func (b *Board) Cancel(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[id]
	if !ok || j.p.State != StateRunning {
		return false
	}
	j.cancelled = true
	j.cancel()
	return true
}

// Get returns job id's progress; false when no job of that id ran in this
// process.
func (b *Board) Get(id string) (Progress, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	j, ok := b.jobs[id]
	if !ok {
		return Progress{}, false
	}
	return j.snapshot(), true
}

// Ptr is Get as a pointer, nil when no job of that id ran (a status
// field's omitempty form).
func (b *Board) Ptr(id string) *Progress {
	if p, ok := b.Get(id); ok {
		return &p
	}
	return nil
}

// Running reports whether job id runs now.
func (b *Board) Running(id string) bool {
	p, ok := b.Get(id)
	return ok && p.Running()
}

// snapshot is the job's progress with its total resolved: a stated total
// that is not an estimate stands (never below what arrived); otherwise the
// larger of the estimate and what the responses announced, as an estimate.
func (j *job) snapshot() Progress {
	p := j.p
	switch {
	case j.total > 0 && !j.approx:
		p.TotalBytes = max(j.total, p.DoneBytes)
	default:
		p.TotalBytes = max(j.total, j.expected)
		p.Approx = p.TotalBytes > 0
		if p.State == StateDone && p.DoneBytes > 0 {
			// A finished set is exactly what arrived.
			p.TotalBytes, p.Approx = p.DoneBytes, false
		}
	}
	return p
}

type jobSink struct {
	b *Board
	j *job
}

func (s jobSink) Add(n int64) {
	if n <= 0 {
		return
	}
	s.b.mu.Lock()
	s.j.p.DoneBytes += n
	s.b.mu.Unlock()
}

func (s jobSink) Expect(n int64) {
	if n <= 0 {
		return
	}
	s.b.mu.Lock()
	s.j.expected += n
	s.b.mu.Unlock()
}

func (s jobSink) SetItem(item string) {
	s.b.mu.Lock()
	if s.j.p.State == StateRunning {
		s.j.p.Item = item
	}
	s.b.mu.Unlock()
}

type ctxKey struct{}

// WithSink returns ctx carrying s.
func WithSink(ctx context.Context, s Sink) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

// From returns the Sink ctx carries, nil when none.
func From(ctx context.Context) Sink {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(ctxKey{}).(Sink)
	return s
}

// SetItem names what downloads now on ctx's Sink, if any.
func SetItem(ctx context.Context, item string) {
	if s := From(ctx); s != nil {
		s.SetItem(item)
	}
}

// Writer counts what is written to w on ctx's Sink; w itself when ctx
// carries none.
func Writer(ctx context.Context, w io.Writer) io.Writer {
	s := From(ctx)
	if s == nil {
		return w
	}
	return countWriter{w: w, s: s}
}

type countWriter struct {
	w io.Writer
	s Sink
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.s.Add(int64(n))
	return n, err
}

// CountBody counts what is read from a response body on ctx's Sink (the
// request's context), adding length (when known) to what the download is
// expected to come to; body itself when ctx carries no Sink.
func CountBody(ctx context.Context, body io.ReadCloser, length int64) io.ReadCloser {
	s := From(ctx)
	if s == nil || body == nil {
		return body
	}
	s.Expect(length)
	return countBody{rc: body, s: s}
}

type countBody struct {
	rc io.ReadCloser
	s  Sink
}

func (c countBody) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	c.s.Add(int64(n))
	return n, err
}

func (c countBody) Close() error { return c.rc.Close() }
