//go:build linux

package secrecordhold

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// Config is what a recording session needs.
type Config struct {
	// Run is the run id every line names.
	Run string
	// Ports are the TCP ports of the app under test.
	Ports []uint16
	// File is where the recording goes: created here, never opened if it
	// exists, mode 0600.
	File string
	// CapBytes is the size cap; 0 means secrecord.DefaultCapBytes.
	CapBytes int64
	// Redact hides secrets in what is written.
	Redact secrecord.Redactor
	// StatsEvery is how often the counters are written when they changed
	// (default 30 seconds).
	StatsEvery time.Duration
	// Log receives the session's own messages (nil: none).
	Log io.Writer
}

// queueFrames is how many captured frames wait for the decoder before the
// reader starts dropping (and counting) them.
const queueFrames = 8192

// Session is a running recording: the tap, a reader, and the goroutine that
// decodes and writes. Finish ends it.
type Session struct {
	cfg  Config
	tap  *Tap
	f    *os.File
	w    *secrecord.Writer
	rec  *secrecord.Recorder
	log  io.Writer
	stop atomic.Bool

	frames     chan frame
	readerDone chan struct{}
	writerDone chan struct{}
	queueDrops atomic.Uint64
	pool       sync.Pool

	// writeErr is the first error writing the file; once set nothing more is
	// written and the file reads as one cut short.
	writeErr error
	last     secrecord.Stats
}

type frame struct {
	b  []byte
	at time.Time
}

// Start opens the tap and the file, writes the start line and begins reading.
// The caller drops its capabilities afterwards (DropCaps) and runs the box.
func Start(cfg Config) (*Session, error) {
	if cfg.Run == "" || cfg.File == "" {
		return nil, errors.New("a recording needs a run id and a file")
	}
	if cfg.StatsEvery <= 0 {
		cfg.StatsEvery = 30 * time.Second
	}
	tap, err := Open(cfg.Ports)
	if err != nil {
		return nil, err
	}
	// O_EXCL and O_NOFOLLOW: the file is one this session makes, never one
	// someone planted a link for.
	f, err := os.OpenFile(cfg.File, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND|syscallNoFollow, 0o600) //nolint:gosec // G304: the path is the one the daemon composed for this run's folder
	if err != nil {
		_ = tap.Close()
		return nil, fmt.Errorf("the recorder could not create its file (%w)", err)
	}
	s := &Session{
		cfg: cfg, tap: tap, f: f, log: RedactedLog(cfg.Log, cfg.Redact.Text),
		w:          secrecord.NewWriter(f, cfg.Run, cfg.CapBytes),
		frames:     make(chan frame, queueFrames),
		readerDone: make(chan struct{}),
		writerDone: make(chan struct{}),
	}
	s.pool.New = func() any { return make([]byte, 0, 2048) }
	s.rec = secrecord.NewRecorder(secrecord.Config{Ports: cfg.Ports, Redact: cfg.Redact})
	ports := make([]uint16, len(cfg.Ports))
	copy(ports, cfg.Ports)
	if err := s.w.Append(secrecord.LineStart, time.Now(), secrecord.Start{
		V: 1, Run: cfg.Run, Ports: ports, CapBytes: capOf(cfg.CapBytes), Tap: "af_packet_lo", Host: runtime.GOOS,
	}); err != nil {
		_ = tap.Close()
		_ = f.Close()
		return nil, fmt.Errorf("the recorder could not write its file (%w)", err)
	}
	go s.read()
	go s.write()
	return s, nil
}

func capOf(n int64) int64 {
	if n <= 0 {
		return secrecord.DefaultCapBytes
	}
	return n
}

// read is the reader: it copies each frame off the socket as fast as it can
// and hands it on, counting a frame it has no room for.
func (s *Session) read() {
	defer close(s.readerDone)
	runtime.LockOSThread()
	s.tap.Read(&s.stop, func(b []byte, at time.Time) {
		buf := s.pool.Get().([]byte)[:0]
		buf = append(buf, b...)
		select {
		case s.frames <- frame{b: buf, at: at}:
		default:
			s.queueDrops.Add(1)
			s.pool.Put(buf) //nolint:staticcheck // SA6002: a slice header is cheap to box
		}
	})
}

// write is the one goroutine that owns the recorder and the file.
func (s *Session) write() {
	defer close(s.writerDone)
	tick := time.NewTicker(s.cfg.StatsEvery)
	defer tick.Stop()
	for {
		select {
		case fr, ok := <-s.frames:
			if !ok {
				return
			}
			s.items(s.rec.Frame(fr.b, fr.at))
			s.pool.Put(fr.b[:0]) //nolint:staticcheck // SA6002: see read
		case <-tick.C:
			s.writeStats(false)
		}
	}
}

// items writes the lines the recorder produced.
func (s *Session) items(items []secrecord.Item) {
	for _, it := range items {
		s.put(it.Kind, it.At, it.Data)
	}
}

func (s *Session) put(kind string, at time.Time, data any) {
	if s.writeErr != nil {
		return
	}
	if err := s.w.Append(kind, at, data); err != nil {
		s.writeErr = err
		s.logf("recording: write failed, the recording stops here: %v", err)
	}
}

// writeStats writes the counters when they changed (or always when force).
func (s *Session) writeStats(force bool) {
	packets, drops := s.tap.Counts()
	st := secrecord.NewStats(s.rec.Counters(), secrecord.TapCounts{Packets: packets, Drops: drops, QueueDrops: s.queueDrops.Load()}, s.w)
	if !force && sameStats(st, s.last) {
		return
	}
	s.last = st
	s.put(secrecord.LineStats, time.Now(), st)
}

// sameStats reports whether two counter sets read the same (a map is written
// with its keys in order, so the JSON forms compare).
func sameStats(a, b secrecord.Stats) bool {
	ja, ea := json.Marshal(a)
	jb, eb := json.Marshal(b)
	return ea == nil && eb == nil && bytes.Equal(ja, jb)
}

func (s *Session) logf(format string, a ...any) {
	if s.log != nil {
		fmt.Fprintf(s.log, format+"\n", a...)
	}
}

// Finish ends the recording: it reads what is left on the socket, closes the
// connections still open, writes the counters and the closing line and closes
// the file. exit is the box's exit status (-1 when unknown), reason says why it
// ended ("box_exited" or "stopped"). It returns the first error writing.
func (s *Session) Finish(exit int, reason string) error {
	s.stop.Store(true)
	<-s.readerDone
	close(s.frames)
	<-s.writerDone
	s.items(s.rec.Close(time.Now()))
	s.writeStats(true)
	s.put(secrecord.LineEnd, time.Now(), secrecord.End{Reason: secrecord.EndReasonOf(reason), Exit: exit})
	_ = s.tap.Close()
	syncErr := s.f.Sync()
	closeErr := s.f.Close()
	return errors.Join(s.writeErr, syncErr, closeErr)
}
