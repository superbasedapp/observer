package docextractproc

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/docextract"
)

// status.go - what a process says about its file extraction: the mode in
// force, the child's start-up check, and a count of how child reads ended,
// with a rate-limited log line for each that did not read (v1.49 r6 D-1:
// a child path that fails must not fail silently).

// logEvery is how often one kind of non-read ending is logged; the lines
// in between are counted and the next line says how many were dropped.
const logEvery = time.Minute

// SelfCheckTime is the time the start-up check gives its one small file
// (a cold start of a large binary included).
const SelfCheckTime = 10 * time.Second

// StartupCheckDelay is how long a server binary waits after start before
// it runs the start-up check, so a short command of the same binary ends
// first and never starts a child for it.
const StartupCheckDelay = 2 * time.Second

// selfCheckProbe is the text the start-up check reads through the child.
const selfCheckProbe = "observer file extraction start-up check"

// Log seams (tests replace them).
var (
	logEnding = func(msg string, args ...any) { slog.Default().Warn(msg, args...) }
	logError  = func(msg string, args ...any) { slog.Default().Error(msg, args...) }
	now       = time.Now
)

// state is the process's extraction status (one owner: this struct).
var state = struct {
	mu         sync.Mutex
	runner     *Runner
	mode       string
	fallback   string
	check      string
	counts     map[string]uint64
	lastLog    map[string]time.Time
	suppressed map[string]uint64
}{counts: map[string]uint64{}, lastLog: map[string]time.Time{}, suppressed: map[string]uint64{}}

// Check states.
const (
	CheckNotRun = "not run"
	CheckOK     = "ok"
)

// Status is a process's file extraction, for doctor and health (metadata
// only: no file name, no content).
type Status struct {
	// Mode is ModeProcess or ModeInProcess ("" before a binary installed
	// one).
	Mode string `json:"mode"`
	// Fallback is why the process reads in process though the child mode
	// was not switched off ("" when it was not a fallback).
	Fallback string `json:"fallback,omitempty"`
	// Check is the child's start-up check: CheckNotRun, CheckOK or the
	// failure's cause.
	Check string `json:"check,omitempty"`
	// Endings counts how child reads ended, by outcome table row name.
	Endings map[string]uint64 `json:"endings,omitempty"`
}

// CurrentStatus is the process's extraction status now.
func CurrentStatus() Status {
	state.mu.Lock()
	defer state.mu.Unlock()
	s := Status{Mode: state.mode, Fallback: state.fallback, Check: state.check}
	if s.Mode == ModeProcess && s.Check == "" {
		s.Check = CheckNotRun
	}
	if len(state.counts) > 0 {
		s.Endings = make(map[string]uint64, len(state.counts))
		for k, v := range state.counts {
			s.Endings[k] = v
		}
	}
	return s
}

// setInstalled records the mode a binary installed (Extractor).
func setInstalled(r *Runner, mode, fallback string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	state.runner, state.mode, state.fallback, state.check = r, mode, fallback, ""
}

// noteEnding counts how one child read ended and, when it did not read,
// logs it: at most one line per row of the outcome table per logEvery,
// naming the row, the unread reason, how the process ended, the first
// line of its stderr and the file's format and size
// (never its name or content).
func noteEnding(rule outcomeRule, e ending, format docextract.Format, size int) {
	state.mu.Lock()
	state.counts[rule.name]++
	if rule.unread == "" {
		state.mu.Unlock()
		return
	}
	t := now()
	if last, ok := state.lastLog[rule.name]; ok && t.Sub(last) < logEvery {
		state.suppressed[rule.name]++
		state.mu.Unlock()
		return
	}
	state.lastLog[rule.name] = t
	dropped := state.suppressed[rule.name]
	state.suppressed[rule.name] = 0
	state.mu.Unlock()
	logEnding("file extraction: a child read ended unread",
		"ending", rule.name, "unread", rule.unread, "exit", e.exit, "stderr", e.stderr,
		"format", string(format), "input_bytes", size,
		"not_logged_since_last", dropped)
}

// SelfCheck reads one small text file through the installed child runner
// and records the result for CurrentStatus: nil when the child read it, or
// the cause. It is nil at once when the process reads in process (there is
// no child to check).
func SelfCheck() error {
	state.mu.Lock()
	r := state.runner
	state.mu.Unlock()
	if r == nil {
		return nil
	}
	err := r.selfCheck()
	state.mu.Lock()
	if state.runner == r {
		state.check = CheckOK
		if err != nil {
			state.check = err.Error()
		}
	}
	state.mu.Unlock()
	return err
}

// StartSelfCheck runs SelfCheck once in the background after delay and,
// when it fails, logs one error line naming the cause and the
// OBSERVER_FILE_EXTRACTION=in_process switch. A binary calls it at start
// in the process that reads files; it never blocks the start.
func StartSelfCheck(delay time.Duration) {
	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		if err := SelfCheck(); err != nil {
			logError("file extraction: the child process failed its start-up check; attached files will be reported unread (unaccounted) until this is fixed, or set "+ModeEnv+"="+ModeInProcess+" to read them in this process (no OS limits then)",
				"cause", err.Error())
		}
	}()
}

// errSelfCheck is a start-up check that did not read its file.
var errSelfCheck = errors.New("file extraction start-up check")

// selfCheck reads selfCheckProbe through one child.
func (r *Runner) selfCheck() error {
	in := docextract.Input{Data: []byte(selfCheckProbe), Format: docextract.FormatText}
	res, e := r.run(in, docextract.DefaultMaxChars, SelfCheckTime)
	if rule := ruleFor(e); rule.unread != "" {
		detail := e.exit
		if e.stderr != "" {
			detail += "; stderr: " + e.stderr
		}
		return fmt.Errorf("%w: the child %s (unread:%s; %s)", errSelfCheck, rule.name, rule.unread, detail)
	}
	if res.Status != docextract.StatusRead || res.Text != selfCheckProbe {
		return fmt.Errorf("%w: the child answered %s, not the probe's text", errSelfCheck, res.Status)
	}
	return nil
}
