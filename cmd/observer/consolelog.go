package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/term"
)

// consolelog.go keeps an interactive `observer start` console friendly
// (first-run #16, 2026-11-26). Every daemon goroutine logs through newLogger,
// a text handler on stderr at [observer].log_level (info by default), so the
// first start of a standalone node printed a dozen `level=INFO
// msg="cachetrack: ..."` wiring lines between its plain-language lines.
//
// When a person runs `observer start` in a terminal, the log is split: every
// line at the configured level goes to daemon.log beside the database (the
// file a background start already writes), and only warnings and errors also
// reach the console, which says once where the log is. A start whose stderr
// is not a terminal (a service, journald, a redirect into daemon.log) is
// unchanged, as is a terminal run that asked for debug logs or set
// OBSERVER_LOG_CONSOLE=all.

// EnvLogConsole set to "all" keeps every log line on the console of an
// interactive `observer start`.
const EnvLogConsole = "OBSERVER_LOG_CONSOLE"

// consoleLogFacts are what decides where an `observer start` log line goes.
type consoleLogFacts struct {
	stderrTerminal bool
	level          string // [observer].log_level
	override       string // OBSERVER_LOG_CONSOLE
}

// consoleLogRule is one row of consoleLogRules.
type consoleLogRule struct {
	name  string
	when  func(consoleLogFacts) bool
	split bool
}

// consoleLogRules decides whether the log is split between daemon.log and a
// warnings-only console, walked top-down; the first matching row wins. One
// test case per row.
var consoleLogRules = []consoleLogRule{
	{name: "everything_on_console", when: func(f consoleLogFacts) bool {
		return strings.EqualFold(strings.TrimSpace(f.override), "all")
	}},
	{name: "not_a_terminal", when: func(f consoleLogFacts) bool { return !f.stderrTerminal }},
	{name: "debug_asked", when: func(f consoleLogFacts) bool {
		return strings.EqualFold(strings.TrimSpace(f.level), "debug")
	}},
	{name: "interactive", when: func(consoleLogFacts) bool { return true }, split: true},
}

// decideConsoleLog walks consoleLogRules.
func decideConsoleLog(f consoleLogFacts) consoleLogRule {
	for _, r := range consoleLogRules {
		if r.when(f) {
			return r
		}
	}
	return consoleLogRule{name: "none"}
}

// logSink is where the split log's file half goes.
type logSink struct {
	file io.Writer
	path string
}

// processLogSink is the split log, nil while every line goes to stderr. It is
// set at most once per process, by installStartConsoleLog.
var processLogSink atomic.Pointer[logSink]

// installStartConsoleLog decides, for an `observer start` with cfg's level
// and database, whether to split the log, and when it does opens daemon.log
// beside the database, makes newLogger and the default logger follow, and
// returns the log's path ("" when nothing was split). A daemon.log that
// cannot be opened leaves the log on the console.
func installStartConsoleLog(level, dbPath string) string {
	d := decideConsoleLog(consoleLogFacts{
		stderrTerminal: term.IsTerminal(int(os.Stderr.Fd())), //nolint:gosec // G115: a file descriptor fits in int
		level:          level,
		override:       os.Getenv(EnvLogConsole),
	})
	if !d.split || dbPath == "" {
		return ""
	}
	path := filepath.Join(filepath.Dir(dbPath), "daemon.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // G304: daemon.log beside the node's own database
	if err != nil {
		return ""
	}
	processLogSink.Store(&logSink{file: f, path: path})
	slog.SetDefault(newLogger(level))
	return path
}

// printStartLogLine tells the person where the split log goes; nothing when
// the log was not split.
func printStartLogLine(w io.Writer, path string) {
	if path == "" {
		return
	}
	_, _ = io.WriteString(w, "  log → "+path+" (warnings also show here)\n")
}

// splitLogHandler hands a record to every child that is enabled for it: the
// file half at the configured level, the console half at warnings and above.
type splitLogHandler struct {
	children []slog.Handler
}

// Enabled implements slog.Handler.
func (h splitLogHandler) Enabled(ctx context.Context, l slog.Level) bool {
	for _, c := range h.children {
		if c.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

// Handle implements slog.Handler.
func (h splitLogHandler) Handle(ctx context.Context, r slog.Record) error {
	var errs []error
	for _, c := range h.children {
		if c.Enabled(ctx, r.Level) {
			if err := c.Handle(ctx, r.Clone()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// WithAttrs implements slog.Handler.
func (h splitLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := splitLogHandler{children: make([]slog.Handler, len(h.children))}
	for i, c := range h.children {
		out.children[i] = c.WithAttrs(attrs)
	}
	return out
}

// WithGroup implements slog.Handler.
func (h splitLogHandler) WithGroup(name string) slog.Handler {
	out := splitLogHandler{children: make([]slog.Handler, len(h.children))}
	for i, c := range h.children {
		out.children[i] = c.WithGroup(name)
	}
	return out
}

// newSplitLogHandler is the split log's handler: file at lvl, console
// (stderr) at warnings and above, or at lvl when lvl is already higher.
func newSplitLogHandler(console, file io.Writer, lvl slog.Level) slog.Handler {
	consoleLvl := slog.LevelWarn
	if lvl > consoleLvl {
		consoleLvl = lvl
	}
	return splitLogHandler{children: []slog.Handler{
		slog.NewTextHandler(console, &slog.HandlerOptions{Level: consoleLvl}),
		slog.NewTextHandler(file, &slog.HandlerOptions{Level: lvl}),
	}}
}
