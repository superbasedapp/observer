package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestConsoleLogRules walks consoleLogRules one case per row (first-run #16):
// only an interactive start that did not ask for debug or for everything on
// the console splits its log.
func TestConsoleLogRules(t *testing.T) {
	cases := []struct {
		name  string
		facts consoleLogFacts
		rule  string
		split bool
	}{
		{"override keeps all on the console", consoleLogFacts{stderrTerminal: true, level: "info", override: " ALL "}, "everything_on_console", false},
		{"a service or redirect is unchanged", consoleLogFacts{stderrTerminal: false, level: "info"}, "not_a_terminal", false},
		{"debug asked for stays on the console", consoleLogFacts{stderrTerminal: true, level: "debug"}, "debug_asked", false},
		{"an interactive start splits", consoleLogFacts{stderrTerminal: true, level: "info"}, "interactive", true},
		{"an interactive start with no level splits", consoleLogFacts{stderrTerminal: true}, "interactive", true},
	}
	for _, tc := range cases {
		got := decideConsoleLog(tc.facts)
		if got.name != tc.rule || got.split != tc.split {
			t.Errorf("%s: rule %q split %v, want %q %v", tc.name, got.name, got.split, tc.rule, tc.split)
		}
	}
}

// TestSplitLogHandler: an info line reaches only the file, a warning reaches
// both, and attributes and groups follow both halves.
func TestSplitLogHandler(t *testing.T) {
	var console, file bytes.Buffer
	log := slog.New(newSplitLogHandler(&console, &file, slog.LevelInfo)).With("component", "cachetrack")
	log.Info("cachetrack: engine wired", "max_tracked_sessions", 64)
	log.Debug("hidden everywhere")
	log.Warn("security: package check endpoint not started")

	if strings.Contains(console.String(), "engine wired") {
		t.Fatalf("an info line reached the console: %q", console.String())
	}
	if !strings.Contains(console.String(), "package check endpoint not started") || !strings.Contains(console.String(), "component=cachetrack") {
		t.Fatalf("the warning (with its attributes) did not reach the console: %q", console.String())
	}
	for _, want := range []string{"engine wired", "max_tracked_sessions=64", "package check endpoint not started"} {
		if !strings.Contains(file.String(), want) {
			t.Fatalf("daemon.log is missing %q: %q", want, file.String())
		}
	}
	if strings.Contains(file.String(), "hidden everywhere") {
		t.Fatalf("a debug line was written at level info: %q", file.String())
	}

	// A configured level above warn holds the console to it too.
	console.Reset()
	file.Reset()
	quiet := slog.New(newSplitLogHandler(&console, &file, slog.LevelError))
	quiet.Warn("not shown")
	if console.Len() != 0 || file.Len() != 0 {
		t.Fatalf("a warning passed a level-error log: console %q file %q", console.String(), file.String())
	}
}

// TestNewLoggerFollowsTheSplit: once the split is installed, newLogger's
// loggers write info to daemon.log and not to the console.
func TestNewLoggerFollowsTheSplit(t *testing.T) {
	var file bytes.Buffer
	prev := processLogSink.Swap(&logSink{file: &file, path: "daemon.log"})
	t.Cleanup(func() { processLogSink.Store(prev) })
	newLogger("info").Info("guard layer active", "mode", "observe")
	if !strings.Contains(file.String(), "guard layer active") {
		t.Fatalf("newLogger did not write to the split log: %q", file.String())
	}
	var out bytes.Buffer
	printStartLogLine(&out, "/home/u/.observer/daemon.log")
	if !strings.Contains(out.String(), "log → /home/u/.observer/daemon.log") {
		t.Fatalf("start log line = %q", out.String())
	}
	out.Reset()
	printStartLogLine(&out, "")
	if out.Len() != 0 {
		t.Fatalf("no split must print no log line: %q", out.String())
	}
}

// TestNodeInterventionStatusLevels walks nodeInterventionStatusLevels
// (first-run #16): an individual node's steady state is a debug line.
func TestNodeInterventionStatusLevels(t *testing.T) {
	cases := map[string]slog.Level{
		"not_required":        slog.LevelDebug,
		"pending_control":     slog.LevelDebug,
		"control_unavailable": slog.LevelInfo,
		"enforcing":           slog.LevelInfo,
	}
	for state, want := range cases {
		if got := nodeInterventionStatusLevel(state); got != want {
			t.Errorf("nodeInterventionStatusLevel(%q) = %v, want %v", state, got, want)
		}
	}
}
