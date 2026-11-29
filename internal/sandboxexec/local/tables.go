package local

import (
	_ "embed"
	"fmt"
	"path/filepath"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// Component is the catalog id that owns every run this executor starts.
const Component = "org.agentaccess"

// The environment the shim reads (and removes from its own environment).
const (
	EnvSocket = "SBO_TOOLS_SOCKET"
	EnvKey    = "SBO_TOOLS_KEY"
)

// The names inside one execution's private directory.
const (
	dirProject = "project"
	dirOutput  = "output"
	dirCache   = "cache"
	// SocketName is the tool socket's file name in the output directory.
	SocketName = "tools.sock"
)

// pythonShim is the python runtime's tool shim (stdlib only).
//
//go:embed sbo_tools.py
var pythonShim []byte

// runtimeRow is one row of the runtime table.
type runtimeRow struct {
	// name is the runtime row ("python").
	name string
	// entry is the shim's file name in the project directory; it is the
	// program the interpreter starts.
	entry string
	shim  []byte
	// code is the file name the execution's code is written to.
	code string
	// args are the interpreter's arguments, given the shim and code paths.
	args func(entry, code string) []string
	// programDirs are the read-only directories the interpreter needs
	// beside its own (bound into the run), given its resolved path.
	programDirs func(interp string) []string
}

// runtimeTable is the runtime table. v1 has one row; a second runtime is a
// later row.
var runtimeTable = []runtimeRow{
	{
		name:  sandboxexec.DefaultRuntime,
		entry: "sbo_tools.py",
		shim:  pythonShim,
		code:  "main.py",
		// -I isolated mode (no user site, no PYTHON* variables, no script
		// directory on sys.path), -B no bytecode writes, -u unbuffered
		// output so a run stopped at its wall limit keeps what it printed.
		args: func(entry, code string) []string { return []string{"-I", "-B", "-u", entry, code} },
		// The interpreter's library directory (<prefix>/bin/python3.x ->
		// <prefix>/lib, which holds lib/python3.x and a shared libpython):
		// visible on the read-only root already, bound explicitly so an
		// interpreter under a hidden directory (the home) still finds its
		// standard library. Only lib, never the whole prefix: a wider bind
		// would be refused (or would re-expose) wherever the prefix holds a
		// hidden directory.
		programDirs: func(interp string) []string {
			prefix := filepath.Dir(filepath.Dir(interp))
			if prefix == "/" || prefix == "." {
				return nil
			}
			return []string{filepath.Join(prefix, "lib")}
		},
	},
}

// runtimeFor returns the runtime row named name.
func runtimeFor(name string) (runtimeRow, bool) {
	for _, r := range runtimeTable {
		if r.name == name {
			return r, true
		}
	}
	return runtimeRow{}, false
}

// limitRow is one row of the limits mapping: a C3-4 limit name and how its
// granted value sets extrun.Limits.
type limitRow struct {
	name  string
	apply func(l *extrun.Limits, v int64)
}

// limitTable maps the granted limits onto the runner's caps.
var limitTable = []limitRow{
	{sandboxexec.LimitWallMS, func(l *extrun.Limits, v int64) { l.Wall = time.Duration(v) * time.Millisecond }},
	{sandboxexec.LimitOutputBytes, func(l *extrun.Limits, v int64) { l.StdoutBytes, l.StderrBytes = v, v }},
	{sandboxexec.LimitMemoryBytes, func(l *extrun.Limits, v int64) { l.MemoryBytes = v }},
	{sandboxexec.LimitPids, func(l *extrun.Limits, v int64) { l.Children = int(v) }},
	{sandboxexec.LimitCPUMS, func(l *extrun.Limits, v int64) { l.CPU = time.Duration(v) * time.Millisecond }},
}

// mapLimits maps every row of the limits table: the granted value when it
// is above 0, else the backend default (sandboxexec.DefaultCaps), so a
// limit absent from granted, or of 0, is never unlimited (W3-FIX-C item 4).
func mapLimits(granted map[string]int64) extrun.Limits {
	var l extrun.Limits
	defaults := sandboxexec.DefaultCaps()
	for _, r := range limitTable {
		v, ok := granted[r.name]
		if !ok || v <= 0 {
			v = defaults[r.name]
		}
		r.apply(&l, v)
	}
	return l
}

// outcomeRow is one row of the outcome mapping: a runner outcome, the XL-1
// outcome it is, and the one plain sentence the Result carries.
type outcomeRow struct {
	from   extrun.Outcome
	to     string
	detail func(extrun.Result) string
}

// outcomeTable maps the runner's classified outcome onto XL-1, walked
// top-down: refused is refused; a program that could not start is error;
// the wall cap is timeout; a stop the runner made for any other reason, or a
// signal, is killed; a non-zero exit is error; a zero exit is ok.
var outcomeTable = []outcomeRow{
	{extrun.OutcomeRefused, sandboxexec.OutcomeRefused, func(r extrun.Result) string {
		return fmt.Sprintf("the run was refused (%s): %s", r.Reason, r.Detail)
	}},
	{extrun.OutcomeStartFailed, sandboxexec.OutcomeError, func(r extrun.Result) string { return r.Detail }},
	{extrun.OutcomeTimeout, sandboxexec.OutcomeTimeout, func(extrun.Result) string { return "the execution reached its wall-time limit" }},
	{extrun.OutcomeCanceled, sandboxexec.OutcomeKilled, func(extrun.Result) string { return "the execution was stopped because its call ended" }},
	{extrun.OutcomeOutputCap, sandboxexec.OutcomeKilled, func(extrun.Result) string {
		return "the execution was stopped: its output passed the output_bytes limit"
	}},
	{extrun.OutcomeChildrenCap, sandboxexec.OutcomeKilled, func(extrun.Result) string {
		return "the execution was stopped: it ran more tasks than the pids limit"
	}},
	{extrun.OutcomeSignaled, sandboxexec.OutcomeKilled, func(r extrun.Result) string { return "the execution was killed by signal " + r.Signal }},
	{extrun.OutcomeExitNonZero, sandboxexec.OutcomeError, func(r extrun.Result) string {
		return fmt.Sprintf("the program exited with status %d", r.ExitCode)
	}},
	{extrun.OutcomeOK, sandboxexec.OutcomeOK, func(extrun.Result) string { return "" }},
}

// mapOutcome returns the XL-1 outcome and detail of a runner result; an
// outcome no row names is error.
func mapOutcome(r extrun.Result) (string, string) {
	for _, row := range outcomeTable {
		if row.from == r.Outcome {
			return row.to, row.detail(r)
		}
	}
	return sandboxexec.OutcomeError, fmt.Sprintf("the run ended with an unexpected outcome %q", r.Outcome)
}

// resultFrom builds the sandboxexec.Result of one run.
func resultFrom(r extrun.Result, toolCalls int) sandboxexec.Result {
	outcome, detail := mapOutcome(r)
	return sandboxexec.Result{
		Outcome:         outcome,
		ExitCode:        r.ExitCode,
		Stdout:          r.Stdout,
		Stderr:          r.Stderr,
		StdoutTruncated: r.StdoutTruncated,
		StderrTruncated: r.StderrTruncated,
		ToolCalls:       toolCalls,
		Used:            usedFromResult(r),
		Detail:          detail,
	}
}
