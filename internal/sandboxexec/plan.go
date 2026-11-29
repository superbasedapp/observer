package sandboxexec

import (
	"context"
	"fmt"
	"strings"
)

// DefaultRuntime is the runtime row an execute_code call without one runs.
const DefaultRuntime = "python"

// Settings are the code-mode inputs the cmd layer resolves from
// [agent_access.code_mode] and the platform tenancy.
type Settings struct {
	// Enabled is true when code mode is switched on: the cmd layer sets it
	// from [agent_access] enabled and [agent_access.code_mode] enabled.
	Enabled bool
	// Pooled is true on a pooled (multi-organization) server.
	Pooled bool
	// Backend is the configured backend id; "" = the first allowed backend
	// that has an executor, in the order backends are passed.
	Backend string
	// Runtimes maps a runtime row ("python") to the absolute interpreter
	// path; an empty value means not configured.
	Runtimes map[string]string
	// Caps maps a C3-4 limit name to its configured cap (wall_ms, cpu_ms,
	// memory_bytes, output_bytes, pids). A cap of 0, or an absent one, takes
	// the backend default (DefaultCaps): no limit is ever unlimited.
	Caps map[string]int64
	// MaxToolCalls caps the nested tool calls of one execution (0 = none
	// allowed).
	MaxToolCalls int
	// MaxCodeBytes caps the code of one execution (0 = only empty code).
	MaxCodeBytes int
	// Host is the sandbox host kind this server runs on ("linux", "wsl2",
	// "macos", "windows"); "" does not filter the backends by host. A
	// backend whose Hosts list does not hold it has no executor here.
	Host string
	// ReadinessFailure is one plain sentence saying why the build-time
	// readiness run failed ("" = it passed or was not run). The cmd layer
	// fills it from Readiness; Plan answers it as the last availability row.
	ReadinessFailure string
}

// Availability is the availability table's answer.
type Availability struct {
	// Available is true when execute_code can run here.
	Available bool
	// Row is the first matching availability row (one of the Row*
	// constants); "" when available.
	Row string
	// Reason is one plain sentence the admin page shows; "" when available.
	Reason string
	// Backend is the chosen backend id when available.
	Backend string
	// Runtimes are the configured runtime rows, sorted (filled whether or
	// not code mode is available).
	Runtimes []string
}

// The availability rows, in table order. Each answers 503
// code_mode_unavailable (contract C3-6) with its reason.
const (
	RowPooled    = "pooled"
	RowDisabled  = "disabled"
	RowNoBackend = "no_backend"
	RowNoRuntime = "no_runtime"
	RowReadiness = "readiness"
)

// planInput is what the availability rows read.
type planInput struct {
	s         Settings
	backends  []BackendFacts
	executors map[string]Executor
	chosen    string
	why       string
}

// availRow is one row of the availability table: the first row whose when
// returns true answers unavailable with its reason.
type availRow struct {
	row    string
	when   func(*planInput) bool
	reason func(*planInput) string
}

// noBackendPhrase is the start of the no_backend reason.
const noBackendPhrase = "there is no allowed backend with an executor on this host"

// availTable is walked top-down.
var availTable = []availRow{
	{RowPooled, func(in *planInput) bool { return in.s.Pooled }, func(*planInput) string {
		return "code mode is not available on a pooled (shared) server: code runs only in a sandbox on your organization's own server"
	}},
	{RowDisabled, func(in *planInput) bool { return !in.s.Enabled }, func(*planInput) string {
		return "code mode is off (it needs [agent_access] enabled and [agent_access.code_mode] enabled)"
	}},
	{RowNoBackend, func(in *planInput) bool {
		in.chosen, in.why = chooseBackend(in.s, in.backends, in.executors)
		return in.chosen == ""
	}, func(in *planInput) string {
		if in.why == "" {
			return noBackendPhrase
		}
		return noBackendPhrase + " (" + in.why + ")"
	}},
	{RowNoRuntime, func(in *planInput) bool { return len(sortedKeys(in.s.Runtimes)) == 0 }, func(*planInput) string {
		return "no runtime is configured (set [agent_access.code_mode] runtime_python to an absolute interpreter path)"
	}},
	{RowReadiness, func(in *planInput) bool { return in.s.ReadinessFailure != "" }, func(in *planInput) string {
		return "the readiness run failed: " + in.s.ReadinessFailure
	}},
}

// Plan walks the availability table in order: pooled tenancy; code mode
// off; no allowed backend with an executor on this host (a configured
// Backend that is unknown, refused by D-14, not on this host or without an
// executor counts as none); no runtime configured; a failed readiness run.
// The first match answers unavailable.
func Plan(s Settings, backends []BackendFacts, executors map[string]Executor) Availability {
	in := &planInput{s: s, backends: backends, executors: executors}
	out := Availability{Runtimes: sortedKeys(s.Runtimes)}
	for _, r := range availTable {
		if r.when(in) {
			out.Row, out.Reason = r.row, r.reason(in)
			return out
		}
	}
	out.Available, out.Backend = true, in.chosen
	return out
}

// backendCheck is one row of the executor table's eligibility checks: the
// first row whose fails returns true says why a backend cannot run code
// here.
type backendCheck struct {
	fails func(b BackendFacts, host string, executors map[string]Executor) bool
	why   func(b BackendFacts) string
}

// backendChecks are walked top-down for one backend.
var backendChecks = []backendCheck{
	{func(b BackendFacts, _ string, _ map[string]Executor) bool {
		ok, _ := AllowedByD14(b)
		return !ok
	}, func(b BackendFacts) string {
		_, rule := AllowedByD14(b)
		return fmt.Sprintf("backend %q is refused by plan decision D-14 (%s)", b.ID, rule)
	}},
	{
		func(b BackendFacts, host string, _ map[string]Executor) bool { return !b.runsOn(host) },
		func(b BackendFacts) string { return fmt.Sprintf("backend %q does not run on this host", b.ID) },
	},
	{
		func(b BackendFacts, _ string, ex map[string]Executor) bool { return ex[b.ID] == nil },
		func(b BackendFacts) string { return fmt.Sprintf("backend %q has no executor here", b.ID) },
	},
}

// eligible returns "" when b can run code here, else why not.
func eligible(b BackendFacts, host string, executors map[string]Executor) string {
	for _, c := range backendChecks {
		if c.fails(b, host, executors) {
			return c.why(b)
		}
	}
	return ""
}

// chooseBackend is the executor table: the configured backend when it is
// eligible, else (with none configured) the first eligible backend in the
// order given. why says why the configured one was not chosen.
func chooseBackend(s Settings, backends []BackendFacts, executors map[string]Executor) (string, string) {
	if s.Backend != "" {
		for _, b := range backends {
			if b.ID == s.Backend {
				if why := eligible(b, s.Host, executors); why != "" {
					return "", why
				}
				return b.ID, ""
			}
		}
		return "", fmt.Sprintf("the configured backend %q is unknown", s.Backend)
	}
	for _, b := range backends {
		if eligible(b, s.Host, executors) == "" {
			return b.ID, ""
		}
	}
	return "", ""
}

// readinessScript is one runtime's trivial readiness program and what it
// must print.
type readinessScript struct {
	code []byte
	want string
}

// readinessScripts is the readiness table: one row per runtime row. A
// runtime with no row is not checked.
var readinessScripts = map[string]readinessScript{
	DefaultRuntime: {code: []byte("print(\"sbo-code-mode-ready\")\n"), want: "sbo-code-mode-ready"},
}

// ReadinessWallMS bounds one readiness run's wall time (a cap lower than it
// is kept).
const ReadinessWallMS = 10_000

// Readiness runs one trivial execution per configured runtime that has a
// readiness row, on the backend Plan chooses, under the configured caps (the
// wall cap lowered to ReadinessWallMS), with no tools and without the
// Recorder: nothing is booked. It answers "" when every run printed what it
// should, or when Plan answers unavailable for another reason (there is
// nothing to check); otherwise one plain sentence for the first failure,
// which the cmd layer passes back as Settings.ReadinessFailure.
func Readiness(ctx context.Context, s Settings, backends []BackendFacts, executors map[string]Executor) string {
	s.ReadinessFailure = ""
	a := Plan(s, backends, executors)
	if !a.Available {
		return ""
	}
	granted := EffectiveCaps(s.Caps)
	if w, ok := granted[LimitWallMS]; !ok || w > ReadinessWallMS {
		granted[LimitWallMS] = ReadinessWallMS
	}
	for _, rt := range a.Runtimes {
		script, ok := readinessScripts[rt]
		if !ok {
			continue
		}
		job := Job{ExecID: "readiness", Backend: a.Backend, Runtime: rt, Code: script.code, Granted: copyMap(granted)}
		res, err := executors[a.Backend].Run(ctx, job, noTools{})
		if err != nil {
			return fmt.Sprintf("the %s runtime could not be run: %v", rt, err)
		}
		if res.Outcome != OutcomeOK {
			detail := strings.TrimSpace(res.Detail)
			if detail == "" {
				detail = "no detail"
			}
			return fmt.Sprintf("the %s runtime's trivial program ended %s (%s)", rt, res.Outcome, detail)
		}
		if strings.TrimSpace(string(res.Stdout)) != script.want {
			return fmt.Sprintf("the %s runtime's trivial program did not print its expected answer", rt)
		}
	}
	return ""
}

// defaultCaps is the backend default of each C3-4 limit: what a cap of 0,
// or an absent one, means (W3-FIX-C item 4). Every limit name has a row and
// every value is above 0, so no limit is ever unlimited. The values are the
// [agent_access.code_mode] defaults (config.DefaultAgentAccessCodeMode),
// pinned by mcpgwapp's TestDefaultCapsPinConfigDefaults.
var defaultCaps = map[string]int64{
	LimitWallMS:      30_000,
	LimitCPUMS:       30_000,
	LimitMemoryBytes: 512 << 20,
	LimitOutputBytes: 1 << 20,
	LimitPids:        64,
}

// DefaultCaps returns the backend default of every C3-4 limit (a copy).
func DefaultCaps() map[string]int64 { return copyMap(defaultCaps) }

// EffectiveCaps returns the caps that apply: for every C3-4 limit name, its
// configured value when above 0, else its backend default (DefaultCaps).
// Keys outside C3-4 are dropped; every limit name is present.
func EffectiveCaps(caps map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(limitNames))
	for _, k := range limitNames {
		if v := caps[k]; v > 0 {
			out[k] = v
		} else {
			out[k] = defaultCaps[k]
		}
	}
	return out
}
