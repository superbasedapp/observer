package collect

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Log modes and metrics values (collector-cases.json options).
const (
	LogsOff        = "off"
	LogsErrors     = "errors"
	LogsTrace      = "trace"
	LogsAll        = "all"
	MetricsOff     = "off"
	MetricsRuntime = "runtime"
)

// Where an option's value came from.
const (
	SourceArgument = "argument"
	SourceEnv      = "env"
	SourceDefault  = "default"
)

// Defaults and ranges of the integer options.
const (
	DefaultLogRate           = 100
	MinLogRate               = 1
	MaxLogRate               = 10000
	DefaultBodyMaxChars      = 4096
	MinBodyMaxChars          = 256
	MaxBodyMaxChars          = 8000
	DefaultMetricsIntervalMS = 60000
	MinMetricsIntervalMS     = 10000
	MaxMetricsIntervalMS     = 600000
)

// The environment variables of the options.
const (
	EnvLogs              = "SUPERBASED_LOGS"
	EnvLogLevel          = "SUPERBASED_LOG_LEVEL"
	EnvLogRate           = "SUPERBASED_LOG_RATE"
	EnvLogBodyMaxChars   = "SUPERBASED_LOG_BODY_MAX_CHARS"
	EnvLogAttributes     = "SUPERBASED_LOG_ATTRIBUTES"
	EnvMetrics           = "SUPERBASED_METRICS"
	EnvMetricsIntervalMS = "SUPERBASED_METRICS_INTERVAL_MS"
)

// Args are the options as Init was given them. A zero field is unset.
type Args struct {
	Logs            string
	LogLevel        string
	LogRate         *int
	LogBodyMaxChars *int
	LogAttributes   *bool
	Metrics         string
	MetricsInterval time.Duration
}

// Resolved are the options after the argument, the environment and the
// default were applied.
type Resolved struct {
	Logs              string
	LogsSource        string
	LogFloor          int // the lowest severity sent; 0 when logs are off
	LogRate           int
	LogBurst          int
	LogBodyMaxChars   int
	LogAttributes     bool
	Metrics           string
	MetricsSource     string
	MetricsIntervalMS int64
	// Warnings are the environment values that were ignored, and a log
	// level below ERROR in errors mode. Each names the variable or option.
	Warnings []string
}

// EnvFunc looks up one environment variable.
type EnvFunc func(string) (string, bool)

var falseWords = map[string]bool{"0": true, "false": true, "no": true, "off": true}

// parseBool reads a boolean the way the SDK reads SUPERBASED_CAPTURE_CONTENT:
// 0, false, no and off are false, any other value is true.
func parseBool(raw string) bool { return !falseWords[strings.ToLower(raw)] }

// parseDigits is a decimal-digits-only integer in lo..hi.
func parseDigits(raw string, lo, hi int64) (int64, bool) {
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}

func validLogs(m string) bool {
	return m == LogsOff || m == LogsErrors || m == LogsTrace || m == LogsAll
}

func validMetrics(m string) bool { return m == MetricsOff || m == MetricsRuntime }

// Resolve applies the argument, then the SUPERBASED_* variable, then the
// default to each collector option. An argument that does not parse or is
// out of range is an error; an environment value that does not is ignored
// with a warning naming the variable.
//
//nolint:gocyclo // one rule per option, read top to bottom in the contract's order
func Resolve(a Args, env EnvFunc) (Resolved, error) {
	r := Resolved{
		Logs: LogsOff, LogsSource: SourceDefault,
		Metrics: MetricsOff, MetricsSource: SourceDefault,
		LogRate: DefaultLogRate, LogBodyMaxChars: DefaultBodyMaxChars,
		MetricsIntervalMS: DefaultMetricsIntervalMS,
		Warnings:          []string{},
	}
	get := func(name string) (string, bool) {
		if env == nil {
			return "", false
		}
		v, ok := env(name)
		v = strings.TrimSpace(v)
		return v, ok && v != ""
	}
	warn := func(name, raw, why string) {
		r.Warnings = append(r.Warnings, fmt.Sprintf("%s=%q %s; ignored", name, raw, why))
	}

	if a.Logs != "" {
		m := strings.ToLower(strings.TrimSpace(a.Logs))
		if !validLogs(m) {
			return Resolved{}, fmt.Errorf("superbased: Logs must be off, errors, trace or all, got %q", a.Logs)
		}
		r.Logs, r.LogsSource = m, SourceArgument
	} else if raw, ok := get(EnvLogs); ok {
		if m := strings.ToLower(raw); validLogs(m) {
			r.Logs, r.LogsSource = m, SourceEnv
		} else {
			warn(EnvLogs, raw, "is not off, errors, trace or all")
		}
	}

	level, levelFrom := 0, ""
	if a.LogLevel != "" {
		n, ok := ParseLevel(a.LogLevel)
		if !ok {
			return Resolved{}, fmt.Errorf("superbased: LogLevel must be TRACE, DEBUG, INFO, WARN, ERROR or FATAL, got %q", a.LogLevel)
		}
		level, levelFrom = n, "LogLevel"
	} else if raw, ok := get(EnvLogLevel); ok {
		if n, ok := ParseLevel(raw); ok {
			level, levelFrom = n, EnvLogLevel
		} else {
			warn(EnvLogLevel, raw, "is not TRACE, DEBUG, INFO, WARN, ERROR or FATAL")
		}
	}
	if r.Logs != LogsOff {
		r.LogFloor = DefaultFloor(r.Logs)
		switch {
		case level == 0:
		case r.Logs == LogsErrors && level < SeverityError:
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s is below ERROR, which logs mode errors never sends; the level stays ERROR (use logs mode all to send lower levels)", levelFrom))
		default:
			r.LogFloor = level
		}
	}

	if a.LogRate != nil {
		if n := *a.LogRate; n < MinLogRate || n > MaxLogRate {
			return Resolved{}, fmt.Errorf("superbased: LogRate must be %d..%d records per minute, got %d", MinLogRate, MaxLogRate, n)
		}
		r.LogRate = *a.LogRate
	} else if raw, ok := get(EnvLogRate); ok {
		if n, ok := parseDigits(raw, MinLogRate, MaxLogRate); ok {
			r.LogRate = int(n)
		} else {
			warn(EnvLogRate, raw, fmt.Sprintf("is not a whole number in %d..%d", MinLogRate, MaxLogRate))
		}
	}
	r.LogBurst = 2 * r.LogRate

	if a.LogBodyMaxChars != nil {
		if n := *a.LogBodyMaxChars; n < MinBodyMaxChars || n > MaxBodyMaxChars {
			return Resolved{}, fmt.Errorf("superbased: LogBodyMaxChars must be %d..%d, got %d", MinBodyMaxChars, MaxBodyMaxChars, n)
		}
		r.LogBodyMaxChars = *a.LogBodyMaxChars
	} else if raw, ok := get(EnvLogBodyMaxChars); ok {
		if n, ok := parseDigits(raw, MinBodyMaxChars, MaxBodyMaxChars); ok {
			r.LogBodyMaxChars = int(n)
		} else {
			warn(EnvLogBodyMaxChars, raw, fmt.Sprintf("is not a whole number in %d..%d", MinBodyMaxChars, MaxBodyMaxChars))
		}
	}

	if a.LogAttributes != nil {
		r.LogAttributes = *a.LogAttributes
	} else if raw, ok := get(EnvLogAttributes); ok {
		r.LogAttributes = parseBool(raw)
	}

	if a.Metrics != "" {
		m := strings.ToLower(strings.TrimSpace(a.Metrics))
		if !validMetrics(m) {
			return Resolved{}, fmt.Errorf("superbased: Metrics must be off or runtime, got %q", a.Metrics)
		}
		r.Metrics, r.MetricsSource = m, SourceArgument
	} else if raw, ok := get(EnvMetrics); ok {
		if m := strings.ToLower(raw); validMetrics(m) {
			r.Metrics, r.MetricsSource = m, SourceEnv
		} else {
			warn(EnvMetrics, raw, "is not off or runtime (host metrics come from an OpenTelemetry Collector beside the app)")
		}
	}

	if a.MetricsInterval != 0 {
		ms := a.MetricsInterval.Milliseconds()
		if a.MetricsInterval < 0 || ms < MinMetricsIntervalMS || ms > MaxMetricsIntervalMS {
			return Resolved{}, fmt.Errorf("superbased: MetricsInterval must be 10s..10m, got %s", a.MetricsInterval)
		}
		r.MetricsIntervalMS = ms
	} else if raw, ok := get(EnvMetricsIntervalMS); ok {
		if n, ok := parseDigits(raw, MinMetricsIntervalMS, MaxMetricsIntervalMS); ok {
			r.MetricsIntervalMS = n
		} else {
			warn(EnvMetricsIntervalMS, raw, fmt.Sprintf("is not a whole number of milliseconds in %d..%d", MinMetricsIntervalMS, MaxMetricsIntervalMS))
		}
	}
	return r, nil
}
