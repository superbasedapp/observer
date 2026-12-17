package collect

import "strings"

// OpenTelemetry severity numbers of the level names.
const (
	SeverityTrace = 1
	SeverityDebug = 5
	SeverityInfo  = 9
	SeverityWarn  = 13
	SeverityError = 17
	SeverityFatal = 21
)

var levelNames = map[string]int{
	"TRACE": SeverityTrace, "DEBUG": SeverityDebug, "INFO": SeverityInfo,
	"WARN": SeverityWarn, "WARNING": SeverityWarn, "ERROR": SeverityError,
	"FATAL": SeverityFatal, "CRITICAL": SeverityFatal,
}

// ParseLevel reads a level name (any case; WARNING and CRITICAL are aliases
// of WARN and FATAL) as its severity number.
func ParseLevel(name string) (int, bool) {
	n, ok := levelNames[strings.ToUpper(strings.TrimSpace(name))]
	return n, ok
}

// LevelNames is a copy of the level-name table.
func LevelNames() map[string]int {
	out := make(map[string]int, len(levelNames))
	for k, v := range levelNames {
		out[k] = v
	}
	return out
}

// DefaultFloor is a log mode's lowest severity sent (0 for off).
func DefaultFloor(mode string) int {
	switch mode {
	case LogsErrors:
		return SeverityError
	case LogsTrace:
		return SeverityInfo
	case LogsAll:
		return SeverityWarn
	}
	return 0
}

// Span is what the record's context holds.
type Span int

// The span states a record can be written in.
const (
	SpanNone Span = iota
	SpanSampled
	SpanUnsampled
)

// Select reports whether a record of severity, written with span in its
// context, is sent in mode with floor (contract log_modes). Severity 0
// (unspecified) is read as INFO.
func Select(mode string, floor, severity int, span Span) bool {
	if severity == 0 {
		severity = SeverityInfo
	}
	errFloor := max(SeverityError, floor)
	switch mode {
	case LogsErrors:
		return severity >= errFloor
	case LogsTrace:
		return (span == SpanSampled && severity >= floor) || severity >= errFloor
	case LogsAll:
		return severity >= floor
	}
	return false
}
