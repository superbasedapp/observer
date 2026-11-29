package sandboxexec

import "sort"

// limitNames, usageNames and outcomes are the closed XL-1 vocabularies, in
// contract order (C3-3, C3-4).
var (
	limitNames = []string{LimitWallMS, LimitCPUMS, LimitMemoryBytes, LimitOutputBytes, LimitPids}
	usageNames = []string{UsageWallMS, UsageCPUMS, UsageMemoryPeakBytes, UsageOutputBytes, UsageEgressBytes, UsageStartupMS}
	outcomes   = []string{OutcomeOK, OutcomeError, OutcomeTimeout, OutcomeKilled, OutcomeRefused}
)

// LimitNames returns the C3-4 limit names, in contract order (a copy).
func LimitNames() []string { return append([]string(nil), limitNames...) }

// UsageNames returns the C3-4 usage names, in contract order (a copy).
func UsageNames() []string { return append([]string(nil), usageNames...) }

// Outcomes returns the five XL-1 outcomes, in contract order (a copy).
func Outcomes() []string { return append([]string(nil), outcomes...) }

// IsLimitName reports whether name is one of the C3-4 limit names.
func IsLimitName(name string) bool { return contains(limitNames, name) }

// IsUsageName reports whether name is one of the C3-4 usage names.
func IsUsageName(name string) bool { return contains(usageNames, name) }

// IsOutcome reports whether o is one of the five XL-1 outcomes.
func IsOutcome(o string) bool { return contains(outcomes, o) }

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// copyMap returns a copy of m (nil stays nil).
func copyMap(m map[string]int64) map[string]int64 {
	if m == nil {
		return nil
	}
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// onlyUsage returns the usage entries of m whose name is a C3-4 usage name
// and whose value is not negative: what a Recorder may be handed in used. A
// key absent stays absent (not measured, never 0).
func onlyUsage(m map[string]int64) map[string]int64 {
	out := map[string]int64{}
	for k, v := range m {
		if IsUsageName(k) && v >= 0 {
			out[k] = v
		}
	}
	return out
}

// sortedKeys returns the keys of m whose value is not empty, sorted.
func sortedKeys(m map[string]string) []string {
	var out []string
	for k, v := range m {
		if v != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
