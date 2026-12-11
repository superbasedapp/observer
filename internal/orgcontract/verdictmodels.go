package orgcontract

import (
	"encoding/json"
	"strings"
)

// MaxVerdictModels bounds the model names one admission verdict records.
const MaxVerdictModels = 16

// MaxVerdictModelRunes bounds one recorded model name.
const MaxVerdictModelRunes = 128

// VerdictModels is the bounded form of the model names an admission verdict
// records (ObsAdmissionRow.Models, obs_admission_events.models): each name
// trimmed, control characters dropped, at most MaxVerdictModelRunes runes;
// empty names dropped; duplicates dropped keeping the first; at most
// MaxVerdictModels names, in the order given (the request's model first).
// Never nil, so a verdict whose request named no model records []. A model
// name is the app's own claim, so it is bounded before it is stored; it is
// a name, never content. Pure; the publishers (sdkapi, appadmit) and ingest
// all call it, so the stored form has one owner.
func VerdictModels(names ...string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, n := range names {
		n = boundModelName(n)
		if n == "" || seen[n] {
			continue
		}
		if len(out) == MaxVerdictModels {
			break
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// boundModelName trims n, drops control characters and keeps at most
// MaxVerdictModelRunes runes.
func boundModelName(n string) string {
	n = strings.TrimSpace(n)
	if n == "" {
		return ""
	}
	out := make([]rune, 0, len(n))
	for _, r := range n {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		if len(out) == MaxVerdictModelRunes {
			break
		}
		out = append(out, r)
	}
	return strings.TrimSpace(string(out))
}

// EncodeVerdictModels is the stored and chained form of a verdict's
// recorded model names: a JSON array of VerdictModels(models...) ("[]" for
// none). JSON, not a comma join, because a model name may hold a comma.
func EncodeVerdictModels(models []string) string {
	b, err := json.Marshal(VerdictModels(models...))
	if err != nil {
		// A []string always marshals; keep the zero form if it ever does not.
		return "[]"
	}
	return string(b)
}

// DecodeVerdictModels reads a stored models column back: the names in
// their bounded form, never nil ([] for an empty array, an unreadable value
// or a row that recorded none).
func DecodeVerdictModels(s string) []string {
	var names []string
	if err := json.Unmarshal([]byte(s), &names); err != nil {
		return []string{}
	}
	return VerdictModels(names...)
}
