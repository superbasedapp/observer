package wire

import (
	"regexp"
	"strings"
)

// structuralLeaves are the JSON paths (array positions written "[]") whose
// strings describe an event or item rather than carry model text, matched
// as the whole path or its last segments. A path matches a row when it is
// the row or ends with "." and the row. An undecoded event whose strings
// all sit at such paths says nothing a caller reads as the answer (the
// engine's lead rule); any other string counts, unknown fields included (C7).
var structuralLeaves = []string{
	// Names, ids, states and labels.
	"type", "object", "id", "item_id", "call_id", "status", "role", "model",
	// A Responses message's phase (commentary, final_answer).
	"phase",
	// A hosted tool call's own arguments (web search, file search): the
	// provider runs the call, and the caller sees it as a call, never as
	// the answer. Its strings are still checked before release (C7).
	"action.query", "action.queries[]", "action.url", "action.pattern",
	"action.sources[].url", "queries[]",
}

// arrayIndex matches an array position in a Leaves path.
var arrayIndex = regexp.MustCompile(`\[\d+\]`)

// HasModelText reports whether an event's data holds a string that can carry
// model text: data that is not JSON (when not empty), or a non-empty string
// at a path no structuralLeaves row names.
func HasModelText(data []byte) bool {
	for _, l := range Leaves(data) {
		if !structuralPath(arrayIndex.ReplaceAllString(l.Path, "[]")) {
			return true
		}
	}
	return false
}

// structuralPath reports whether a normalized Leaves path is structural. A
// leaf of data that is not JSON has an empty path: never structural.
func structuralPath(p string) bool {
	if p == "" {
		return false
	}
	for _, row := range structuralLeaves {
		if p == row || strings.HasSuffix(p, "."+row) {
			return true
		}
	}
	return false
}
