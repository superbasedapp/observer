package secfinding

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// The second identity of a finding (lane A6): a hash of the code around the
// flagged lines. It is a FALLBACK, never a key: the lifecycle key
// (LocalKey) is untouched and no existing row is re-keyed. At import time a
// finding whose key no row holds is matched to one existing row of the same
// project, rule and file with the same context, so a flaw that came back
// with code inserted above it reopens the row it was closed on instead of
// opening a duplicate (store.ReuseSecFindingKeys).
const (
	// domainContext keeps the context key apart from every other digest.
	domainContext = "sbo-secfinding-context-v1"
	// ContextRadius is how many lines of text (blank lines are not counted)
	// either side of the flagged lines the context holds.
	ContextRadius = 2
	// ContextMaxSpan caps how many flagged lines the window grows over (a
	// finding that spans a whole function keys on its first lines).
	ContextMaxSpan = 8
	// ContextMinCentre is the least normalized text, in characters, the
	// flagged lines themselves must hold: a bare brace or a one-word line is
	// too common to say anything about where a finding is.
	ContextMinCentre = 12
	// ContextMinTotal is the least normalized text the whole window must hold.
	ContextMinTotal = 40
	// contextKeyBytes is how many digest bytes the key keeps (32 hex).
	contextKeyBytes = 16
)

// ContextKey is the context key of a finding at lines start..end (1-based,
// inclusive) of a file whose lines are given: a digest of the flagged lines
// and ContextRadius lines of text either side, each normalized (NormalizeMatch) and
// blank ones dropped, so reindenting, rewrapping a blank line or moving the
// block elsewhere in the file keeps the key. It is "" when the file cannot
// say where the finding is: no such line, flagged lines with less than
// ContextMinCentre characters of text, or a window with less than
// ContextMinTotal. "" means the finding has no second identity, never that
// the key is empty-valued.
func ContextKey(lines []string, start, end int) string {
	if start < 1 || start > len(lines) {
		return ""
	}
	if end < start {
		end = start
	}
	if end > len(lines) {
		end = len(lines)
	}
	if end-start >= ContextMaxSpan {
		end = start + ContextMaxSpan - 1
	}
	var centre int
	for i := start; i <= end; i++ {
		centre += utf8.RuneCountInString(NormalizeMatch(lines[i-1]))
	}
	if centre < ContextMinCentre {
		return ""
	}
	// ContextRadius counts lines that hold text, so a blank line added or
	// removed next to the flagged lines does not move the window.
	lo, hi := start, end
	for n := 0; lo > 1 && n < ContextRadius; {
		lo--
		if NormalizeMatch(lines[lo-1]) != "" {
			n++
		}
	}
	for n := 0; hi < len(lines) && n < ContextRadius; {
		hi++
		if NormalizeMatch(lines[hi-1]) != "" {
			n++
		}
	}
	var b strings.Builder
	total := 0
	for i := lo; i <= hi; i++ {
		n := NormalizeMatch(lines[i-1])
		if n == "" {
			continue
		}
		total += utf8.RuneCountInString(n)
		b.WriteString(n)
		b.WriteByte('\n')
	}
	if total < ContextMinTotal {
		return ""
	}
	sum := sha256.Sum256([]byte(domainContext + "\x00" + b.String()))
	return hex.EncodeToString(sum[:contextKeyBytes])
}
