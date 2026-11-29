package scrub

import "strings"

// phi_context.go holds the whole-word context match the PHI rules without a
// checksum (MRN, date of service) need. The shared hasContextWord is a
// substring test, which is right for a long phrase ("national provider")
// but wrong for a short abbreviation: "dos" sits inside "windows",
// "dosage" and "doses", and "mrn" inside "mRNA". A context token matches
// only where the bytes on either side of it are not ASCII letters, so
// "DOS:", "(MRN)" and "MRN12345678" match and "windows" does not.

// hasContextToken reports whether one of tokens appears as a whole word
// within radius bytes of [start, end) in lower (the ASCII-lowercased text).
// A token is a whole word when the byte before it and the byte after it
// (in lower, not only in the window) are not ASCII letters.
func hasContextToken(lower string, start, end, radius int, tokens []string) bool {
	lo := start - radius
	if lo < 0 {
		lo = 0
	}
	hi := end + radius
	if hi > len(lower) {
		hi = len(lower)
	}
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		from := lo
		for from+len(tok) <= hi {
			i := strings.Index(lower[from:hi], tok)
			if i < 0 {
				break
			}
			at := from + i
			if !isASCIILetterAt(lower, at-1) && !isASCIILetterAt(lower, at+len(tok)) {
				return true
			}
			from = at + 1
		}
	}
	return false
}

// isASCIILetterAt reports whether s[i] exists and is an ASCII letter.
func isASCIILetterAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// hasContext reports whether a context word (substring) or a context token
// (whole word) of r sits within phiContextRadius bytes of [start, end).
func (r *phiRule) hasContext(lower string, start, end int) bool {
	if len(r.contextWords) > 0 && hasContextWord(lower, start, end, phiContextRadius, r.contextWords) {
		return true
	}
	return len(r.contextTokens) > 0 && hasContextToken(lower, start, end, phiContextRadius, r.contextTokens)
}
