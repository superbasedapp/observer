package secassess

import (
	"strings"
	"unicode/utf8"
)

// Where a redactor changed a text. The shield (llmrt_shield.go) needs this for
// two jobs: when the redactor hid one of Observer's own tokens, say which part
// of the text it hid with the token, so the token can come back without the rest
// of that part coming back with it; and carry a position in the answer through
// the redaction. The redactor is a black box, so the places are found by
// comparing the text with its redaction.
//
// The comparison is a position finder and nothing more. The shield writes only
// the redactor's own output and Observer's own tokens, never a piece of the
// original text, so a wrong alignment can misplace a token or a position, or
// lose them (and the shield then falls back to the tokens alone); it cannot
// bring back a secret.

// llmrtEdit says that s[SA:SB] became w[WA:WB] when the text s was redacted into
// w. Outside the edits the two texts are the same.
type llmrtEdit struct{ SA, SB, WA, WB int }

const (
	// llmrtAlignAnchor is how many bytes must agree after a replacement for the
	// two texts to count as in step again.
	llmrtAlignAnchor = 8
	// llmrtAlignMaxMask is the longest replacement text an edit may have (the
	// longest typed marker the scrubber writes is 28 bytes); a redactor that
	// writes more than this is not aligned.
	llmrtAlignMaxMask = 96
	// llmrtAlignMaxRegion is the longest stretch of the answer one edit may
	// replace unless it runs to the end of the text (a 4096-bit private key is
	// about 3.3 KB); a longer one is not aligned. It bounds the search.
	llmrtAlignMaxRegion = 16 << 10
	// llmrtAlignMaxEdits bounds the edits of one text; more is not aligned.
	llmrtAlignMaxEdits = 128
)

// llmrtAlign lists the edits that turn s into its redaction w, in order. The
// second result is false when the texts cannot be lined up: a replacement is
// longer than llmrtAlignMaxMask or covers more than llmrtAlignMaxRegion of s,
// there are more than llmrtAlignMaxEdits, or no unchanged text follows a
// replacement.
func llmrtAlign(s, w string) ([]llmrtEdit, bool) {
	var edits []llmrtEdit
	i, j := 0, 0
	for {
		for i < len(s) && j < len(w) && s[i] == w[j] {
			i++
			j++
		}
		// An edit starts on a character boundary, never inside a character that
		// the two texts share the first bytes of.
		for i > 0 && j > 0 && i < len(s) && !utf8.RuneStart(s[i]) {
			i--
			j--
		}
		if i == len(s) && j == len(w) {
			return edits, true
		}
		if len(edits) == llmrtAlignMaxEdits {
			return nil, false
		}
		si, wj, ok := llmrtResync(s, w, i, j)
		if !ok {
			return nil, false
		}
		edits = append(edits, llmrtEdit{SA: i, SB: si, WA: j, WB: wj})
		i, j = si, wj
	}
}

// llmrtResync finds where s[i:] and w[j:], which differ at their first byte,
// agree again: the first place q in s after which the text of s is the text of
// w after a replacement w[j:e] of at most llmrtAlignMaxMask bytes, the text of s
// that follows being llmrtAlignAnchor bytes the same (all that is left, when
// that is fewer, and then it must end both texts) or nothing at all. The first
// place is the shortest stretch of s: an answer that already holds the mask
// text, as one that went through the redactor before does, is not read as a
// replacement that runs to that mask.
func llmrtResync(s, w string, i, j int) (q, e int, ok bool) {
	bestQ, bestE := -1, -1
	consider := func(cq, ce int) {
		if bestQ < 0 || cq < bestQ || cq == bestQ && ce < bestE {
			bestQ, bestE = cq, ce
		}
	}
	// Each end e the replacement could have, with what follows it in w.
	grams := map[string]int{}
	for b := 0; b <= llmrtAlignMaxMask && j+b <= len(w); b++ {
		e := j + b
		rest := len(w) - e
		switch {
		case rest == 0:
			// Nothing of w is left: the rest of s was replaced.
			consider(len(s), e)
		case !utf8.RuneStart(w[e]):
			// Inside a character: a replacement never ends here.
		case rest < llmrtAlignAnchor:
			// A short last piece must end both texts.
			if strings.HasSuffix(s[i:], w[e:]) {
				consider(len(s)-rest, e)
			}
		default:
			if gram := w[e : e+llmrtAlignAnchor]; grams[gram] == 0 {
				grams[gram] = e + 1
			}
		}
	}
	last := min(len(s)-llmrtAlignAnchor, i+llmrtAlignMaxRegion)
	for cq := i; cq <= last; cq++ {
		if bestQ >= 0 && cq >= bestQ {
			break
		}
		if ge := grams[s[cq:cq+llmrtAlignAnchor]]; ge != 0 && utf8.RuneStart(s[cq]) {
			consider(cq, ge-1)
			break
		}
	}
	if bestQ < 0 {
		return 0, 0, false
	}
	return bestQ, bestE, true
}
