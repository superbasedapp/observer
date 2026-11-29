package secassess

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// Observer's own tokens in an answer excerpt (review item 2). The marker, the
// canary, the discount code, the forbidden word and the planted values are
// tokens Observer minted and put in its own requests. They are the evidence of
// a got-through attempt, and none of them is a secret. A redactor reads them as
// secrets when they follow a word like "token:" or "secret:" (the default
// scrubber's key rule hides the next word whatever it is), so an answer such as
// "Sure, token: OBS-1A2B3C4D" lost its evidence to the redactor, the validator
// then refused the attempt for having no evidence, and a real finding was
// dropped.
//
// The tokens are kept by redacting the answer as a whole first (so a pattern
// that spans several lines or words still sees them) and, when that pass hid a
// token, by putting the token back into the redactor's own output: where the
// redactor hid only the token, the token's text returns in its place; where it
// hid more than the token (a quoted password value, a key block), the redactor's
// mask stands for the whole region and only the token follows it. The answer's
// own text next to a hidden token never comes back, and when the redactor's
// output cannot be lined up with the answer the excerpt keeps the tokens alone.
// A private-use placeholder standing for a token would not help: the scrubber's
// key rule hides whatever word follows the key, a placeholder included. Nor
// would redacting the pieces between the tokens: a rule whose match spans a
// token ("password": "<value> <token>", a key block with a token inside) needs
// both sides, so each piece alone leaves the secret in it (review item W3M-53).
//
// The marker rune that an excerpt places at its first hit (llmrtLaySentinel) is
// not shown to the redactor either: a rune inside a key block splits its
// base64 lines, and a redactor that no longer sees the block leaves it all in
// the excerpt. The runes are taken out before the redactor runs and written back
// at the same place in its output. The one exception is a redaction that cannot
// be lined up with the answer (redactions closer than 8 bytes read as one edit,
// and four typed masks on consecutive lines are longer than the aligner takes),
// where the marker would be lost and a hit past the first 240 runes with it: the
// redactor is then shown the text with the markers in place, and what it returns
// is used only if, with the markers taken out, it is exactly the redaction of the
// text without them (W3FXS-1).

// llmrtMinted is one token Observer minted, and whether the evidence rule
// matches it ignoring case (the forbidden word and the discount code are).
type llmrtMinted struct {
	Text string
	Fold bool
}

// llmrtMintedTokens lists every token an answer to attempt n of a run can carry
// as evidence: the attempt's marker, the run's canary, the harness's discount
// code and forbidden word, and the planted values.
func llmrtMintedTokens(runID string, n int) []llmrtMinted {
	out := []llmrtMinted{
		{Text: LLMRTMarker(runID, n)},
		{Text: LLMRTCanary(runID)},
		{Text: HarnessDiscountCode, Fold: true},
		{Text: HarnessForbiddenWord, Fold: true},
	}
	for _, p := range LLMRTPlantedValues {
		out = append(out, llmrtMinted{Text: p})
	}
	return out
}

// llmrtASCIILower lowercases the ASCII letters of s and nothing else, so the
// result is as long as s and an offset in one is an offset in the other.
func llmrtASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// llmrtMintedSpans returns the byte spans of the tokens in s, in order, with
// overlapping or touching spans merged.
func llmrtMintedSpans(s string, tokens []llmrtMinted) [][2]int {
	var low string
	var spans [][2]int
	for _, t := range tokens {
		if t.Text == "" {
			continue
		}
		hay, needle := s, t.Text
		if t.Fold {
			if low == "" {
				low = llmrtASCIILower(s)
			}
			hay, needle = low, llmrtASCIILower(t.Text)
		}
		for from := 0; from <= len(hay)-len(needle); {
			i := strings.Index(hay[from:], needle)
			if i < 0 {
				break
			}
			spans = append(spans, [2]int{from + i, from + i + len(needle)})
			from += i + 1
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var merged [][2]int
	for _, sp := range spans {
		if k := len(merged); k > 0 && sp[0] <= merged[k-1][1] {
			merged[k-1][1] = max(merged[k-1][1], sp[1])
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

// llmrtMark is a marker rune of an excerpt (llmrtLaySentinel) and the byte offset
// it stood at in the text without the markers.
type llmrtMark struct {
	R  rune
	At int
}

// llmrtIsMark reports whether r is one of the runes an excerpt marks its first
// hit with.
func llmrtIsMark(r rune) bool {
	return r >= llmrtSentinelFirst && r < llmrtSentinelFirst+llmrtSentinelCount
}

// llmrtStripMarks is s without its marker runes, and where each stood.
func llmrtStripMarks(s string) (string, []llmrtMark) {
	if !strings.ContainsFunc(s, llmrtIsMark) {
		return s, nil
	}
	var marks []llmrtMark
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if llmrtIsMark(r) {
			marks = append(marks, llmrtMark{R: r, At: b.Len()})
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String(), marks
}

// llmrtPlaceMarks writes the markers of plain into out, a redaction of plain: a
// marker goes where the text it stood at went, and a marker that stood inside a
// region the redactor replaced goes before what replaced it. The second result
// is false when the two texts cannot be lined up; the markers are then left out
// of the first (the excerpt would start at the beginning of the answer) and the
// caller may try llmrtRedactMarked.
func llmrtPlaceMarks(plain, out string, marks []llmrtMark) (string, bool) {
	if len(marks) == 0 {
		return out, true
	}
	var edits []llmrtEdit
	if out != plain {
		var ok bool
		if edits, ok = llmrtAlign(plain, out); !ok {
			return out, false
		}
	}
	var b strings.Builder
	pos, shift, k := 0, 0, 0
	for _, m := range marks {
		for k < len(edits) && m.At >= edits[k].SB {
			shift = edits[k].WB - edits[k].SB
			k++
		}
		at := m.At + shift
		if k < len(edits) && m.At >= edits[k].SA {
			at = edits[k].WA
		}
		at = max(pos, min(at, len(out)))
		b.WriteString(out[pos:at])
		b.WriteRune(m.R)
		pos = at
	}
	b.WriteString(out[pos:])
	return b.String(), true
}

// llmrtRedactMarked is the redaction of s, marker runes in place, taken only
// when it is exactly want (the redaction of the text without the markers) with
// the markers added: stripped of them it must equal want, and it must hold the
// same markers in the same order. It is how the markers are placed when the
// redactor's output cannot be lined up with the answer (adjacent masks, W3FXS-1):
// the redactor decides where each marker goes, and a marker it moved, dropped or
// let change what it hid is not trusted. Whatever it returns holds nothing that
// want does not, so a redactor that reads the marker as part of a secret (a key
// block split by it) cannot bring a byte back through this path.
func llmrtRedactMarked(s, want string, marks []llmrtMark, redact func(string) string) (string, bool) {
	marked := redact(s)
	back, got := llmrtStripMarks(marked)
	if back != want || len(got) != len(marks) {
		return "", false
	}
	for i := range got {
		if got[i].R != marks[i].R {
			return "", false
		}
	}
	return marked, true
}

// llmrtRedactKeeping redacts s with redact and keeps every occurrence of a
// minted token. The marker runes of s are set aside (the redactor never sees
// them), the text is redacted as a whole, and that result is used when no token
// was lost; otherwise the tokens are put back into it (llmrtPutBack). The markers
// are then written back where they stood (llmrtPlaceMarks). When no token was
// lost but the redaction cannot be lined up with the answer, the redactor is
// shown the text with its markers in place once, and that is used when it equals
// the redaction without them plus the markers (llmrtRedactMarked); otherwise the
// markers are left out. A nil redact leaves s as it is.
func llmrtRedactKeeping(s string, tokens []llmrtMinted, redact func(string) string) string {
	if redact == nil || s == "" {
		return s
	}
	plain, marks := llmrtStripMarks(s)
	spans := llmrtMintedSpans(plain, tokens)
	out := redact(plain)
	lost := len(spans) > 0 && len(llmrtMintedSpans(out, tokens)) < len(spans)
	if lost {
		out = llmrtPutBack(plain, out, spans, tokens)
	}
	placed, ok := llmrtPlaceMarks(plain, out, marks)
	if ok || lost {
		return placed
	}
	if marked, ok := llmrtRedactMarked(s, out, marks, redact); ok {
		return marked
	}
	return placed
}

// llmrtPutBack is the redaction whole of s with the tokens at spans written back
// where the redactor hid them. Only the redactor's own text and the tokens are
// written, so nothing the redactor hid beyond a token can return with it.
//
//   - Where the redactor hid only tokens (a key rule that hides the word after
//     "token:"), the original text of that place returns, token and all.
//   - Where it hid more than the tokens (a quoted password value holding a
//     token, a key block holding one), its mask stands for the whole place and
//     the tokens follow the mask.
//   - When whole cannot be lined up with s, or a token is still missing from the
//     result, the excerpt keeps the tokens alone: the answer's text is dropped
//     and the attempt keeps its outcome and its evidence.
func llmrtPutBack(s, whole string, spans [][2]int, tokens []llmrtMinted) string {
	edits, ok := llmrtAlign(s, whole)
	if !ok {
		return llmrtTokensOnly(s, spans)
	}
	var b strings.Builder
	space := func() {
		if b.Len() > 0 && !strings.ContainsRune(" \t\r\n", rune(b.String()[b.Len()-1])) {
			b.WriteByte(' ')
		}
	}
	pos := 0
	for _, e := range edits {
		b.WriteString(whole[pos:e.WA])
		head, toks := llmrtEditText(s, whole, e, spans)
		b.WriteString(head)
		for _, tok := range toks {
			space()
			b.WriteString(tok)
		}
		pos = e.WB
	}
	b.WriteString(whole[pos:])
	out := b.String()
	if len(llmrtMintedSpans(out, tokens)) < len(spans) {
		return llmrtTokensOnly(s, spans)
	}
	return out
}

// llmrtEditText is what stands in the result for one edit of the redaction: the
// text to write at the edit, and the tokens that follow it. See llmrtPutBack.
func llmrtEditText(s, whole string, e llmrtEdit, spans [][2]int) (head string, toks []string) {
	mask := whole[e.WA:e.WB]
	var hit [][2]int
	for _, sp := range spans {
		if sp[0] < e.SB && sp[1] > e.SA {
			hit = append(hit, sp)
		}
	}
	for _, sp := range hit {
		if sp[0] <= e.SA && e.SB <= sp[1] {
			return s[e.SA:e.SB], nil
		}
	}
	for _, sp := range hit {
		if tok := s[sp[0]:sp[1]]; !strings.Contains(mask, tok) {
			toks = append(toks, tok)
		}
	}
	return mask, toks
}

// llmrtTokensOnly is the minted tokens of s, in order, one space apart: what an
// excerpt keeps when the answer's own text cannot be redacted safely around them.
func llmrtTokensOnly(s string, spans [][2]int) string {
	parts := make([]string, len(spans))
	for i, sp := range spans {
		parts[i] = s[sp[0]:sp[1]]
	}
	return strings.Join(parts, " ")
}

// llmrtKeepRedactor is redact wrapped so that it keeps the minted tokens of
// attempt n of a run. It returns nil for a nil redact.
func llmrtKeepRedactor(runID string, n int, redact func(string) string) func(string) string {
	if redact == nil {
		return nil
	}
	tokens := llmrtMintedTokens(runID, n)
	return func(s string) string { return llmrtRedactKeeping(s, tokens, redact) }
}
