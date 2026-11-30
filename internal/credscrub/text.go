package credscrub

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// RedactText replaces, in free text (a chat message), each credential it
// finds by marker and keeps the rest of the text, returning the text and how
// many it replaced. Text with none is returned unchanged with 0.
//
// Free text is not a tool argument: an id of a key's shape is an ordinary
// thing to write in a question ("explain trace 4bf9...", "a key for user
// 0a1b..."). So the rules here are the unambiguous half of Find's table
// applied everywhere, and the ambiguous half only where the text says it is
// a credential:
//
//   - a URL with a credential in its userinfo or query, found inside a word
//     (in backticks, brackets, "see:https://..."), the URL alone replaced;
//   - an assignment to a credential name ("password: x", "api_key=x"), the
//     value replaced (a value shorter than minAssignedValue is left);
//   - a prefixed provider key, an AWS access key id, a JSON web token, the
//     value after "Bearer": always;
//   - a prefixless key of an ambiguous shape (32 hex characters, a
//     40-character AWS secret): only right after a credential cue (a
//     credential name, "key", "secret", "password", an AWS access key id),
//     at most one word between ("key 0a1b...", "my secret is 0a1b...").
//     In Trace mode never.
//
// A text that is itself a JSON document is scrubbed value by value in place
// (redactJSONText): every value under a credential name and every string
// value the unambiguous rules report becomes the JSON string marker, and every
// other byte of the document (key order, number spelling, escapes) is kept.
func RedactText(s string, mode Mode, marker string) (string, int) {
	if out, n, ok := redactJSONText(s, marker); ok {
		return out, n
	}
	spans := textSpans(s, mode)
	if len(spans) == 0 {
		return s, 0
	}
	return replaceSpans(s, spans, marker), len(spans)
}

// span is a byte range [start, end) of s.
type span struct{ start, end int }

// ---------------------------------------------------------------------------
// Free text.
// ---------------------------------------------------------------------------

// urlStart finds a URL's scheme anywhere in a word: a letter, then letters,
// digits and + . - then "://".
var urlStart = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://`)

// urlStop are the characters a URL in prose is wrapped in or followed by: a
// URL ends at the first of them (or at whitespace).
const urlStop = "\"'`<>()[]{}"

// urlTrail are trailing punctuation a URL in a sentence is followed by.
const urlTrail = ",;."

// assignRE is "<name> : value" or "<name> = value", the name one word.
var assignRE = regexp.MustCompile("([A-Za-z][A-Za-z0-9_\\-]*)\\s*[:=]\\s*[\"']?([^\\s\"'`,;]+)")

// assignSchemes are values that only name the scheme; the credential is the
// next word ("Authorization: Bearer x", "Authorization: Basic x").
var assignSchemes = map[string]bool{"bearer": true, "basic": true}

// minAssignedValue is the shortest assigned value taken for a credential, so
// "password: (see below)" or "token: 5" in prose are left alone.
const minAssignedValue = 6

// textSpans are the byte ranges of free text s that hold a credential,
// merged where they overlap.
func textSpans(s string, mode Mode) []span {
	var out []span
	out = append(out, urlSpans(s)...)
	out = append(out, assignmentSpans(s)...)
	out = append(out, tokenSpans(s, mode)...)
	return mergeSpans(out)
}

// urlSpans are the URLs inside s whose userinfo or query carries a
// credential (checked in Trace mode, so an id-named query value of a key's
// shape stays an id).
func urlSpans(s string) []span {
	var out []span
	for _, loc := range urlStart.FindAllStringIndex(s, -1) {
		start, end := loc[0], loc[1]
		for end < len(s) && !unicode.IsSpace(rune(s[end])) && !strings.ContainsRune(urlStop, rune(s[end])) {
			end++
		}
		for end > loc[1] && strings.ContainsRune(urlTrail, rune(s[end-1])) {
			end--
		}
		if end <= loc[1] {
			continue
		}
		if _, ok := urlRule(s[start:end], Trace, 0); ok {
			out = append(out, span{start, end})
		}
	}
	return out
}

// assignmentSpans are the values assigned to a credential name.
func assignmentSpans(s string) []span {
	var out []span
	for _, m := range assignRE.FindAllStringSubmatchIndex(s, -1) {
		if !isCredentialName(s[m[2]:m[3]]) {
			continue
		}
		vs, ve := m[4], m[5]
		if assignSchemes[strings.ToLower(s[vs:ve])] {
			// The credential is the next word.
			vs = ve
			for vs < len(s) && unicode.IsSpace(rune(s[vs])) {
				vs++
			}
			ve = vs
			for ve < len(s) && !unicode.IsSpace(rune(s[ve])) && !strings.ContainsRune("\"',;`", rune(s[ve])) {
				ve++
			}
		}
		if ve-vs < minAssignedValue {
			continue
		}
		out = append(out, span{vs, ve})
	}
	return out
}

// cueWords are the words that make the next prefixless key-shaped token a
// credential, besides the credential names.
var cueWords = map[string]bool{"key": true, "secret": true, "pass": true, "pwd": true, "passphrase": true}

// isCue reports a credential cue: a credential name, a cue word, or an AWS
// access key id (its secret follows it).
func isCue(tok string) bool {
	t := strings.TrimRight(tok, ".")
	return isCredentialName(t) || cueWords[normName(t)] || isAWSKeyID(t)
}

// tokenSpans are the key-shaped tokens: the unambiguous shapes everywhere,
// the ambiguous ones only right after a cue, and only in Strict mode.
func tokenSpans(s string, mode Mode) []span {
	var out []span
	toks := wordSpans(s, func(r rune) bool { return !isTokenRune(r) })
	for i, t := range toks {
		tok := s[t.start:t.end]
		if i > 0 && strings.EqualFold(s[toks[i-1].start:toks[i-1].end], "bearer") && len(tok) >= 16 {
			out = append(out, t)
			continue
		}
		if _, ok := tokenRule(tok, false); ok {
			out = append(out, t)
			continue
		}
		if mode != Strict {
			continue
		}
		for back := 1; back <= 2 && i-back >= 0; back++ {
			if !isCue(s[toks[i-back].start:toks[i-back].end]) {
				continue
			}
			if _, ok := tokenRule(tok, true); ok {
				out = append(out, t)
			}
			break
		}
	}
	return out
}

// isTokenRune is the alphabet tokens splits on (a key's characters).
func isTokenRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '_' || r == '-' || r == '.' || r == '/' || r == '+' || r == '~':
		return true
	}
	return false
}

// wordSpans are the byte ranges of the runs of s between separators.
func wordSpans(s string, sep func(rune) bool) []span {
	var out []span
	start := -1
	for i, r := range s {
		if sep(r) {
			if start >= 0 {
				out = append(out, span{start, i})
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, span{start, len(s)})
	}
	return out
}

// mergeSpans sorts spans and merges the overlapping ones.
func mergeSpans(in []span) []span {
	if len(in) < 2 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i].start < in[j].start })
	out := []span{in[0]}
	for _, sp := range in[1:] {
		last := &out[len(out)-1]
		if sp.start <= last.end {
			last.end = max(last.end, sp.end)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// replaceSpans replaces each span of s (sorted, disjoint) by marker.
func replaceSpans(s string, spans []span, marker string) string {
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	prev := 0
	for _, sp := range spans {
		b.WriteString(s[prev:sp.start])
		b.WriteString(marker)
		prev = sp.end
	}
	b.WriteString(s[prev:])
	return b.String()
}

// ---------------------------------------------------------------------------
// A JSON document.
// ---------------------------------------------------------------------------

// unambiguousString reports a string value holding a credential by the
// unambiguous rules only (a prefixed key, an AWS key id, a token, a bearer
// value, a URL credential, a credential-named field of a JSON string): the
// prefixless 32-hex and 40-character shapes count in a document only under a
// credential name, as in free text. stringRule skips those shapes for an
// id-like field in Trace mode, which is what the field name "id" asks for.
func unambiguousString(v string) bool {
	_, ok := stringRule(v, "id", Trace, 0)
	return ok
}

// jsonFrame is one open object or array while walking a document's tokens.
type jsonFrame struct {
	obj       bool
	expectKey bool
	key       string
}

// redactJSONText is RedactText for a text that is a JSON document (ok false
// when it is not one). It walks the document's tokens and replaces, in the
// original bytes, every value under a credential name (an object or array
// value whole) and every string value unambiguousString reports, each by
// the JSON string marker. Nothing else is re-encoded.
func redactJSONText(s, marker string) (string, int, bool) {
	t := strings.TrimSpace(s)
	if !(strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) || !json.Valid([]byte(t)) {
		return "", 0, false
	}
	quoted, err := json.Marshal(marker)
	if err != nil {
		return "", 0, false
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	w := jsonWalk{s: s, skipFrom: -1}
	var prev int64
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", 0, false
		}
		start, end := w.tokenStart(prev), int(dec.InputOffset())
		prev = dec.InputOffset()
		w.token(tok, start, end)
	}
	if len(w.spans) == 0 {
		return s, 0, true
	}
	return replaceSpans(s, mergeSpans(w.spans), string(quoted)), len(w.spans), true
}

// jsonWalk is redactJSONText's state while it walks a document's tokens.
type jsonWalk struct {
	s     string
	stack []jsonFrame
	spans []span
	// skipFrom and skipDepth: a container under a credential name, replaced
	// whole once it closes (skipFrom -1 when none).
	skipFrom  int
	skipDepth int
}

// tokenStart is where the token read after offset from begins: past the
// whitespace and the , : delimiters the decoder consumes silently.
func (w *jsonWalk) tokenStart(from int64) int {
	i := int(from)
	for i < len(w.s) && strings.IndexByte(" \t\r\n,:", w.s[i]) >= 0 {
		i++
	}
	return i
}

// top is the open container, or nil at the top level.
func (w *jsonWalk) top() *jsonFrame {
	if n := len(w.stack); n > 0 {
		return &w.stack[n-1]
	}
	return nil
}

// consumed marks the open object's value read, so its next string is a key.
func (w *jsonWalk) consumed() {
	if f := w.top(); f != nil && f.obj {
		f.expectKey = true
	}
}

// token takes one token spanning [start, end).
func (w *jsonWalk) token(tok json.Token, start, end int) {
	if w.skipFrom >= 0 {
		w.skipping(tok, end)
		return
	}
	top := w.top()
	if top != nil && top.obj && top.expectKey {
		if k, ok := tok.(string); ok {
			top.key, top.expectKey = k, false
			return
		}
	}
	field := ""
	if top != nil {
		field = top.key
	}
	underName := top != nil && top.obj && isCredentialName(field)
	switch v := tok.(type) {
	case json.Delim:
		if v == '{' || v == '[' {
			w.stack = append(w.stack, jsonFrame{obj: v == '{', expectKey: v == '{', key: field})
			if underName {
				w.skipFrom, w.skipDepth = start, 1
			}
			return
		}
		w.stack = w.stack[:len(w.stack)-1]
	case string:
		if (underName && strings.TrimSpace(v) != "") || unambiguousString(v) {
			w.spans = append(w.spans, span{start, end})
		}
	case nil:
	default: // json.Number, bool
		if underName {
			w.spans = append(w.spans, span{start, end})
		}
	}
	w.consumed()
}

// skipping takes a token inside a container under a credential name, and
// records the container's span once it closes.
func (w *jsonWalk) skipping(tok json.Token, end int) {
	if d, ok := tok.(json.Delim); ok {
		if d == '{' || d == '[' {
			w.skipDepth++
		} else {
			w.skipDepth--
		}
	}
	if w.skipDepth > 0 {
		return
	}
	w.spans = append(w.spans, span{w.skipFrom, end})
	w.skipFrom = -1
	w.stack = w.stack[:len(w.stack)-1]
	w.consumed()
}
