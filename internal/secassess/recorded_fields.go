package secassess

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The names a live recording hides the value of. A recording keeps what the
// app under test was sent and answered, and a login form or a token call puts
// a person's secrets in a query string, a form body or a JSON body under a
// short name (pwd, sid, otp) that no general secret scanner can be sure of. So
// the names below hide their value wherever they appear as a field: matched
// without regard to case, after the name is URL-decoded (and, in a JSON body,
// its escapes read). One row of each table per rule, a test row each.
//
// Hiding more than a person would call a secret is the safe side here: a value
// that is hidden costs the reader a number (a "code" of 404 reads as hidden),
// a value that is kept can cost a password.

// recordedExactNames are field names that hide their value when the whole name
// is one of them. Short words like these are too common inside other names
// (a "pass" in "passenger", a "code" in "encoded") to match as a part.
var recordedExactNames = Enum{"pass", "pwd", "passwd", "sid", "otp", "code", "session"}

// recordedPrefixes are the starts of names that hide their value.
var recordedPrefixes = []string{"credential", "session"}

// recordedParts are text that hides the value of any name that holds it.
var recordedParts = []string{
	"password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
	"authorization", "sessionid", "sessid",
}

// RecordedFieldName reports whether a field of this name has its value hidden
// in a recording: one of the short names (pass, pwd, passwd, sid, otp, code,
// session), a name that starts with credential or session, or one that holds
// password, passwd, secret, token, an API key, authorization or a session id.
// A name written the way a form or a PHP array writes it (user[pwd], p%77d) is
// read first.
func RecordedFieldName(name string) bool {
	for _, n := range recordedNameForms(name) {
		if recordedNameHit(n) {
			return true
		}
	}
	return false
}

// recordedNameForms is the name as written and each part of a bracketed name,
// URL-decoded and in lower case.
func recordedNameForms(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if d, err := url.QueryUnescape(name); err == nil {
		name = d
	}
	name = strings.ToLower(name)
	forms := []string{name}
	if strings.ContainsAny(name, "[]") {
		forms = append(forms, strings.FieldsFunc(name, func(r rune) bool { return r == '[' || r == ']' })...)
	}
	return forms
}

func recordedNameHit(n string) bool {
	if n == "" {
		return false
	}
	if recordedExactNames.Has(n) {
		return true
	}
	for _, p := range recordedPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, p := range recordedParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// A name=value pair is read by hand in one pass (hidePairs), because the app
// under test chooses the text and a search that starts again for every nested
// pair grows with the square of its length. What counts as a pair: a left
// boundary (the start of the text, the start of a value, or one of
// pairBoundary), then a name of 1 to 64 characters of pairNameChar, then "=".
// A value runs to the next &, white space or double quote; a ; , ' # < or > does
// not end it, so a password that holds one is hidden whole (an apostrophe as in
// O'Brien stays raw under encodeURIComponent and curl -d). The cost is that text
// after a single-quoted or unquoted value with no space in between (a tag's >)
// goes with it, which is the safe side here.
const (
	pairBoundary    = "?&;,\t\n\f\r \"'({["
	pairNameMax     = 64
	pairValueEnders = "&\t\n\f\r \""
)

// pairNameChar reports whether c can be part of the name of a pair.
func pairNameChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("_.%+[]-", c) >= 0
}

// recordedKeyRe finds the start of a JSON field: the quoted name and its colon
// (the quotes backslash-escaped when the JSON sits inside a string). Group 1
// is the name as written.
var recordedKeyRe = regexp.MustCompile(`\\?"((?:[^"\\\s:]|\\u[0-9a-fA-F]{4}){1,128})\\?"\s*:\s*`)

// HiddenRecordedFields hides the value of every field whose name
// RecordedFieldName reports, in the three places an app is sent one: the query
// string of a target, a form body, and a JSON body (a string, a number, or a
// whole object or array; a string the text ends inside is hidden to the end,
// since where it stopped is lost). The name and the punctuation stay, so a
// reader still sees that the field was sent: name=[REDACTED], "name":"[REDACTED]".
// It is applied on top of the general redactor, to every text a recording
// keeps (targets, header values, body excerpts).
func HiddenRecordedFields(s string) string {
	if s == "" {
		return s
	}
	if strings.Contains(s, "=") {
		s = hidePairs(s)
	}
	if strings.Contains(s, ":") {
		s = hideJSONFields(s)
	}
	return s
}

// hidePairs hides the value of every name=value pair whose name
// RecordedFieldName reports, reading s once from left to right. A hidden name
// gets the marker for its value and reading goes on at the end of the value. A
// kept name can still hold a hidden one (next=/login?pwd=x, or href='/x?pwd=x'),
// so reading goes on right after its "=", where the start of its value counts as
// a left boundary. Neither goes back, so the work grows in step with the text.
func hidePairs(s string) string {
	var b strings.Builder
	written := 0 // s[:written] has been written to b
	pos := 0     // the end of the last pair read: a boundary must be at or after it
	valueAt := -1
	for n := 0; n < len(s); n++ {
		if n != 0 && n != valueAt && (n-1 < pos || strings.IndexByte(pairBoundary, s[n-1]) < 0) {
			continue
		}
		eq := n
		for eq < len(s) && eq-n <= pairNameMax && pairNameChar(s[eq]) {
			eq++
		}
		if eq == n || eq-n > pairNameMax || eq >= len(s) || s[eq] != '=' {
			continue
		}
		v := eq + 1
		if !RecordedFieldName(s[n:eq]) {
			pos, valueAt, n = v, v, v-1
			continue
		}
		end := v
		for end < len(s) && strings.IndexByte(pairValueEnders, s[end]) < 0 {
			end++
		}
		pos, n = end, end-1
		if end == v || s[v:end] == hiddenMarker {
			continue
		}
		b.WriteString(s[written:v])
		b.WriteString(hiddenMarker)
		written = end
	}
	if written == 0 {
		return s
	}
	b.WriteString(s[written:])
	return b.String()
}

// hideJSONFields hides the value after every JSON key that names a secret.
func hideJSONFields(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := recordedKeyRe.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		keyStart, keyEnd, valStart := pos+loc[2], pos+loc[3], pos+loc[1]
		b.WriteString(s[pos:valStart])
		pos = valStart
		if !RecordedFieldName(jsonKeyName(s[keyStart:keyEnd])) {
			continue
		}
		end, ok := jsonValueEnd(s, valStart)
		if !ok {
			continue
		}
		if s[valStart] == '\\' {
			// The value is a string inside a string: keep the escapes around it.
			b.WriteString(`\"` + hiddenMarker + `\"`)
		} else {
			b.WriteString(`"` + hiddenMarker + `"`)
		}
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// jsonKeyName reads the escapes of a JSON key as written (pwd is pwd).
func jsonKeyName(raw string) string {
	if !strings.Contains(raw, `\`) {
		return raw
	}
	if u, err := strconv.Unquote(`"` + raw + `"`); err == nil {
		return u
	}
	return raw
}

// jsonValueEnd returns where the JSON value that starts at i ends: a string
// (cut off at the end of the text if it has no end), a number, or a balanced
// object or array. ok is false for a value there is nothing to hide in (true,
// false, null, an empty value, text that is not a value).
func jsonValueEnd(s string, i int) (end int, ok bool) {
	if i >= len(s) {
		return 0, false
	}
	switch c := s[i]; {
	case c == '\\' && i+1 < len(s) && s[i+1] == '"':
		// A string inside a string: it ends at the next backslash-quote.
		if j := strings.Index(s[i+2:], `\"`); j >= 0 {
			return i + 2 + j + 2, true
		}
		return len(s), true
	case c == '"':
		return jsonStringEnd(s, i), true
	case c == '{' || c == '[':
		return jsonBalancedEnd(s, i), true
	case c == '-' || c >= '0' && c <= '9':
		j := i + 1
		for j < len(s) && strings.IndexByte("0123456789.eE+-", s[j]) >= 0 {
			j++
		}
		return j, true
	}
	return 0, false
}

// jsonStringEnd returns the index just past the string that opens at i, or the
// length of s when the text ends inside it.
func jsonStringEnd(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(s)
}

// jsonBalancedEnd returns the index just past the object or array that opens at
// i, or the length of s when it is not closed.
func jsonBalancedEnd(s string, i int) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '"':
			j = jsonStringEnd(s, j) - 1
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}
