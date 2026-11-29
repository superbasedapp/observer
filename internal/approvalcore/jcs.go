package approvalcore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CanonicalJSON renders raw as RFC 8785 (JSON Canonicalization Scheme)
// bytes: object members sorted by their UTF-16 code units, no insignificant
// whitespace, the minimal string escaping JCS prescribes and numbers in the
// ECMAScript Number.prototype.toString form. It is a port of
// internal/mcpgw/pdp's CanonicalJSON (the rule is reused, not the package:
// pdp belongs to the org.agentaccess component), and the encoding Digest
// hashes, so a call whose arguments differ only in member order or
// whitespace binds to the SAME approval and any other difference binds to a
// different one.
//
// Duplicate member names and non-finite numbers are refused (JCS rejects
// both); an empty input canonicalises to "null".
func CanonicalJSON(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("null"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	if err := jcsValue(dec, &buf); err != nil {
		return nil, fmt.Errorf("approvalcore.CanonicalJSON: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("approvalcore.CanonicalJSON: trailing data")
	}
	return buf.Bytes(), nil
}

func jcsValue(dec *json.Decoder, buf *bytes.Buffer) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return jcsObject(dec, buf)
		case '[':
			return jcsArray(dec, buf)
		}
		return fmt.Errorf("unexpected delimiter %q", t)
	case string:
		jcsString(buf, t)
	case json.Number:
		s, err := jcsNumber(t)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	default:
		return fmt.Errorf("unexpected token %T", tok)
	}
	return nil
}

func jcsObject(dec *json.Decoder, buf *bytes.Buffer) error {
	type member struct {
		key string
		val []byte
	}
	var members []member
	seen := memberSet{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kt.(string)
		if !ok {
			return fmt.Errorf("object key is not a string")
		}
		if !seen.add(key) {
			return fmt.Errorf("duplicate member %q", key)
		}
		var vb bytes.Buffer
		if err := jcsValue(dec, &vb); err != nil {
			return err
		}
		members = append(members, member{key, vb.Bytes()})
	}
	if _, err := dec.Token(); err != nil { // '}'
		return err
	}
	sort.Slice(members, func(i, j int) bool { return utf16Less(members[i].key, members[j].key) })
	buf.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			buf.WriteByte(',')
		}
		jcsString(buf, m.key)
		buf.WriteByte(':')
		buf.Write(m.val)
	}
	buf.WriteByte('}')
	return nil
}

// memberSet tracks one object's member names (exact, JCS: no case folding).
type memberSet struct {
	seen map[string]bool
}

// add records name and reports false when it repeats an earlier member.
func (s *memberSet) add(name string) bool {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if s.seen[name] {
		return false
	}
	s.seen[name] = true
	return true
}

func jcsArray(dec *json.Decoder, buf *bytes.Buffer) error {
	buf.WriteByte('[')
	first := true
	for dec.More() {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		if err := jcsValue(dec, buf); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // ']'
		return err
	}
	buf.WriteByte(']')
	return nil
}

// utf16Less orders two strings by their UTF-16 code units (RFC 8785 §3.2.3).
func utf16Less(a, b string) bool {
	ua, ub := utf16Units(a), utf16Units(b)
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func utf16Units(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		if r >= 0x10000 {
			r -= 0x10000
			out = append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
			continue
		}
		out = append(out, uint16(r))
	}
	return out
}

// jcsString writes s with the JCS escaping: '"' and '\\' escaped, the
// C0 controls as \b \t \n \f \r or \u00xx (lowercase hex), everything else
// literal UTF-8.
func jcsString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r < 0x20:
			fmt.Fprintf(buf, `\u%04x`, r)
		default:
			buf.WriteString(s[i : i+size])
		}
		i += size
	}
	buf.WriteByte('"')
}

// jcsNumber renders a JSON number the ECMAScript Number.prototype.toString
// way (RFC 8785 §3.2.2.3): the shortest round-tripping digits, integer form
// below 1e21, exponent form (e+NN / e-NN) at or above 1e21 or below 1e-6.
func jcsNumber(n json.Number) (string, error) {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return "", fmt.Errorf("number %q is not a finite IEEE-754 double", n)
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// Shortest digits + decimal exponent: "d.ddde±XX".
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, _ := strconv.Atoi(expStr)
	k := len(digits)
	point := exp + 1 // position of the decimal point relative to digits[0]
	var out string
	switch {
	case k <= point && point <= 21:
		out = digits + strings.Repeat("0", point-k)
	case 0 < point && point <= 21:
		out = digits[:point] + "." + digits[point:]
	case -6 < point && point <= 0:
		out = "0." + strings.Repeat("0", -point) + digits
	default:
		d := point - 1
		sign := "+"
		if d < 0 {
			sign = "-"
			d = -d
		}
		m := digits[:1]
		if k > 1 {
			m += "." + digits[1:]
		}
		out = m + "e" + sign + strconv.Itoa(d)
	}
	if neg {
		out = "-" + out
	}
	return out, nil
}
