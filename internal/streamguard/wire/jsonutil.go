package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// parseObject decodes a JSON object, keeping numbers exact.
func parseObject(data []byte) (map[string]any, bool) {
	if len(data) == 0 || data[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	// Trailing bytes after the object are not one JSON value.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return v, true
}

// carriesText reports whether a JSON value holds any non-empty string, at any
// depth. Only a string can carry content; a number, a boolean, null, or a
// container of those cannot.
func carriesText(v any) bool {
	switch t := v.(type) {
	case string:
		return t != ""
	case map[string]any:
		for _, x := range t {
			if carriesText(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if carriesText(x) {
				return true
			}
		}
	}
	return false
}

// keySet builds a set of known keys.
func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// unmodelled returns the first (sorted) key of obj that is not in known and
// whose value carries text, or "". A key the decoder does not model is
// undecoded content only when it could hold text.
func unmodelled(obj map[string]any, known map[string]bool) string {
	var bad []string
	for k, v := range obj {
		if known[k] {
			continue
		}
		if carriesText(v) {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return ""
	}
	sort.Strings(bad)
	return bad[0]
}

// str returns obj[key] as a string ("" when absent, null or not a string)
// and whether it was a string.
func str(obj map[string]any, key string) (string, bool) {
	s, ok := obj[key].(string)
	return s, ok
}

// num returns obj[key] as an int (0, false when absent or not an integer).
func num(obj map[string]any, key string) (int, bool) {
	n, ok := obj[key].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		return 0, false
	}
	return int(i), true
}

// object returns obj[key] as an object.
func object(obj map[string]any, key string) (map[string]any, bool) {
	o, ok := obj[key].(map[string]any)
	return o, ok
}

// array returns obj[key] as an array.
func array(obj map[string]any, key string) ([]any, bool) {
	a, ok := obj[key].([]any)
	return a, ok
}

// isNull reports whether obj[key] is absent or null.
func isNull(obj map[string]any, key string) bool {
	v, ok := obj[key]
	return !ok || v == nil
}

// path builds a JSON path.
func path(elems ...any) []any { return elems }

// Text returns the decoded text of a JSON document: every object key and
// every string value with its escapes resolved, each followed by a NUL (the
// same text aigateway.JSONText returns, which this package cannot import).
// For data that is not JSON it returns the data itself, so a guard always
// has something to check.
func Text(data []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	out := make([]byte, 0, len(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out
			}
			// Not (or no longer) JSON: keep the raw bytes after what decoded.
			return append(out, data[min(int(dec.InputOffset()), len(data)):]...)
		}
		if s, ok := tok.(string); ok {
			out = append(out, s...)
			out = append(out, 0)
		}
	}
}

// Patch sets the value at a JSON path inside an event's data.
type Patch struct {
	Path []any
	// Value is the new value: a string, or with Raw set, JSON text to embed.
	Value string
	Raw   bool
}

// Reencode rebuilds an event with the patches applied: its data is decoded,
// each path's value replaced, and the data encoded again. An SSE event is
// written as "event: <name>\n" (when it had a name), "data: <json>\n\n"; a
// JSON body is written as the JSON alone; a realtime event is written as the
// JSON and "\n".
func Reencode(ev Event, patches []Patch) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(trimBOM(ev.Data))))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("wire.Reencode: decode: %w", err)
	}
	for _, p := range patches {
		var val any = p.Value
		if p.Raw {
			vd := json.NewDecoder(bytes.NewReader([]byte(p.Value)))
			vd.UseNumber()
			var v any
			if err := vd.Decode(&v); err != nil {
				return nil, fmt.Errorf("wire.Reencode: raw value: %w", err)
			}
			val = v
		}
		var err error
		root, err = setPath(root, p.Path, val)
		if err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return nil, fmt.Errorf("wire.Reencode: encode: %w", err)
	}
	data := bytes.TrimRight(buf.Bytes(), "\n")
	if ev.JSONBody {
		return append([]byte(nil), data...), nil
	}
	if ev.Realtime {
		// One realtime event is one line: the JSON (compact, as the
		// encoder writes it, so it holds no raw newline) and "\n".
		return append(append([]byte(nil), data...), '\n'), nil
	}
	var out bytes.Buffer
	if ev.Name != "" {
		out.WriteString("event: ")
		out.WriteString(ev.Name)
		out.WriteByte('\n')
	}
	out.WriteString("data: ")
	out.Write(data)
	out.WriteString("\n\n")
	return out.Bytes(), nil
}

// setPath replaces the value at p inside v.
func setPath(v any, p []any, val any) (any, error) {
	if len(p) == 0 {
		return val, nil
	}
	switch k := p[0].(type) {
	case string:
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("wire.Reencode: path %v: not an object", p)
		}
		child, err := setPath(m[k], p[1:], val)
		if err != nil {
			return nil, err
		}
		m[k] = child
		return m, nil
	case int:
		a, ok := v.([]any)
		if !ok || k < 0 || k >= len(a) {
			return nil, fmt.Errorf("wire.Reencode: path %v: not an array index", p)
		}
		child, err := setPath(a[k], p[1:], val)
		if err != nil {
			return nil, err
		}
		a[k] = child
		return a, nil
	default:
		return nil, fmt.Errorf("wire.Reencode: path %v: bad element", p)
	}
}

// Leaf is one non-empty string value of a JSON document and the path it sits
// at: object keys joined by ".", array positions as "[i]".
type Leaf struct {
	Path, Value string
}

// Leaves returns the non-empty string values of a JSON document with their
// paths, keys visited in sorted order. Data that is not JSON is one leaf
// with an empty path holding the data. A guard keys the text of an
// undecoded event by these paths, so a marker an upstream splits across two
// undecoded events at one path is whole in that path's running text
// (review W1R-32).
func Leaves(data []byte) []Leaf {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(trimBOM(data))))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		if len(data) == 0 {
			return nil
		}
		return []Leaf{{Value: string(data)}}
	}
	var out []Leaf
	walkLeaves(root, "", &out)
	return out
}

// walkLeaves appends v's string leaves under prefix.
func walkLeaves(v any, prefix string, out *[]Leaf) {
	switch t := v.(type) {
	case string:
		if t != "" {
			*out = append(*out, Leaf{Path: prefix, Value: t})
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			walkLeaves(t[k], p, out)
		}
	case []any:
		for i, x := range t {
			walkLeaves(x, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	}
}
