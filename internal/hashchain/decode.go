package hashchain

import (
	"errors"
	"strconv"
	"strings"
)

// Field is one "name=len:value" field of an encoding.
type Field struct{ Name, Value string }

// ErrBadEncoding refuses bytes that are not an Encoder encoding.
var ErrBadEncoding = errors.New("hashchain: not a canonical encoding")

// Decode splits an Encoder encoding into its domain and fields, in order
// (lane W2-AUDIT2: an offline verifier reads the fields a receipt claims
// from the row's own canonical bytes).
func Decode(b []byte) (domain string, fields []Field, err error) {
	s := string(b)
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		return "", nil, ErrBadEncoding
	}
	domain, s = s[:nl], s[nl+1:]
	for s != "" {
		eq := strings.IndexByte(s, '=')
		colon := strings.IndexByte(s, ':')
		if eq <= 0 || colon < eq {
			return "", nil, ErrBadEncoding
		}
		n, err := strconv.Atoi(s[eq+1 : colon])
		if err != nil || n < 0 {
			return "", nil, ErrBadEncoding
		}
		end := colon + 1 + n
		if end >= len(s) || s[end] != '\n' {
			return "", nil, ErrBadEncoding
		}
		fields = append(fields, Field{Name: s[:eq], Value: s[colon+1 : end]})
		s = s[end+1:]
	}
	return domain, fields, nil
}

// Lookup returns the value of the first field named name.
func Lookup(fields []Field, name string) (string, bool) {
	for _, f := range fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}
