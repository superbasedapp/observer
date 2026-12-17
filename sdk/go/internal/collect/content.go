package collect

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// The content rules' constants (contract content and stacktrace_cap).
const (
	Mark               = "…[truncated]"
	MaxExtraKeys       = 32
	MaxExtraKeyChars   = 128
	MaxExtraValueChars = 512
	StackMaxLines      = 300
	StackMaxChars      = 16384
	StackMarkerHead    = "…[truncated]\n"
	StackMarkerTail    = "\n…[truncated]"
)

// The attribute keys a log record may carry without log attributes on.
const (
	KeyExceptionType       = "exception.type"
	KeyExceptionMessage    = "exception.message"
	KeyExceptionStacktrace = "exception.stacktrace"
	KeyCodeFunction        = "code.function.name"
	KeyCodeFile            = "code.file.path"
	KeyCodeLine            = "code.line.number"
	// KeyBody is the key mask sees for the record's body.
	KeyBody = "log.body"
)

// AllowedAttributes are the keys a record carries on its own (contract
// log_record allowed_attributes, the older code spellings included): an
// extra with one of these keys never replaces the SDK's value.
var AllowedAttributes = []string{
	KeyExceptionType, KeyExceptionMessage, KeyExceptionStacktrace,
	KeyCodeFunction, KeyCodeFile, KeyCodeLine,
	"code.function", "code.filepath", "code.lineno", "code.namespace",
}

// SDKOwnedAttributes are the drop summary's counts.
var SDKOwnedAttributes = []string{
	"sbo.logs.dropped.rate_cap", "sbo.logs.dropped.duplicate",
	"sbo.logs.dropped.queue_full", "sbo.logs.dropped.paused",
}

func reservedKey(k string) bool {
	for _, a := range AllowedAttributes {
		if k == a {
			return true
		}
	}
	for _, a := range SDKOwnedAttributes {
		if k == a {
			return true
		}
	}
	return false
}

// Truncate cuts s to n code points plus Mark when it is longer.
func Truncate(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	i, c := 0, 0
	for i < len(s) && c < n {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		c++
	}
	return s[:i] + Mark
}

// CapStack cuts a stack trace to StackMaxLines lines, then StackMaxChars code
// points, on the side that keeps the innermost frame: the tail when the
// runtime prints it last (innermostLast), else the head. A stack within both
// bounds is returned unchanged.
func CapStack(stack string, innermostLast bool) string {
	cut := false
	lines := strings.Split(stack, "\n")
	if len(lines) > StackMaxLines {
		if innermostLast {
			lines = lines[len(lines)-StackMaxLines:]
		} else {
			lines = lines[:StackMaxLines]
		}
		cut = true
	}
	r := []rune(strings.Join(lines, "\n"))
	if len(r) > StackMaxChars {
		if innermostLast {
			r = r[len(r)-StackMaxChars:]
		} else {
			r = r[:StackMaxChars]
		}
		cut = true
	}
	switch {
	case !cut:
		return stack
	case innermostLast:
		return StackMarkerHead + string(r)
	default:
		return string(r) + StackMarkerTail
	}
}

// Stringify renders an extra field's value as text: a string as is, a scalar
// in its usual form, anything else as compact JSON (its fmt form when it does
// not marshal).
func Stringify(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr, float32, float64:
		return fmt.Sprint(x)
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case time.Duration:
		return x.String()
	case error:
		return x.Error()
	case json.Marshaler:
	case fmt.Stringer:
		return x.String()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// Attr is one attribute of a shaped record: a string, or an integer when
// IsInt.
type Attr struct {
	Key   string
	Str   string
	Int   int64
	IsInt bool
}

// Extra is one of the logger's extra fields.
type Extra struct {
	Key   string
	Value any
}

// Exception is an error's attributes.
type Exception struct {
	Type       string
	Message    string
	Stacktrace string // "" when the error carries none
}

// Code is a code location.
type Code struct {
	Function string
	File     string
	Line     int
}

// MaskFunc rewrites one value before export; nil drops it, an error or a
// panic drops it and counts a mask error.
type MaskFunc func(value any, key string) (any, error)

// shaper applies the content rules.
type shaper struct {
	captureContent bool
	bodyMax        int
	attributes     bool
	innermostLast  bool
	mask           MaskFunc
	maskError      func()
}

// masked runs the mask on s: (value, kept).
func (s shaper) masked(v, key string) (out string, kept bool) {
	if s.mask == nil {
		return v, true
	}
	defer func() {
		if r := recover(); r != nil {
			out, kept = "", false
			s.maskError()
		}
	}()
	got, err := s.mask(v, key)
	if err != nil {
		s.maskError()
		return "", false
	}
	if got == nil {
		return "", false
	}
	return Stringify(got), true
}

// shape is the record's body and attributes after capture content, mask and
// the caps. Capture content off drops the body, exception.message and every
// extra; a Go stack carries no message (debug.Stack prints no panic value,
// and RecordPanic elides the argument words), so it is sent as it is.
func (s shaper) shape(r Record) (*string, []Attr) {
	var attrs []Attr
	var body *string
	if r.HasBody && s.captureContent {
		if v, ok := s.masked(r.Body, KeyBody); ok {
			v = Truncate(v, s.bodyMax)
			body = &v
		}
	}
	if e := r.Exception; e != nil {
		if e.Type != "" {
			attrs = append(attrs, Attr{Key: KeyExceptionType, Str: e.Type})
		}
		if s.captureContent && e.Message != "" {
			if v, ok := s.masked(e.Message, KeyExceptionMessage); ok {
				attrs = append(attrs, Attr{Key: KeyExceptionMessage, Str: Truncate(v, s.bodyMax)})
			}
		}
		if e.Stacktrace != "" {
			if v, ok := s.masked(e.Stacktrace, KeyExceptionStacktrace); ok {
				attrs = append(attrs, Attr{Key: KeyExceptionStacktrace, Str: CapStack(v, s.innermostLast)})
			}
		}
	}
	if c := r.Code; c != nil {
		if c.Function != "" {
			attrs = append(attrs, Attr{Key: KeyCodeFunction, Str: c.Function})
		}
		if c.File != "" {
			attrs = append(attrs, Attr{Key: KeyCodeFile, Str: c.File})
		}
		if c.Line > 0 {
			attrs = append(attrs, Attr{Key: KeyCodeLine, Int: int64(c.Line), IsInt: true})
		}
	}
	// Extras are content: with capture content off none leaves, even with
	// log attributes on (ruling L-494).
	if s.attributes && s.captureContent {
		attrs = append(attrs, s.extras(r.Extras)...)
	}
	return body, attrs
}

// extras are the logger's fields under the extras rules: a key over
// MaxExtraKeyChars, or one the SDK owns, is dropped; the last value of a key
// wins; the MaxExtraKeys lexically smallest keys are kept; each value is
// stringified, masked and capped.
func (s shaper) extras(in []Extra) []Attr {
	vals := map[string]any{}
	for _, e := range in {
		if e.Key == "" || utf8.RuneCountInString(e.Key) > MaxExtraKeyChars || reservedKey(e.Key) {
			continue
		}
		vals[e.Key] = e.Value
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > MaxExtraKeys {
		keys = keys[:MaxExtraKeys]
	}
	out := make([]Attr, 0, len(keys))
	for _, k := range keys {
		v, ok := s.masked(Stringify(vals[k]), k)
		if !ok {
			continue
		}
		out = append(out, Attr{Key: k, Str: Truncate(v, MaxExtraValueChars)})
	}
	return out
}
