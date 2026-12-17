package settingsnap

import "sort"

// Kind is the value shape of an allow-listed key.
type Kind string

// Value shapes. There is no third: a key of any other shape never reports.
const (
	// KindBool reports "true" or "false".
	KindBool Kind = "bool"
	// KindEnum reports one of Key.Enum, or ValueOther.
	KindEnum Kind = "enum"
)

// ValueOther is what an enum key reports when the live value is outside its
// vocabulary (a hand-edited config the loader did not refuse). It is a fixed
// token, never the value, so an unknown string cannot leak.
const ValueOther = "other"

// MaxEntries bounds one snapshot. The table holds fewer rows; the bound keeps
// a server from storing an oversized map sent by a buggy or hostile node.
const MaxEntries = 512

// Key is one allow-listed settings key.
type Key struct {
	// Path is the dotted config path ("compression.conversation.enabled").
	Path string
	// Section is the Settings section the key belongs to (configschema's
	// Leaf.Section), used to group the online view.
	Section string
	// Kind is the value shape.
	Kind Kind
	// Enum is the closed vocabulary of a KindEnum key, in schema order.
	Enum []string
}

var byPath = func() map[string]Key {
	m := make(map[string]Key, len(Keys))
	for _, k := range Keys {
		m[k.Path] = k
	}
	return m
}()

// Lookup returns the row for a dotted path.
func Lookup(path string) (Key, bool) {
	k, ok := byPath[path]
	return k, ok
}

// Paths returns every allow-listed path, sorted.
func Paths() []string {
	out := make([]string, 0, len(Keys))
	for _, k := range Keys {
		out = append(out, k.Path)
	}
	sort.Strings(out)
	return out
}

// Spell maps a live value onto the closed wire spelling for key, or
// ok=false when the key is not allow-listed or the Go type does not match
// the key's kind (a reader bug; reporting nothing is the safe direction).
func Spell(path string, v any) (string, bool) {
	k, ok := byPath[path]
	if !ok {
		return "", false
	}
	switch k.Kind {
	case KindBool:
		b, isBool := v.(bool)
		if !isBool {
			return "", false
		}
		if b {
			return "true", true
		}
		return "false", true
	case KindEnum:
		s, isString := v.(string)
		if !isString {
			return "", false
		}
		for _, e := range k.Enum {
			if e == s {
				return s, true
			}
		}
		return ValueOther, true
	}
	return "", false
}

// ValueAllowed reports whether (path, value) is an acceptable snapshot
// entry: the key is allow-listed and the value is one of the spellings
// Spell can produce for it. The org server stores nothing else.
func ValueAllowed(path, value string) bool {
	k, ok := byPath[path]
	if !ok {
		return false
	}
	switch k.Kind {
	case KindBool:
		return value == "true" || value == "false"
	case KindEnum:
		if value == ValueOther {
			return true
		}
		for _, e := range k.Enum {
			if e == value {
				return true
			}
		}
	}
	return false
}

// Compose reads every allow-listed key through get and returns the spelled
// snapshot. get returns ok=false for a key it cannot read; that key is left
// out ("not reported"), never guessed. The result is nil when nothing could
// be read.
func Compose(get func(path string) (any, bool)) map[string]string {
	if get == nil {
		return nil
	}
	out := make(map[string]string, len(Keys))
	for _, k := range Keys {
		v, ok := get(k.Path)
		if !ok {
			continue
		}
		if spelled, ok := Spell(k.Path, v); ok {
			out[k.Path] = spelled
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
