package osvrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Version is the repair's version. A store records it with an installed
// export (osvdb.Epoch.RepairVersion), so an export installed before this
// repair existed, or by an older one, is repaired once on upgrade.
const Version = 1

// Outcome is what Repair did with one record.
type Outcome int

// The outcomes of Repair.
const (
	// Readable: the pinned reader reads the record as it is; it is
	// returned unchanged.
	Readable Outcome = iota
	// Repaired: the reader could not read the record, and could once the
	// fields and enum names it does not know were removed.
	Repaired
	// Unreadable: the reader cannot read the record even then (broken
	// JSON, a value of the wrong type, a bad timestamp); it is returned
	// unchanged and the caller counts it.
	Unreadable
)

// Check reports whether the pinned reader reads b: the same strict
// protojson.Unmarshal into the same osv-schema binding osv-scalibr's local
// matcher runs, so nil here means the matcher loads the record.
func Check(b []byte) error {
	var v osvpb.Vulnerability
	return protojson.Unmarshal(b, &v)
}

// vulnDesc is the descriptor of the record's top-level message.
var vulnDesc = (&osvpb.Vulnerability{}).ProtoReflect().Descriptor()

// Repair returns a record the pinned reader reads: b itself when it already
// does (Readable), b with the fields and enum names the binding does not
// know removed when that is enough (Repaired), else b itself (Unreadable)
// with the strict reader's error.
func Repair(b []byte) ([]byte, Outcome, error) {
	strict := Check(b)
	if strict == nil {
		return b, Readable, nil
	}
	out, removed, err := pruneMessage(bytes.TrimSpace(b), vulnDesc)
	if err != nil || removed == 0 {
		return b, Unreadable, strict
	}
	if err := Check(out); err != nil {
		return b, Unreadable, err
	}
	return out, Repaired, nil
}

// errNotObject: a message value that is not a JSON object.
var errNotObject = errors.New("not a JSON object")

// fieldIndex maps each name the strict reader accepts for a field (its
// JSON name and its proto name) to the field.
type fieldIndex map[string]protoreflect.FieldDescriptor

// indexes caches one fieldIndex per message.
var indexes sync.Map // protoreflect.FullName -> fieldIndex

func indexOf(md protoreflect.MessageDescriptor) fieldIndex {
	if v, ok := indexes.Load(md.FullName()); ok {
		return v.(fieldIndex)
	}
	fs := md.Fields()
	idx := make(fieldIndex, 2*fs.Len())
	for i := range fs.Len() {
		fd := fs.Get(i)
		idx[fd.JSONName()] = fd
		idx[string(fd.Name())] = fd
	}
	indexes.Store(md.FullName(), idx)
	return idx
}

// wellKnown: a google.protobuf message (Struct, Value, Timestamp and the
// rest) has its own JSON form that the reader takes whole; its contents
// are never pruned (database_specific and ecosystem_specific are Structs
// and may hold anything).
func wellKnown(md protoreflect.MessageDescriptor) bool {
	return strings.HasPrefix(string(md.FullName()), "google.protobuf.")
}

// pruneMessage removes from the JSON object raw the keys md does not know,
// recursively, keeping every other key and value as written and in order.
// removed counts what it removed; with removed 0 the bytes are raw itself.
func pruneMessage(raw []byte, md protoreflect.MessageDescriptor) (out []byte, removed int, err error) {
	if isNull(raw) || wellKnown(md) {
		return raw, 0, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, 0, errNotObject
	}
	idx := indexOf(md)
	var buf bytes.Buffer
	buf.Grow(len(raw))
	buf.WriteByte('{')
	n := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, 0, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, 0, errNotObject
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, 0, err
		}
		fd := idx[key]
		if fd == nil {
			removed++
			continue
		}
		nv, keep, r, err := pruneField(v, fd)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", key, err)
		}
		removed += r
		if !keep {
			continue
		}
		if n > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(key)
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(nv)
		n++
	}
	if _, err := dec.Token(); err != nil {
		return nil, 0, err
	}
	if removed == 0 {
		return raw, 0, nil
	}
	buf.WriteByte('}')
	return buf.Bytes(), removed, nil
}

// pruneField prunes one field's value: a map, a list or a single value.
func pruneField(v []byte, fd protoreflect.FieldDescriptor) (out []byte, keep bool, removed int, err error) {
	switch {
	case isNull(v):
		return v, true, 0, nil
	case fd.IsMap():
		out, removed, err = pruneObjectValues(v, fd.MapValue())
		return out, true, removed, err
	case fd.IsList():
		out, removed, err = pruneArray(v, fd)
		return out, true, removed, err
	}
	return pruneSingle(v, fd)
}

// pruneSingle prunes one value of fd's kind: a message is pruned, an enum
// name the binding does not know is removed (keep false), the way the
// reader's DiscardUnknown option leaves such a field unset; anything else
// is kept.
func pruneSingle(v []byte, fd protoreflect.FieldDescriptor) (out []byte, keep bool, removed int, err error) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		out, removed, err = pruneMessage(v, fd.Message())
		return out, true, removed, err
	case protoreflect.EnumKind:
		if len(v) == 0 || v[0] != '"' {
			return v, true, 0, nil
		}
		var name string
		if err := json.Unmarshal(v, &name); err != nil {
			return nil, false, 0, err
		}
		if fd.Enum().Values().ByName(protoreflect.Name(name)) == nil {
			return nil, false, 1, nil
		}
	}
	return v, true, 0, nil
}

// pruneArray prunes each element of a repeated field.
func pruneArray(v []byte, fd protoreflect.FieldDescriptor) ([]byte, int, error) {
	var elems []json.RawMessage
	if err := json.Unmarshal(v, &elems); err != nil {
		return nil, 0, err
	}
	removed := 0
	kept := make([]json.RawMessage, 0, len(elems))
	for _, e := range elems {
		ne, keep, r, err := pruneSingle(e, fd)
		if err != nil {
			return nil, 0, err
		}
		removed += r
		if keep {
			kept = append(kept, ne)
		}
	}
	if removed == 0 {
		return v, 0, nil
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, e := range kept {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(e)
	}
	buf.WriteByte(']')
	return buf.Bytes(), removed, nil
}

// pruneObjectValues prunes each value of a map field, keeping the keys
// (any string is a valid map key) in order.
func pruneObjectValues(v []byte, vd protoreflect.FieldDescriptor) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(v))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, 0, errNotObject
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	removed, n := 0, 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, 0, err
		}
		key, _ := kt.(string)
		var e json.RawMessage
		if err := dec.Decode(&e); err != nil {
			return nil, 0, err
		}
		ne, keep, r, err := pruneSingle(e, vd)
		if err != nil {
			return nil, 0, err
		}
		removed += r
		if !keep {
			continue
		}
		if n > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(key)
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(ne)
		n++
	}
	if removed == 0 {
		return v, 0, nil
	}
	buf.WriteByte('}')
	return buf.Bytes(), removed, nil
}

func isNull(v []byte) bool { return string(bytes.TrimSpace(v)) == "null" }
