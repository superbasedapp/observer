package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/marmutapp/superbased-observer/internal/cfgfmt"
	"github.com/marmutapp/superbased-observer/internal/testwriteguard"
)

// Key edits: put named keys of config.toml back exactly as they were.
//
// A writer that changes a few keys on the person's behalf and must later
// undo exactly that change (Use SandHold, cmd/observer) reads each key's
// state first (ReadFileState: set or not, its value, and its own source
// text) and which tables have a [header] line of their own, renders the
// whole change before it writes anything (RenderKeyEdits), and writes it
// in one step only while the file still holds what it rendered from
// (WriteRenderedKeyEdits). To undo, it restores each key: a key that was
// not set is deleted (its own lines only: comment lines above it stay), a
// key that was set gets its value back written as its own source text, a
// [header] line the writer added goes again once its section holds no line
// but blank ones (sub-tables under their own headers stay), and a file the
// writer created goes again once nothing is left in it. Every other byte of
// the file is kept, so a change followed by its undo gives back the same
// bytes, and a key the person changed in between is the caller's to leave
// alone.
//
// The edit is made by the comment-preserving engine (internal/cfgfmt) with
// re-serializing forbidden and strict tables (a new [header] is never added
// for a table dotted keys define: the key is written dotted instead), and
// proven before anything is written: the edited text must decode as a
// Config, its TOML tree must be the current file's tree with exactly these
// edits made, and it must define no table twice that the current file did
// not (cfgfmt.TOMLDefinedTwice, which TOML 1.0 forbids and the decoder still
// reads). An edit that cannot be made in place (a key inside an inline table
// or an array of tables) writes nothing and returns a *KeyEditError naming
// it. A key's source text is used only when it decodes to the same value;
// otherwise the key is written in the engine's own spelling.

// KeyState is one TOML key as a config file holds it.
type KeyState struct {
	// Present: the file sets the key.
	Present bool `json:"present"`
	// Value is the key's value as the file decodes it (cfgfmt's normalized
	// form); nil when absent.
	Value any `json:"value,omitempty"`
	// Raw is the key's own source text: its line or lines, each with its
	// line ending, comment on the same line included. "" when the key is
	// absent or its text cannot be read as one region.
	Raw string `json:"raw,omitempty"`
}

// SameValue reports whether two states set the same value (both absent, or
// both present with equal values). Raw is not compared.
func (k KeyState) SameValue(o KeyState) bool {
	if k.Present != o.Present {
		return false
	}
	if !k.Present {
		return true
	}
	a, aerr := cfgfmt.Normalize(k.Value)
	b, berr := cfgfmt.Normalize(o.Value)
	return aerr == nil && berr == nil && cfgfmt.Equal(a, b)
}

// SameText reports whether two states are the same key as written: both
// absent, or both present with the same source text (a comment added on
// the key's line makes it another text). Where either text is unknown, the
// values are compared.
func (k KeyState) SameText(o KeyState) bool {
	if k.Present != o.Present {
		return false
	}
	if !k.Present {
		return true
	}
	if k.Raw == "" || o.Raw == "" {
		return k.SameValue(o)
	}
	return k.Raw == o.Raw
}

// FileState is what ReadFileState found.
type FileState struct {
	// Exists: the file exists.
	Exists bool
	// Keys holds each asked key's state, in the order asked.
	Keys []KeyState
	// Headers reports, in the order asked, whether the file has each
	// table's own [header] line (a table that is only the super-table of
	// deeper headers or arrays of tables, or that dotted keys or an inline
	// table define, has none).
	Headers []bool
	// HeaderLines holds, in the same order, the text of each table's own
	// [header] line without its line ending ("" when it has none): a
	// header a writer added is taken away again only while its line still
	// reads as written (a comment added on it keeps it).
	HeaderLines []string
	// NoFinalNewline: the file's last line has no line ending.
	NoFinalNewline bool
}

// ReadFileState reads the state of keys and of tables' [header] lines in
// the config file at path. A file that does not exist reads as every key
// and header absent.
func ReadFileState(path string, keys, tables [][]string) (FileState, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own config path
	if errors.Is(err, os.ErrNotExist) {
		return FileStateOf(nil, false, keys, tables)
	}
	if err != nil {
		return FileState{}, fmt.Errorf("config.ReadFileState: %w", err)
	}
	return FileStateOf(b, true, keys, tables)
}

// FileStateOf is ReadFileState over a file's bytes.
func FileStateOf(text []byte, exists bool, keys, tables [][]string) (FileState, error) {
	out := FileState{Exists: exists, Keys: make([]KeyState, len(keys)), Headers: make([]bool, len(tables)), HeaderLines: make([]string, len(tables))}
	out.NoFinalNewline = exists && len(text) > 0 && text[len(text)-1] != '\n'
	doc, err := parseKeyDoc(text)
	if err != nil {
		return FileState{}, fmt.Errorf("config.FileStateOf: %w", err)
	}
	for i, k := range keys {
		v, found, err := doc.Get(cfgfmt.Path(k))
		if err != nil {
			return FileState{}, fmt.Errorf("config.FileStateOf: %s: %w", strings.Join(k, "."), err)
		}
		if !found {
			continue
		}
		out.Keys[i] = KeyState{Present: true, Value: v, Raw: rawKeyText(text, k)}
	}
	for i, t := range tables {
		// The header line itself, read from the text: what else spells the
		// table (an array of tables below it, dotted keys) does not hide it.
		h, err := cfgfmt.TOMLHeaderLine(text, cfgfmt.Path(t))
		if err != nil {
			return FileState{}, fmt.Errorf("config.FileStateOf: %s: %w", strings.Join(t, "."), err)
		}
		out.Headers[i], out.HeaderLines[i] = h != "", h
	}
	return out, nil
}

// KeyEdit puts one key back: Present false deletes it (an absent key is
// left absent); Present true sets Value, written as Raw when Raw is given
// and decodes to Value.
type KeyEdit struct {
	Path    []string
	Present bool
	Value   any
	Raw     string
}

// KeyEditPlan is what RenderKeyEdits and WriteKeyEdits do to a file.
type KeyEditPlan struct {
	// Edits are made in order.
	Edits []KeyEdit
	// DropHeaders names tables whose own [header] line the caller added:
	// once the edits leave a header's section with no line but blank ones,
	// the header line goes, in the order given (sub-tables under their own
	// headers stay; cfgfmt.TOMLDropEmptyHeader). The caller names only a
	// header whose line still reads as it wrote it (FileState.HeaderLines).
	DropHeaders [][]string
	// RemoveIfEmpty: the caller created the file; remove it once only
	// white space is left.
	RemoveIfEmpty bool
	// NoFinalNewline: the file ended without a line ending before the
	// caller's change; it ends without one again.
	NoFinalNewline bool
}

// KeyEditError is an edit RenderKeyEdits could not make in place (for
// example a key inside an inline table or an array of tables: Err is then
// cfgfmt.ErrNeedsReserialize).
type KeyEditError struct {
	// Op is "set", "delete" or "drop the header of".
	Op string
	// Path is the key, or the table it is written under.
	Path []string
	// Within names the table that keeps the edit from being made in place
	// and Form how it is written (KeyEditWithinInline or
	// KeyEditWithinArray); both empty when there is none.
	Within []string
	Form   string
	Err    error
}

// How the table that keeps an edit from being made in place is written.
const (
	KeyEditWithinInline = "inline"
	KeyEditWithinArray  = "array"
)

// keyEditError is the KeyEditError of op on path in text, naming the inline
// table or array of tables in the way when the engine needs a
// re-serialization.
func keyEditError(op string, path []string, text []byte, err error) *KeyEditError {
	ke := &KeyEditError{Op: op, Path: path, Err: err}
	if !errors.Is(err, cfgfmt.ErrNeedsReserialize) {
		return ke
	}
	for k := 1; k <= len(path); k++ {
		switch form, ferr := cfgfmt.TOMLTableOf(text, cfgfmt.Path(path[:k])); {
		case ferr != nil:
			return ke
		case form == cfgfmt.TOMLTableInline:
			ke.Within, ke.Form = append([]string(nil), path[:k]...), KeyEditWithinInline
			return ke
		case form == cfgfmt.TOMLTableArray:
			ke.Within, ke.Form = append([]string(nil), path[:k]...), KeyEditWithinArray
			return ke
		}
	}
	return ke
}

// Error names the edit and why it could not be made.
func (e *KeyEditError) Error() string {
	return fmt.Sprintf("config.RenderKeyEdits: %s %s: %v", e.Op, strings.Join(e.Path, "."), e.Err)
}

// Unwrap returns the engine's error.
func (e *KeyEditError) Unwrap() error { return e.Err }

// ErrKeyEditFileChanged: the file no longer holds the bytes an edit was
// rendered from.
var ErrKeyEditFileChanged = errors.New("config: the file changed since the edit was rendered; nothing was written")

// KeyEditResult reports what WriteKeyEdits did.
type KeyEditResult struct {
	// Wrote: the file was rewritten (false when it already held these
	// bytes).
	Wrote bool
	// Removed: the file was deleted (it held nothing once the edits were
	// made, and the caller created it).
	Removed bool
	// BackupPath holds the file as it was before a write or removal.
	BackupPath string
}

// RenderKeyEdits computes, without writing, the bytes WriteKeyEdits would
// leave: the plan's edits made in order, then each [header] in DropHeaders
// whose section was left empty taken away (in the order given), and remove
// reports that the file should be deleted (RemoveIfEmpty and only white
// space is left). current is the file's bytes (exists false: no file).
func RenderKeyEdits(current []byte, exists bool, plan KeyEditPlan) (out []byte, remove bool, err error) {
	edits := plan.Edits
	if !exists {
		current = nil
	}
	doc, err := parseKeyDoc(current)
	if err != nil {
		return nil, false, fmt.Errorf("config.RenderKeyEdits: %w", err)
	}
	want, err := decodeTree(string(current))
	if err != nil {
		return nil, false, fmt.Errorf("config.RenderKeyEdits: the current file: %w", err)
	}
	var patches []Patch
	raws := map[string]string{}
	for _, e := range edits {
		if len(e.Path) == 0 {
			return nil, false, errors.New("config.RenderKeyEdits: an edit names no key")
		}
		dotted := strings.Join(e.Path, "\x00")
		if !e.Present {
			if _, found, gerr := doc.Get(cfgfmt.Path(e.Path)); gerr != nil || !found {
				continue
			}
			patches = append(patches, Patch{Dotted: strings.Join(e.Path, "."), Path: e.Path, Delete: true})
			treeDeletePath(want, e.Path)
			continue
		}
		v, nerr := cfgfmt.Normalize(e.Value)
		if nerr != nil {
			return nil, false, fmt.Errorf("config.RenderKeyEdits: %s: %w", strings.Join(e.Path, "."), nerr)
		}
		patches = append(patches, Patch{Dotted: strings.Join(e.Path, "."), Path: e.Path, Value: v})
		treeSetPath(want, e.Path, v)
		if e.Raw != "" {
			raws[dotted] = e.Raw
		}
	}
	for _, p := range groupUnderAbsentTables(doc, patches) {
		if p.Delete {
			if _, err := doc.Delete(cfgfmt.Path(p.Path)); err != nil {
				return nil, false, keyEditError("delete", p.Path, doc.Bytes(), err)
			}
			pruneEmptyAncestors(doc, want, p.Path)
			continue
		}
		raw := raws[strings.Join(p.Path, "\x00")]
		at := doc.Bytes()
		if doc, err = setKeyRaw(doc, p.Path, p.Value, raw); err != nil {
			return nil, false, keyEditError("set", p.Path, at, err)
		}
	}
	text := doc.Bytes()
	for _, t := range plan.DropHeaders {
		next, dropped, derr := cfgfmt.TOMLDropEmptyHeader(text, cfgfmt.Path(t))
		if derr != nil {
			return nil, false, &KeyEditError{Op: "drop the header of", Path: t, Err: derr}
		}
		if !dropped {
			continue
		}
		text = next
		if doc, err = parseKeyDoc(text); err != nil {
			return nil, false, fmt.Errorf("config.RenderKeyEdits: %w", err)
		}
		if _, found, gerr := doc.Get(cfgfmt.Path(t)); gerr == nil && !found {
			// The header was all the table had: it goes, and so does each
			// implicit ancestor it leaves empty.
			treeDeletePath(want, t)
			pruneEmptyAncestors(doc, want, t)
		}
	}
	if plan.NoFinalNewline {
		text = []byte(strings.TrimSuffix(strings.TrimSuffix(string(text), "\n"), "\r"))
	}
	var probe Config
	if _, err := toml.Decode(string(text), &probe); err != nil {
		return nil, false, fmt.Errorf("config.RenderKeyEdits: the edited file does not decode: %w", err)
	}
	got, err := decodeTree(string(text))
	if err != nil {
		return nil, false, fmt.Errorf("config.RenderKeyEdits: the edited file: %w", err)
	}
	if !cfgfmt.Equal(any(got), any(want)) {
		return nil, false, errors.New("config.RenderKeyEdits: the key-by-key edit does not give the file the edits describe; nothing is written")
	}
	if twice := newlyDefinedTwice(current, text); twice != "" {
		return nil, false, fmt.Errorf("config.RenderKeyEdits: the edited file would define [%s] twice (a [header] for a table dotted keys define); nothing is written", twice)
	}
	return text, plan.RemoveIfEmpty && strings.TrimSpace(string(text)) == "", nil
}

// newlyDefinedTwice names a table next defines twice (cfgfmt.
// TOMLDefinedTwice) that prev did not, or "".
func newlyDefinedTwice(prev, next []byte) string {
	before := map[string]bool{}
	if ps, err := cfgfmt.TOMLDefinedTwice(prev); err == nil {
		for _, p := range ps {
			before[p.String()] = true
		}
	}
	ns, err := cfgfmt.TOMLDefinedTwice(next)
	if err != nil {
		return "the file"
	}
	for _, p := range ns {
		if !before[p.String()] {
			return p.String()
		}
	}
	return ""
}

// WriteKeyEdits makes the plan's edits to the config file at path: one
// atomic write that keeps the previous file in path+".bak", or, when the
// file is left empty and the plan says RemoveIfEmpty, the file's removal
// (its last bytes kept in path+".bak"). Nothing is written when an edit
// cannot be made in place.
func WriteKeyEdits(path string, plan KeyEditPlan) (KeyEditResult, error) {
	if path == "" {
		return KeyEditResult{}, errors.New("config.WriteKeyEdits: empty path")
	}
	current, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own config path
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return KeyEditResult{BackupPath: path + ".bak"}, fmt.Errorf("config.WriteKeyEdits: read %s: %w", path, err)
	}
	text, remove, err := RenderKeyEdits(current, exists, plan)
	if err != nil {
		return KeyEditResult{BackupPath: path + ".bak"}, err
	}
	return WriteRenderedKeyEdits(path, current, exists, text, remove)
}

// WriteRenderedKeyEdits writes what RenderKeyEdits rendered from current
// (exists false: no file): the rendered text in one atomic write that keeps
// the previous file in path+".bak", or, with remove, the file's removal (its
// last bytes kept in path+".bak"). It writes nothing and returns
// ErrKeyEditFileChanged when the file no longer holds current.
func WriteRenderedKeyEdits(path string, current []byte, exists bool, text []byte, remove bool) (KeyEditResult, error) {
	res := KeyEditResult{BackupPath: path + ".bak"}
	if path == "" {
		return res, errors.New("config.WriteRenderedKeyEdits: empty path")
	}
	now, err := os.ReadFile(path) //nolint:gosec // G304: the operator's own config path
	nowExists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return res, fmt.Errorf("config.WriteRenderedKeyEdits: read %s: %w", path, err)
	}
	if nowExists != exists || (exists && string(now) != string(current)) {
		return res, ErrKeyEditFileChanged
	}
	if remove || (!exists && strings.TrimSpace(string(text)) == "") {
		if !exists {
			return res, nil
		}
		if err := testwriteguard.Check("write", path); err != nil {
			return res, fmt.Errorf("config.WriteRenderedKeyEdits: %w", err)
		}
		if err := os.WriteFile(res.BackupPath, current, 0o600); err != nil { //nolint:gosec // G703: the operator's own config path
			return res, fmt.Errorf("config.WriteRenderedKeyEdits: write .bak: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return res, fmt.Errorf("config.WriteRenderedKeyEdits: remove %s: %w", path, err)
		}
		res.Removed = true
		return res, nil
	}
	if exists && string(text) == string(current) {
		return res, nil
	}
	if err := writeBytesAtomic(path, text); err != nil {
		return res, fmt.Errorf("config.WriteRenderedKeyEdits: write %s: %w", path, err)
	}
	res.Wrote = true
	return res, nil
}

// parseKeyDoc parses config text for key edits: comment-preserving, never
// re-serialized, never a [header] for a table dotted keys define, and the
// comment lines above a deleted key kept.
func parseKeyDoc(text []byte) (cfgfmt.Doc, error) {
	return cfgfmt.ParseWith(cfgfmt.FormatTOML, text, cfgfmt.Options{ForbidReserialize: true, StrictTables: true, KeepCommentsAboveDeletedKeys: true})
}

// rawProbe is the value rawKeyText sets to find a key's own lines: any
// value the key does not hold makes the engine rewrite exactly those lines.
const rawProbe = "sbo-raw-probe-3f9a1c"

// rawKeyText returns the source text of the key at path in text (its own
// lines), or "" when it cannot be read as one region.
func rawKeyText(text []byte, path []string) string {
	doc, err := parseKeyDoc(text)
	if err != nil {
		return ""
	}
	if err := doc.Set(cfgfmt.Path(path), rawProbe); err != nil {
		return ""
	}
	before, _ := changedRegion(string(text), string(doc.Bytes()))
	return before
}

// setKeyRaw sets path to v in doc and, when raw is given, writes the key as
// raw in place of the engine's own spelling, provided raw decodes to the
// same file. It returns the document to go on with.
func setKeyRaw(doc cfgfmt.Doc, path []string, v any, raw string) (cfgfmt.Doc, error) {
	prev := string(doc.Bytes())
	if err := doc.Set(cfgfmt.Path(path), v); err != nil {
		return doc, err
	}
	if raw == "" {
		return doc, nil
	}
	next := string(doc.Bytes())
	_, after := changedRegion(prev, next)
	if after == "" {
		return doc, nil
	}
	// Splice raw over the lines the engine wrote for the key.
	nb, na := splitKeepEOL(prev), splitKeepEOL(next)
	p := commonPrefixLines(nb, na)
	s := commonSuffixLines(nb[p:], na[p:])
	cand := strings.Join(na[:p], "") + raw + strings.Join(na[len(na)-s:], "")
	alt, err := parseKeyDoc([]byte(cand))
	if err != nil {
		return doc, nil
	}
	want, werr := doc.Value()
	have, herr := alt.Value()
	if werr != nil || herr != nil || !cfgfmt.Equal(any(want), any(have)) {
		return doc, nil
	}
	return alt, nil
}

// pruneEmptyAncestors drops from want each ancestor table of path that the
// document no longer has and want holds empty: TOML cannot spell an empty
// implicit table, so removing its last key removes it too.
func pruneEmptyAncestors(doc cfgfmt.Doc, want map[string]any, path []string) {
	for k := len(path) - 1; k >= 1; k-- {
		if _, found, err := doc.Get(cfgfmt.Path(path[:k])); err != nil || found {
			return
		}
		v, ok := lookupTree(want, path[:k])
		if m, isMap := v.(map[string]any); !ok || !isMap || len(m) > 0 {
			return
		}
		treeDeletePath(want, path[:k])
	}
}

// lookupTree returns the value at path in root.
func lookupTree(root map[string]any, path []string) (any, bool) {
	var cur any = root
	for _, k := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// changedRegion returns the lines of a and of b between their common first
// and last lines: the region one edit changed.
func changedRegion(a, b string) (inA, inB string) {
	la, lb := splitKeepEOL(a), splitKeepEOL(b)
	p := commonPrefixLines(la, lb)
	s := commonSuffixLines(la[p:], lb[p:])
	return strings.Join(la[p:len(la)-s], ""), strings.Join(lb[p:len(lb)-s], "")
}

// splitKeepEOL splits s into lines, each keeping its line ending.
func splitKeepEOL(s string) []string {
	if s == "" {
		return nil
	}
	return strings.SplitAfter(s, "\n")
}

func commonPrefixLines(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

func commonSuffixLines(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	return n
}
