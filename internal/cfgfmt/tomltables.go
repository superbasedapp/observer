package cfgfmt

import (
	"fmt"
	"sort"
	"strings"
)

// TOML tables: how a document spells a table, the one redefinition TOML 1.0
// forbids that the decoder still reads, and taking away a [header] whose
// section was left empty. A writer that must put a file back exactly as it
// found it (config.RenderKeyEdits) uses these to know which [header] lines
// it added and to take them away again.

// TOMLTableForm is how a TOML document defines one table.
type TOMLTableForm string

// The forms, most specific first: a table inside an array of tables or an
// inline table is that, whatever else spells it.
const (
	// TOMLTableAbsent: the document has no such table.
	TOMLTableAbsent TOMLTableForm = ""
	// TOMLTableArray: an array of tables, or a table inside one. A table
	// that only holds an array of tables further down is not one: it reads
	// as whatever else spells it (its own [header], or implicit).
	TOMLTableArray TOMLTableForm = "array"
	// TOMLTableInline: an inline table value (`t = { ... }`), or a table
	// inside one.
	TOMLTableInline TOMLTableForm = "inline"
	// TOMLTableHeader: its own [table] header line.
	TOMLTableHeader TOMLTableForm = "header"
	// TOMLTableDotted: defined by dotted keys (`t.k = v` above it).
	TOMLTableDotted TOMLTableForm = "dotted"
	// TOMLTableImplicit: only the super-table of a deeper [header] or
	// [[header]], with no line of its own.
	TOMLTableImplicit TOMLTableForm = "implicit"
)

// tomlIndexed parses b (BOM allowed) for the table helpers.
func tomlIndexed(b []byte) (*tomlDoc, error) {
	doc, err := ParseWith(FormatTOML, b, Options{})
	if err != nil {
		return nil, err
	}
	d, ok := doc.(*tomlDoc)
	if !ok {
		return nil, fmt.Errorf("cfgfmt: not a TOML document")
	}
	return d, nil
}

// TOMLTableOf reports how the TOML document b defines table.
func TOMLTableOf(b []byte, table Path) (TOMLTableForm, error) {
	if err := checkPath(table); err != nil {
		return TOMLTableAbsent, err
	}
	d, err := tomlIndexed(b)
	if err != nil {
		return TOMLTableAbsent, err
	}
	return d.tableForm(table), nil
}

// tableForm is TOMLTableOf over an indexed document. Only an entry at or
// above table says it is in an array of tables (a [[header]] whose path
// starts table's): an array of tables further down leaves table's own form
// as it is, so a [table] header with [[table.list]] entries below it still
// reads as its header.
func (d *tomlDoc) tableForm(table []string) TOMLTableForm {
	seen := map[TOMLTableForm]bool{}
	var cur []string
	for _, e := range d.idx.entries {
		switch e.kind {
		case tomlArrayTable:
			cur = e.path
			switch {
			case hasPrefix(table, e.path):
				seen[TOMLTableArray] = true
			case hasPrefix(e.path, table):
				seen[TOMLTableImplicit] = true
			}
		case tomlTable:
			cur = e.path
			switch {
			case e.inArray:
				// Inside an array element: the [[header]] above it already
				// said so when table is in it, and an array element's
				// sub-table says nothing about a table above the array.
			case pathEq(e.path, table):
				seen[TOMLTableHeader] = true
			case hasPrefix(e.path, table):
				seen[TOMLTableImplicit] = true
			}
		case tomlKeyVal:
			switch {
			case e.inArray:
				// As for a sub-table: the [[header]] above it decides.
			case e.inline && hasPrefix(table, e.path):
				seen[TOMLTableInline] = true
			case hasPrefix(e.path, table) && len(e.path) > len(table) && len(cur) < len(table):
				// The key starts above table and passes through it.
				seen[TOMLTableDotted] = true
			}
		}
	}
	for _, f := range []TOMLTableForm{TOMLTableArray, TOMLTableInline, TOMLTableHeader, TOMLTableDotted, TOMLTableImplicit} {
		if seen[f] {
			return f
		}
	}
	return TOMLTableAbsent
}

// TOMLHeaderLine is the text of table's own [header] line in b, without its
// line ending ("" when table has none, or only one inside an array of
// tables): what a writer that added the header compares to tell whether
// the person changed the line since (a comment added after it).
func TOMLHeaderLine(b []byte, table Path) (string, error) {
	if err := checkPath(table); err != nil {
		return "", err
	}
	d, err := tomlIndexed(b)
	if err != nil {
		return "", err
	}
	for _, e := range d.idx.entries {
		if e.kind == tomlTable && !e.inArray && pathEq(e.path, table) {
			return d.lines[e.first].text, nil
		}
	}
	return "", nil
}

// TOMLDefinedTwice lists the tables b defines twice in the way TOML 1.0
// forbids and the decoder still reads: a [header] for a table that dotted
// keys define (`a.b = 1` and later `[a]`, or `[a]` with `b.c = 1` and a
// `[a.b]` header). A [header] seen twice or a table inside an inline table
// the decoder refuses on its own.
func TOMLDefinedTwice(b []byte) ([]Path, error) {
	d, err := tomlIndexed(b)
	if err != nil {
		return nil, err
	}
	return definedTwice(d.idx), nil
}

// definedTwice is TOMLDefinedTwice over an index, sorted by dotted name.
func definedTwice(idx tomlIndex) []Path {
	headers := map[string]Path{}
	dotted := map[string]bool{}
	var cur []string
	for _, e := range idx.entries {
		switch e.kind {
		case tomlArrayTable:
			cur = e.path
		case tomlTable:
			cur = e.path
			if !e.inArray {
				headers[strings.Join(e.path, "\x00")] = e.path
			}
		case tomlKeyVal:
			if e.inArray || len(e.path) <= len(cur) {
				continue
			}
			// Every table between the header and the key's last part is
			// defined by this dotted key.
			for k := len(cur) + 1; k < len(e.path); k++ {
				dotted[strings.Join(e.path[:k], "\x00")] = true
			}
		}
	}
	var out []Path
	for k, p := range headers {
		if dotted[k] {
			out = append(out, Path(append([]string(nil), p...)))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// addsDefinedTwice reports whether next defines a table twice (as
// TOMLDefinedTwice) where prev does not: a file that already did so is not
// made worse, and is not refused for it.
func addsDefinedTwice(prev, next []line) bool {
	before := map[string]bool{}
	for _, p := range definedTwice(indexLines(prev)) {
		before[p.String()] = true
	}
	for _, p := range definedTwice(indexLines(next)) {
		if !before[p.String()] {
			return true
		}
	}
	return false
}

// indexLines indexes lines without decoding them.
func indexLines(lines []line) tomlIndex {
	d := &tomlDoc{lines: lines}
	d.reindex()
	return d.idx
}

// TOMLDropEmptyHeader takes away the [table] header line of b when its
// section holds no line but blank ones (sub-tables under their own [header]
// lines stay, and the table with them), the way a delete takes away a
// block: a double blank left behind collapses, and a header at the end of
// the file takes the blank lines that only separated it from the content
// above. It reports whether it took the header away; b comes back as it was
// when the table has no [header] of its own (or one inside an array of
// tables), or when its section holds a key or a comment. The result is
// verified: it decodes to the same tree, without the table only when the
// table held nothing.
func TOMLDropEmptyHeader(b []byte, table Path) ([]byte, bool, error) {
	if err := checkPath(table); err != nil {
		return b, false, err
	}
	d, err := tomlIndexed(b)
	if err != nil {
		return b, false, err
	}
	hi := -1
	for i, e := range d.idx.entries {
		if e.kind == tomlTable && !e.inArray && pathEq(e.path, table) {
			hi = i
			break
		}
	}
	if hi < 0 {
		return b, false, nil
	}
	h := d.idx.entries[hi]
	end := len(d.lines)
	if hi+1 < len(d.idx.entries) {
		if d.idx.entries[hi+1].kind == tomlKeyVal {
			return b, false, nil
		}
		end = d.idx.entries[hi+1].first
	}
	drop := map[int]bool{}
	for l := h.first; l < end; l++ {
		if l > h.first && !isBlank(d.lines[l].text) {
			return b, false, nil
		}
		drop[l] = true
	}
	before, err := d.Value()
	if err != nil {
		return b, false, err
	}
	lines := removeLines(d.lines, drop)
	got, err := decodeTOML(joinLines(lines))
	if err != nil {
		return b, false, fmt.Errorf("%w: drop the [%s] header: %w", ErrVerify, table, err)
	}
	ok := Equal(any(got), any(before))
	if v, _, _ := lookup(before, table); !ok {
		if m, isMap := v.(map[string]any); isMap && len(m) == 0 {
			for _, want := range tomlDeleteOutcomes(treeDelete(before, table), table) {
				if Equal(any(got), any(want)) {
					ok = true
					break
				}
			}
		}
	}
	if !ok {
		return b, false, fmt.Errorf("%w: dropping the [%s] header changes the document", ErrVerify, table)
	}
	return withBOM(d.bom, []byte(joinLines(lines))), true, nil
}
