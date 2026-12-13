package migrate

import (
	"strconv"
	"strings"
)

// arrayElem is one string element of a parsed array: its decoded value,
// the token as written (quotes included), where that token sits and which
// line holds the comma that follows it.
type arrayElem struct {
	value      string
	raw        string
	line       int // physical line index
	start, end int // byte offsets of raw within that line
	commaLine  int // line of the comma after the element, -1 when none follows
}

// stringArray is a key whose value is an array of strings. It spans the
// lines idx..last; tail is what follows the closing bracket on line last
// (spaces and an inline comment, or nothing).
type stringArray struct {
	idx, last int
	elems     []arrayElem
	tail      string
}

// parseStringArray reads the value of the keyval line at idx as an array
// of single-line basic or literal strings, across as many lines as the
// array takes, with comments and a trailing comma allowed. Anything else
// (a number, a nested array, an inline table, a multiline string, an
// escape Go cannot decode, a missing comma) answers ok=false: the caller
// then never edits the value.
//
//nolint:gocyclo // one tokenizer: each case is one token kind, read top to bottom.
func parseStringArray(lines []string, idx int) (stringArray, bool) {
	arr := stringArray{idx: idx}
	ln := idx
	eq := strings.IndexByte(lines[ln], '=')
	if eq < 0 {
		return arr, false
	}
	col := eq + 1
	opened, expectElem := false, true
	for {
		line := lines[ln]
		// '\r' is whitespace too: a CRLF file's lines keep it (v1.49.2 S1).
		for col < len(line) && (line[col] == ' ' || line[col] == '\t' || line[col] == '\r') {
			col++
		}
		if col >= len(line) || line[col] == '#' {
			if !opened {
				return arr, false // the value must start on the key line
			}
			ln++
			col = 0
			if ln >= len(lines) {
				return arr, false
			}
			continue
		}
		c := line[col]
		if !opened {
			if c != '[' {
				return arr, false
			}
			opened = true
			col++
			continue
		}
		switch c {
		case ']':
			tail := line[col+1:]
			if t := strings.TrimSpace(tail); t != "" && t[0] != '#' {
				return arr, false
			}
			arr.last, arr.tail = ln, tail
			return arr, true
		case ',':
			if expectElem {
				return arr, false // a leading or doubled comma
			}
			arr.elems[len(arr.elems)-1].commaLine = ln
			expectElem = true
			col++
		case '"', '\'':
			if !expectElem || strings.HasPrefix(line[col:], `"""`) || strings.HasPrefix(line[col:], "'''") {
				return arr, false
			}
			end := closingQuote(line, col)
			if end < 0 {
				return arr, false
			}
			raw := line[col : end+1]
			value := raw[1 : len(raw)-1]
			if c == '"' {
				v, err := strconv.Unquote(raw)
				if err != nil {
					return arr, false
				}
				value = v
			}
			arr.elems = append(arr.elems, arrayElem{value: value, raw: raw, line: ln, start: col, end: end + 1, commaLine: -1})
			expectElem = false
			col = end + 1
		default:
			return arr, false
		}
	}
}

// closingQuote returns the index of the quote that closes the string
// opening at line[open], or -1 when the line ends first. A basic string
// honours backslash escapes; a literal string has none.
func closingQuote(line string, open int) int {
	q := line[open]
	for i := open + 1; i < len(line); i++ {
		switch {
		case q == '"' && line[i] == '\\':
			i++
		case line[i] == q:
			return i
		}
	}
	return -1
}

// mentionsValue reports whether value appears anywhere in the keyval line
// at idx or the lines that continue it (up to the next keyval or header).
// It decides whether a list Apply could not parse might hold the value.
func (d *document) mentionsValue(idx int, value string) bool {
	for i := idx; i < len(d.lines); i++ {
		if i > idx && d.metas[i].kind != kOther {
			return false
		}
		if strings.Contains(d.lines[i], value) {
			return true
		}
	}
	return false
}

// itemPlan is the planned edit of one array key: which of its elements go.
type itemPlan struct {
	arr  stringArray
	gone map[int]bool
}

// remaining returns the raw tokens of the elements that stay, in order.
func (p *itemPlan) remaining() []string {
	var out []string
	for i, e := range p.arr.elems {
		if !p.gone[i] {
			out = append(out, e.raw)
		}
	}
	return out
}

// itemPlanning is what planItemRemovals hands back to Apply.
type itemPlanning struct {
	plans   []*itemPlan // the plans with at least one element to drop
	changes []Change
	// unsafeAt is the dotted path of a list that could not be read but may
	// hold a value to drop; Apply then skips the whole run.
	unsafeAt string
	// held is the lowest step version whose removal the selection guard
	// kept, 0 when none was kept. Apply stamps below it, so the step runs
	// again once the block selects something else (v1.49.2 R3-N1).
	held int
}

// planItemRemovals plans every item removal of the steps newer than from
// against the original document. A key an earlier rename already drops is
// left to that rename.
//
//nolint:gocyclo // plan, guard, report: three passes over the same rows.
func planItemRemovals(d *document, from int, drop map[int]bool) itemPlanning {
	type hit struct {
		key     string
		elem    int
		it      itemRemoval
		version int
	}
	byKey := map[string]*itemPlan{}
	var order []string
	var hits []hit
	for _, st := range steps {
		if st.version <= from {
			continue
		}
		for _, it := range st.items {
			key := dottedPath(it.path)
			idx := d.findKey(it.path)
			if idx < 0 || drop[idx] {
				continue
			}
			p := byKey[key]
			if p == nil {
				arr, ok := parseStringArray(d.lines, idx)
				if !ok {
					if d.mentionsValue(idx, it.value) {
						return itemPlanning{unsafeAt: key}
					}
					continue
				}
				p = &itemPlan{arr: arr, gone: map[int]bool{}}
				byKey[key] = p
				order = append(order, key)
			}
			for i, e := range p.arr.elems {
				if e.value == it.value && !p.gone[i] {
					p.gone[i] = true
					hits = append(hits, hit{key: key, elem: i, it: it, version: st.version})
				}
			}
		}
	}

	// The selection guard: where every key of an item's selection would be
	// left empty, none of that selection's removals happen.
	var out itemPlanning
	for _, h := range hits {
		if len(h.it.selection) == 0 || !d.selectionEmpty(h.it.selection, byKey, drop) {
			continue
		}
		sel := selectionKey(h.it.selection)
		for _, g := range hits {
			if selectionKey(g.it.selection) == sel {
				delete(byKey[g.key].gone, g.elem)
				if out.held == 0 || g.version < out.held {
					out.held = g.version
				}
			}
		}
	}

	for _, key := range order {
		if p := byKey[key]; len(p.gone) > 0 {
			out.plans = append(out.plans, p)
		}
	}
	reported := map[string]bool{}
	for _, h := range hits {
		if !byKey[h.key].gone[h.elem] || reported[h.key+"\x00"+h.it.value] {
			continue
		}
		reported[h.key+"\x00"+h.it.value] = true
		out.changes = append(out.changes, Change{From: h.key, Kind: "remove-item", Item: h.it.value, Note: h.it.note})
	}
	return out
}

// selectionKey identifies a selection for grouping.
func selectionKey(sel [][]string) string {
	parts := make([]string, len(sel))
	for i, p := range sel {
		parts[i] = dottedPath(p)
	}
	return strings.Join(parts, "\x00")
}

// selectionEmpty reports whether every key of sel would be empty once the
// planned removals and drops are made: absent, an empty string, or an
// array with nothing left. A value it cannot read counts as empty, so
// the guard errs toward keeping the element.
func (d *document) selectionEmpty(sel [][]string, plans map[string]*itemPlan, drop map[int]bool) bool {
	for _, path := range sel {
		if p := plans[dottedPath(path)]; p != nil {
			if len(p.remaining()) > 0 {
				return false
			}
			continue
		}
		idx := d.findKey(path)
		if idx < 0 || drop[idx] {
			continue
		}
		rhs := strings.TrimSpace(stripInlineComment(d.metas[idx].rhs))
		if strings.HasPrefix(rhs, "[") {
			if arr, ok := parseStringArray(d.lines, idx); ok && len(arr.elems) > 0 {
				return false
			}
			continue
		}
		// A string is empty only when it decodes to "", as
		// ComponentsConfig.Configured reads it, untrimmed (v1.49.2 R3-N2).
		if empty, ok := scalarEmpty(rhs); ok && !empty {
			return false
		}
	}
	return true
}

// scalarEmpty reports whether rhs, a value with its inline comment
// removed, is a TOML string that decodes to "". ok is false for a value
// it cannot read: not a string, or a string that does not close at the
// end of rhs (a multiline string that goes on to the next lines).
func scalarEmpty(rhs string) (empty, ok bool) {
	for _, q := range []string{`"""`, "'''"} {
		if strings.HasPrefix(rhs, q) {
			// One line holds no newline to trim and no line-ending
			// backslash, so a multiline string that closes on it is
			// empty only with nothing between its delimiters.
			return len(rhs) == 2*len(q), len(rhs) >= 2*len(q) && strings.HasSuffix(rhs, q)
		}
	}
	if rhs == "" || (rhs[0] != '"' && rhs[0] != '\'') || closingQuote(rhs, 0) != len(rhs)-1 {
		return false, false
	}
	// Every escape decodes to at least one character, so only a bare
	// pair of quotes decodes to "".
	return len(rhs) == 2, true
}

// apply makes the planned edit. Lines are rewritten in place or added to
// drop, never removed here, so every index the plan holds stays valid
// until the caller's removeIndices. An array left empty loses its whole
// key. A multiline array loses just the lines of the dropped elements
// when each sits on a line of its own together with the comma that
// follows it (or no comma follows it); otherwise, as with a comma at the
// start of the next element's line (v1.49.2 M1), the value is rewritten
// on the key line, keeping every remaining token as written.
func (p *itemPlan) apply(d *document, drop map[int]bool) {
	keep := p.remaining()
	if len(keep) == 0 {
		for i := p.arr.idx; i <= p.arr.last; i++ {
			drop[i] = true
		}
		return
	}
	if p.arr.idx != p.arr.last {
		alone := true
		for i := range p.gone {
			e := p.arr.elems[i]
			if e.line == p.arr.idx || e.line == p.arr.last || !aloneOnLine(d.lines[e.line], e) ||
				(e.commaLine >= 0 && e.commaLine != e.line) {
				alone = false
				break
			}
		}
		if alone {
			for i := range p.gone {
				drop[p.arr.elems[i].line] = true
			}
			return
		}
	}
	// The key line keeps everything up to and including its '[' as
	// written; a comment after the '[' goes with the rewritten lines.
	line := d.lines[p.arr.idx]
	eq := strings.IndexByte(line, '=')
	open := eq + 1 + strings.IndexByte(line[eq+1:], '[')
	d.lines[p.arr.idx] = line[:open+1] + strings.Join(keep, ", ") + "]" + p.arr.tail
	for i := p.arr.idx + 1; i <= p.arr.last; i++ {
		drop[i] = true
	}
}

// aloneOnLine reports whether e is the only thing on its line apart from
// spaces, one trailing comma and a comment.
func aloneOnLine(line string, e arrayElem) bool {
	if strings.TrimSpace(line[:e.start]) != "" {
		return false
	}
	after := strings.TrimSpace(line[e.end:])
	after = strings.TrimSpace(strings.TrimPrefix(after, ","))
	return after == "" || after[0] == '#'
}
