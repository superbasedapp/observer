package toolsearch

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode"
)

// This file reimplements the gateway's search index (the gateway's
// internal/mcpgw/toolsearch, which this tool may not import) rule for rule:
// the same terms, the same score table, the same tie-break, k bounds and
// per-hit byte cap. TestToolSearchTraceMatchesGwbench in the gateway checks
// that both answer the committed trace identically.

// Search bounds (the gateway's).
const (
	DefaultK       = 5
	MaxK           = 20
	MaxResultBytes = 8192
)

// OmittedSchema is the input schema a hit carries when its own does not fit
// MaxResultBytes.
const OmittedSchema = `{"type":"object","description":"schema omitted: too large; call the tool with call_tool and read its error"}`

// Hit is one search_tools result entry.
type Hit struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Truncated   bool            `json:"truncated,omitempty"`
}

// Index is a search index over descriptors.
type Index struct {
	entries []entry
}

type entry struct {
	d          Descriptor
	nameLower  string
	nameTokens []string
	title      []string
	desc       map[string]bool
	props      [][]string
}

// NewIndex indexes ds (first of a repeated name wins; nameless skipped),
// sorted by name.
func NewIndex(ds []Descriptor) *Index {
	seen := map[string]bool{}
	ix := &Index{}
	for _, d := range ds {
		if d.Name == "" || seen[d.Name] {
			continue
		}
		seen[d.Name] = true
		e := entry{d: d, nameLower: strings.ToLower(d.Name), nameTokens: identTokens(d.Name), title: textTokens(d.Title), desc: map[string]bool{}}
		for _, t := range textTokens(d.Description) {
			e.desc[t] = true
		}
		for _, k := range propertyKeys(d.InputSchema) {
			if toks := identTokens(k); len(toks) > 0 {
				e.props = append(e.props, toks)
			}
		}
		ix.entries = append(ix.entries, e)
	}
	sort.Slice(ix.entries, func(i, j int) bool { return ix.entries[i].d.Name < ix.entries[j].d.Name })
	return ix
}

// Search returns at most k hits among the visible names, by score
// descending then name ascending; an empty query lists visible names in
// order; score 0 is dropped for a non-empty query.
func (ix *Index) Search(query string, k int, visible map[string]bool) []Hit {
	switch {
	case k <= 0:
		k = DefaultK
	case k > MaxK:
		k = MaxK
	}
	out := []Hit{}
	if len(visible) == 0 {
		return out
	}
	terms := queryTerms(query)
	type scored struct {
		e     *entry
		score int
	}
	var cands []scored
	for i := range ix.entries {
		e := &ix.entries[i]
		if !visible[e.d.Name] {
			continue
		}
		s := 0
		if len(terms) > 0 {
			if s = score(e, terms); s == 0 {
				continue
			}
		}
		cands = append(cands, scored{e, s})
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
	if len(cands) > k {
		cands = cands[:k]
	}
	for _, c := range cands {
		out = append(out, capHit(Hit{Name: c.e.d.Name, Description: c.e.d.Description, InputSchema: c.e.d.InputSchema}))
	}
	return out
}

// ResultJSON is the search_tools answer text: {"tools":[hits]} (+ "note").
func ResultJSON(hits []Hit, note string) []byte {
	if hits == nil {
		hits = []Hit{}
	}
	b, err := json.Marshal(struct {
		Tools []Hit  `json:"tools"`
		Note  string `json:"note,omitempty"`
	}{hits, note})
	if err != nil {
		return []byte(`{"tools":[]}`)
	}
	return b
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

func textTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !isWordRune(r) })
}

func identTokens(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return !isWordRune(r) }) {
		rs := []rune(part)
		start := 0
		for i := 1; i < len(rs); i++ {
			prev, cur := rs[i-1], rs[i]
			if !unicode.IsUpper(cur) {
				continue
			}
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && i+1 < len(rs) && unicode.IsLower(rs[i+1])) {
				out = append(out, strings.ToLower(string(rs[start:i])))
				start = i
			}
		}
		out = append(out, strings.ToLower(string(rs[start:])))
	}
	return out
}

func propertyKeys(schema json.RawMessage) []string {
	if len(schema) == 0 {
		return nil
	}
	var top struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(schema, &top) != nil {
		return nil
	}
	keys := make([]string, 0, len(top.Properties))
	for k := range top.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func queryTerms(q string) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range textTokens(q) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// score sums, per term: name (6 exact token / 3 token prefix / 2 whole-name
// substring, first tier wins), title (2 per equal token), description (1
// once), properties (2 per top-level key with an equal token).
func score(e *entry, terms []string) int {
	total := 0
	for _, term := range terms {
		switch {
		case count(e.nameTokens, term) > 0:
			total += 6
		case anyPrefix(e.nameTokens, term):
			total += 3
		case strings.Contains(e.nameLower, term):
			total += 2
		}
		total += 2 * count(e.title, term)
		if e.desc[term] {
			total++
		}
		for _, toks := range e.props {
			if count(toks, term) > 0 {
				total += 2
			}
		}
	}
	return total
}

func count(toks []string, term string) int {
	n := 0
	for _, t := range toks {
		if t == term {
			n++
		}
	}
	return n
}

func anyPrefix(toks []string, term string) bool {
	for _, t := range toks {
		if strings.HasPrefix(t, term) {
			return true
		}
	}
	return false
}

func hitSize(h Hit) int {
	b, err := json.Marshal(h)
	if err != nil {
		return MaxResultBytes + 1
	}
	return len(b)
}

// capHit: as is; else trim the description; else the placeholder schema
// (then trim the description); else the name alone.
func capHit(h Hit) Hit {
	if hitSize(h) <= MaxResultBytes {
		return h
	}
	h.Truncated = true
	if out, ok := trimDescription(h); ok {
		return out
	}
	h.InputSchema = json.RawMessage(OmittedSchema)
	if hitSize(h) <= MaxResultBytes {
		return h
	}
	if out, ok := trimDescription(h); ok {
		return out
	}
	h.Description = ""
	return h
}

func trimDescription(h Hit) (Hit, bool) {
	rs := []rune(h.Description)
	fits := func(n int) bool {
		c := h
		c.Description = string(rs[:n])
		return hitSize(c) <= MaxResultBytes
	}
	if !fits(0) {
		return h, false
	}
	lo, hi := 0, len(rs)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	h.Description = string(rs[:lo])
	return h, true
}
