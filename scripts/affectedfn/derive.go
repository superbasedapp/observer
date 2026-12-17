package main

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/codeintel"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse"
	"github.com/marmutapp/superbased-observer/internal/codeintel/parse/treesitter"
)

// derive.go finds the functions a fix changed and traces up from them to
// the public functions of the published package. Parsing is the in-tree
// tree-sitter backend (pure Go over wasm): no package code is run, and no
// Node or Python is needed.

// jsExtraQuery adds the shapes the indexer's query does not extract:
// function assignments (exports.x =, module.exports =, A.prototype.m =,
// A.m =), object-literal and class-field functions, and construction
// (new X()) as a call of X.
const jsExtraQuery = jsShared + `
(field_definition property: (property_identifier) @name value: [(function_expression) (arrow_function)]) @definition.method`

// jsShared are the shapes both grammars spell the same way.
const jsShared = `(assignment_expression left: (member_expression) @name right: [(function_expression) (arrow_function)]) @definition.function
(assignment_expression left: (identifier) @name right: [(function_expression) (arrow_function)]) @definition.function
(pair key: (property_identifier) @name value: [(function_expression) (arrow_function)]) @definition.method
(new_expression constructor: (identifier) @name) @reference.call
(new_expression constructor: (member_expression property: (property_identifier) @name)) @reference.call`

// tsExtraQuery adds arrow-function constants and class fields holding a
// function, in the TypeScript grammar's spelling.
const tsExtraQuery = jsShared + `
(variable_declarator name: (identifier) @name value: [(arrow_function) (function_expression)]) @definition.function
(public_field_definition name: (property_identifier) @name value: [(function_expression) (arrow_function)]) @definition.method`

// newParser builds the parser with the extra queries.
func newParser() (parse.Parser, error) {
	p, warnings := treesitter.NewWithQueries(map[codeintel.Language]string{
		parse.LangJavaScript: jsExtraQuery, parse.LangJSX: jsExtraQuery,
		parse.LangTypeScript: tsExtraQuery, parse.LangTSX: tsExtraQuery,
	})
	for _, l := range []codeintel.Language{parse.LangPython, parse.LangJavaScript, parse.LangTypeScript} {
		if p.Capabilities(l) == (codeintel.LanguageCapability{}) {
			return nil, fmt.Errorf("affectedfn: no parser for %s: %v", l, warnings)
		}
	}
	return p, nil
}

// languageOf returns a source file's language for eco, or false for a file
// the pipeline does not read.
func languageOf(eco, p string) (codeintel.Language, bool) {
	lower := strings.ToLower(p)
	if strings.HasSuffix(lower, ".d.ts") || strings.HasSuffix(lower, ".min.js") || strings.HasSuffix(lower, ".bundle.js") {
		return "", false
	}
	lang, ok := parse.LanguageForPath(p)
	if !ok {
		return "", false
	}
	switch eco {
	case "PyPI":
		return lang, lang == parse.LangPython && !strings.HasSuffix(lower, ".pyi")
	case "npm":
		switch lang {
		case parse.LangJavaScript, parse.LangJSX, parse.LangTypeScript, parse.LangTSX:
			return lang, true
		}
	}
	return "", false
}

// skipDirRE matches paths that are not the package's code.
var skipDirRE = regexp.MustCompile(`(^|/)(tests?|__tests__|testing|spec|specs|docs?|examples?|samples?|benchmarks?|bench|fixtures?|node_modules|\.github|scripts|coverage|e2e)(/|$)|(^|/)(test_[^/]*|[^/]*_test|conftest|setup|noxfile|tasks)\.py$|\.(test|spec)\.[cm]?[jt]sx?$`)

// sourceFilter returns the keep function for eco's source files.
func sourceFilter(eco string) func(string) bool {
	return func(p string) bool {
		if strings.HasSuffix(p, "package.json") && eco == "npm" {
			return true
		}
		if _, ok := languageOf(eco, p); !ok {
			return false
		}
		return !skipDirRE.MatchString(p)
	}
}

// unit is one function, method or class of one file.
type unit struct {
	File      string
	Name      string // qualified: Class.method, outer.inner
	Short     string // the last segment, what a call names
	Kind      string
	StartByte int
	EndByte   int
	StartLine int
	EndLine   int
	Parent    int // index in the file's units, -1 at top level
	Public    bool
	Attribute string
	Modules   []string
}

// fileUnits is one parsed file.
type fileUnits struct {
	Lang  codeintel.Language
	Src   string
	Units []unit
	Calls []codeintel.CallSite
}

// jsNameRewrites normalizes an assignment's left side to a qualified name.
var jsNameRewrites = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`^module\.exports$`), "default"},
	{regexp.MustCompile(`^(?:module\.)?exports\.`), ""},
	{regexp.MustCompile(`\.prototype\.`), "."},
	{regexp.MustCompile(`^this\.`), ""},
}

// parseFile parses src and qualifies each unit's name by containment.
func parseFile(ctx context.Context, p parse.Parser, file, src string, lang codeintel.Language) (fileUnits, error) {
	res, err := p.Parse(ctx, []byte(src), lang, file)
	if err != nil {
		return fileUnits{}, err
	}
	nodes := res.Nodes
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].StartByte != nodes[j].StartByte {
			return nodes[i].StartByte < nodes[j].StartByte
		}
		return nodes[i].EndByte > nodes[j].EndByte
	})
	fu := fileUnits{Lang: lang, Src: src, Calls: res.Calls}
	var stack []int
	for _, n := range nodes {
		switch n.Kind {
		case "function", "method", "class":
		default:
			continue
		}
		for len(stack) > 0 && fu.Units[stack[len(stack)-1]].EndByte <= n.StartByte {
			stack = stack[:len(stack)-1]
		}
		parent := -1
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		name := n.Name
		for _, r := range jsNameRewrites {
			name = r.re.ReplaceAllString(name, r.repl)
		}
		if parent >= 0 && !strings.Contains(n.Name, ".") {
			name = fu.Units[parent].Name + "." + name
		} else if parent >= 0 && strings.HasPrefix(n.Name, "this.") {
			name = fu.Units[parent].Name + "." + name
		}
		short := name[strings.LastIndex(name, ".")+1:]
		fu.Units = append(fu.Units, unit{File: file, Name: name, Short: short, Kind: n.Kind,
			StartByte: n.StartByte, EndByte: n.EndByte, StartLine: n.StartLine, EndLine: n.EndLine, Parent: parent})
		stack = append(stack, len(fu.Units)-1)
	}
	if lang != parse.LangPython {
		addFactoryUnits(&fu, file)
	}
	// Re-resolve each call's enclosing unit against the units kept.
	for i := range fu.Calls {
		fu.Calls[i].Enclosing = innermost(fu.Units, fu.Calls[i].StartByte)
	}
	return fu, nil
}

// factoryRE finds a top-level binding made by calling a function, the way
// npm packages build exported commands: export const extract =
// makeCommand(...), and its compiled form exports.extract = (0,
// m.makeCommand)(...). The match ends at the call's opening parenthesis.
var factoryRE = regexp.MustCompile(`(?m)^(?:export\s+)?(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)|(?:module\.)?exports\.([A-Za-z_$][\w$]*))\s*=\s*(?:\(0,\s*)?[A-Za-z_$][\w$.]*\)?\s*\(`)

var jsIdentRE = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// addFactoryUnits adds a unit for each top-level binding made by a call
// whose arguments hold code to trace through (a function written in place,
// or a function of this file passed by name), so the binding is a public
// entry an app calls: tar's extract is makeCommand(extractFileSync,
// extractFile, ...). The functions passed by name become calls from it.
// A binding with nothing to trace through (Symbol("x"), require("y")) adds
// nothing, so the public surface is not padded with constants.
func addFactoryUnits(fu *fileUnits, file string) {
	top := map[string]bool{}
	for _, u := range fu.Units {
		if u.Parent == -1 {
			top[u.Name] = true
		}
	}
	for _, m := range factoryRE.FindAllStringSubmatchIndex(fu.Src, -1) {
		name := ""
		for _, g := range []int{2, 4} {
			if m[g] >= 0 {
				name = fu.Src[m[g]:m[g+1]]
			}
		}
		if name == "" || top[name] || innermost(fu.Units, m[0]) >= 0 {
			continue
		}
		end := callEnd(fu.Src, m[1]-1)
		if end < 0 {
			continue
		}
		args := fu.Src[m[1]:end]
		var refs []codeintel.CallSite
		for _, id := range jsIdentRE.FindAllStringIndex(args, -1) {
			if w := args[id[0]:id[1]]; top[w] && w != name {
				off := m[1] + id[0]
				refs = append(refs, codeintel.CallSite{Name: w, RawText: w, StartByte: off,
					StartLine: 1 + strings.Count(fu.Src[:off], "\n")})
			}
		}
		if len(refs) == 0 && !strings.Contains(args, "=>") && !strings.Contains(args, "function") {
			continue
		}
		line := 1 + strings.Count(fu.Src[:m[0]], "\n")
		fu.Units = append(fu.Units, unit{File: file, Name: name, Short: name, Kind: "function",
			StartByte: m[0], EndByte: end, StartLine: line, EndLine: line + strings.Count(fu.Src[m[0]:end], "\n"), Parent: -1})
		fu.Calls = append(fu.Calls, refs...)
		top[name] = true
	}
}

// callEnd is the offset just past the parenthesis that closes the one at
// open, skipping strings, or -1 within maxFactoryCall bytes.
func callEnd(src string, open int) int {
	const maxFactoryCall = 64 << 10
	depth := 0
	for i := open; i < len(src) && i < open+maxFactoryCall; i++ {
		switch c := src[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '"', '\'', '`':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		}
	}
	return -1
}

// innermost is the index of the innermost unit containing off, or -1.
func innermost(units []unit, off int) int {
	best := -1
	for i, u := range units {
		if u.StartByte <= off && off < u.EndByte && (best < 0 || u.StartByte >= units[best].StartByte) {
			best = i
		}
	}
	return best
}

var (
	pyCommentRE  = regexp.MustCompile(`(?m)#.*$`)
	pyDocRE      = regexp.MustCompile(`(?s)("""|''').*?("""|''')`)
	jsLineRE     = regexp.MustCompile(`(?m)//.*$`)
	jsBlockRE    = regexp.MustCompile(`(?s)/\*.*?\*/`)
	spaceRE      = regexp.MustCompile(`\s+`)
	assignNameRE = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]*)?=[^=]`)
)

// ownText is the unit's text with its nested units cut out, comments
// stripped and spacing collapsed: what "its own body changed" compares.
func ownText(fu fileUnits, i int) string {
	u := fu.Units[i]
	var b strings.Builder
	at := u.StartByte
	for j, c := range fu.Units {
		if c.Parent == i && c.Kind != "class" {
			b.WriteString(fu.Src[at:min(c.StartByte, u.EndByte)])
			at = max(at, c.EndByte)
			_ = j
		}
	}
	if at < u.EndByte {
		b.WriteString(fu.Src[at:u.EndByte])
	}
	return normalizeCode(fu.Lang, b.String())
}

func normalizeCode(lang codeintel.Language, s string) string {
	if lang == parse.LangPython {
		s = pyDocRE.ReplaceAllString(s, "")
		s = pyCommentRE.ReplaceAllString(s, "")
	} else {
		s = jsBlockRE.ReplaceAllString(s, "")
		s = jsLineRE.ReplaceAllString(s, "")
	}
	return strings.TrimSpace(spaceRE.ReplaceAllString(s, " "))
}

// moduleLevel is a file's text outside every top-level unit.
func moduleLevel(fu fileUnits) []string {
	var b strings.Builder
	at := 0
	for _, u := range fu.Units {
		if u.Parent == -1 && u.StartByte >= at {
			b.WriteString(fu.Src[at:u.StartByte])
			at = u.EndByte
		}
	}
	b.WriteString(fu.Src[min(at, len(fu.Src)):])
	return strings.Split(b.String(), "\n")
}

// sink is one function a fix changed.
type sink struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Change string `json:"change"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// ignoredNames are module-level names whose change says nothing.
var ignoredNames = map[string]bool{"__version__": true, "VERSION": true, "version": true, "__all__": true, "exports": true, "module": true}

// changedUnits compares one file's before and after and returns its sinks.
func changedUnits(ctx context.Context, p parse.Parser, eco string, f changedFile) ([]sink, error) {
	lang, ok := languageOf(eco, f.Path)
	if !ok || f.Before == "" {
		return nil, nil
	}
	before, err := parseFile(ctx, p, f.Path, f.Before, lang)
	if err != nil {
		return nil, err
	}
	after, err := parseFile(ctx, p, f.Path, f.After, lang)
	if err != nil {
		return nil, err
	}
	afterBy := map[string]int{}
	for i, u := range after.Units {
		if _, dup := afterBy[u.Name]; !dup {
			afterBy[u.Name] = i
		}
	}
	var out []sink
	for i, u := range before.Units {
		if u.Kind == "class" {
			continue
		}
		bt := ownText(before, i)
		j, ok := afterBy[u.Name]
		switch {
		case !ok:
			out = append(out, sink{Name: u.Name, File: f.Path, Change: "removed", Before: before.Src[u.StartByte:u.EndByte]})
		case ownText(after, j) != bt:
			out = append(out, sink{Name: u.Name, File: f.Path, Change: "body_changed",
				Before: before.Src[u.StartByte:u.EndByte], After: after.Src[after.Units[j].StartByte:after.Units[j].EndByte]})
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	// No function body changed: a module-level name (a pattern, a table)
	// may have. Functions that use a changed name are the sinks.
	names := changedModuleNames(moduleLevel(before), moduleLevel(after))
	for i, u := range before.Units {
		if u.Kind == "class" {
			continue
		}
		body := before.Src[u.StartByte:u.EndByte]
		for n := range names {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\b`).MatchString(body) {
				out = append(out, sink{Name: u.Name, File: f.Path, Change: "uses_changed_name:" + n, Before: body})
				_ = i
				break
			}
		}
	}
	return out, nil
}

// changedModuleNames returns the names assigned on module-level lines that
// differ between before and after.
func changedModuleNames(before, after []string) map[string]bool {
	count := func(lines []string) map[string]int {
		m := map[string]int{}
		for _, l := range lines {
			m[strings.TrimSpace(l)]++
		}
		return m
	}
	b, a := count(before), count(after)
	names := map[string]bool{}
	for _, side := range []struct {
		lines []string
		other map[string]int
	}{{before, a}, {after, b}} {
		for _, l := range side.lines {
			t := strings.TrimSpace(l)
			if t == "" || side.other[t] > 0 {
				continue
			}
			if m := assignNameRE.FindStringSubmatch(l); m != nil && !ignoredNames[m[1]] {
				names[m[1]] = true
			}
		}
	}
	return names
}

// changedSourceFiles compares two releases' files and returns those that
// differ (or were removed), with notes.
func changedSourceFiles(eco string, last, fixed archiveFiles) ([]changedFile, []string) {
	keep := sourceFilter(eco)
	var out []changedFile
	var notes []string
	differ := 0
	for _, p := range last.Paths() {
		if _, ok := languageOf(eco, p); !ok || !keep(p) {
			continue
		}
		b := string(last.Files[p])
		a, present := fixed.Files[p]
		if present && string(a) == b {
			continue
		}
		differ++
		if len(out) >= maxSourceFiles {
			continue
		}
		out = append(out, changedFile{Path: p, Before: b, After: string(a)})
	}
	if differ > maxSourceFiles {
		notes = append(notes, fmt.Sprintf("the releases differ in %d source files; only the first %d were compared", differ, maxSourceFiles))
	}
	return out, notes
}

// pkgIndex is the published release's code: every unit, the call graph by
// name, and the public surface.
type pkgIndex struct {
	Files   map[string]fileUnits
	Order   []string
	Surface int
	Notes   []string
}

// unitRef names one unit of the index.
type unitRef struct {
	File string
	I    int
}

// buildIndex parses every source file of the release.
//
// Files named like a changed file (first) are parsed before the rest, and
// the rest smallest first, within maxIndexFiles and maxIndexBytes: parsing
// runs in wasm, and a package that ships large compiled bundles (next)
// would otherwise take many minutes. What the caps leave out is noted. The
// caps are sizes, not times, so a record does not depend on the machine.
func buildIndex(ctx context.Context, p parse.Parser, eco, pkg string, rel archiveFiles, first []string) (*pkgIndex, error) {
	ix := &pkgIndex{Files: map[string]fileUnits{}}
	keep := sourceFilter(eco)
	firstSet := map[string]bool{}
	for _, f := range first {
		firstSet[stripExt(path.Base(f))] = true
	}
	var files []string
	for _, f := range rel.Paths() {
		if _, ok := languageOf(eco, f); ok && keep(f) {
			files = append(files, f)
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		fi, fj := firstSet[stripExt(path.Base(files[i]))], firstSet[stripExt(path.Base(files[j]))]
		if fi != fj {
			return fi
		}
		return len(rel.Files[files[i]]) < len(rel.Files[files[j]])
	})
	bytesRead, skipped, skippedBytes := 0, 0, 0
	for _, f := range files {
		src := rel.Files[f]
		if len(ix.Order) >= maxIndexFiles || (bytesRead+len(src) > maxIndexBytes && !firstSet[stripExt(path.Base(f))]) {
			skipped++
			skippedBytes += len(src)
			continue
		}
		lang, _ := languageOf(eco, f)
		fu, err := parseFile(ctx, p, f, string(src), lang)
		if err != nil {
			ix.Notes = append(ix.Notes, fmt.Sprintf("%s did not parse: %v", f, err))
			continue
		}
		bytesRead += len(src)
		ix.Files[f] = fu
		ix.Order = append(ix.Order, f)
	}
	if skipped > 0 {
		ix.Notes = append(ix.Notes, fmt.Sprintf("%d source files (%d KB), the largest, were not traced: the index reads at most %d files and %d MB of source",
			skipped, skippedBytes/1024, maxIndexFiles, maxIndexBytes>>20))
	}
	sort.Strings(ix.Order)
	switch eco {
	case "PyPI":
		markPublicPython(ix)
	case "npm":
		markPublicJS(ix, pkg, rel)
	}
	// The surface is the distinct public attributes: a bundle that ships
	// the same code twice (development and production builds) counts once.
	attrs := map[string]bool{}
	for _, f := range ix.Order {
		for _, u := range ix.Files[f].Units {
			if u.Public {
				attrs[u.Attribute] = true
			}
		}
	}
	ix.Surface = len(attrs)
	return ix, nil
}

// The caps on one release index.
const (
	maxIndexFiles = 3000
	maxIndexBytes = 16 << 20
)

// locate finds a sink in the published code: the unit of the same name in
// the file whose path shares the longest suffix with the sink's (a fix
// commit's paths are the repository's, not the package's).
func (ix *pkgIndex) locate(s sink) []unitRef {
	type hit struct {
		ref   unitRef
		score int
	}
	var hits []hit
	segs := strings.Split(stripExt(s.File), "/")
	for _, f := range ix.Order {
		fsegs := strings.Split(stripExt(f), "/")
		score := 0
		for score < len(segs) && score < len(fsegs) && segs[len(segs)-1-score] == fsegs[len(fsegs)-1-score] {
			score++
		}
		for i, u := range ix.Files[f].Units {
			if u.Name == s.Name {
				hits = append(hits, hit{unitRef{f, i}, score})
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	var out []unitRef
	for _, h := range hits {
		if h.score == hits[0].score && len(out) < 3 {
			out = append(out, h.ref)
		}
	}
	return out
}

func stripExt(p string) string { return strings.TrimSuffix(p, path.Ext(p)) }

// candidate is one public unit the trace reached, with its call path.
type candidate struct {
	Ref  unitRef
	Path []string
}

// trace walks up the name-matched call graph from the sinks to the public
// units, at most maxTraceDepth calls up, and returns them nearest first,
// with notes on what it did not follow.
func (ix *pkgIndex) trace(sinks []unitRef) ([]candidate, []string) {
	callers := map[string][]unitRef{} // callee short name -> calling units
	// selfRefs: "<file>\x00<class index>\x00<short>" -> units of that class
	// that call or name this.<short> / self.<short>: such a call reaches
	// only its own class.
	selfRefs := map[string][]unitRef{}
	for _, f := range ix.Order {
		fu := ix.Files[f]
		for _, c := range fu.Calls {
			if c.Enclosing < 0 || selfCallRE.MatchString(c.RawText) {
				continue
			}
			name := c.Name
			// f.call(...), f.apply(...), f.bind(...) call f.
			if m := indirectCallRE.FindStringSubmatch(c.RawText); m != nil {
				name = m[1]
			}
			callers[name] = append(callers[name], unitRef{f, c.Enclosing})
		}
		for i := range fu.Units {
			cls := classOf(fu, i)
			if cls < 0 {
				continue
			}
			for _, m := range selfRefRE.FindAllStringSubmatch(ownText(fu, i), -1) {
				k := fmt.Sprintf("%s\x00%d\x00%s", f, cls, m[2])
				selfRefs[k] = append(selfRefs[k], unitRef{f, i})
			}
		}
	}
	type item struct {
		ref  unitRef
		path []string
	}
	seen := map[unitRef]bool{}
	var queue []item
	for _, s := range sinks {
		if !seen[s] {
			seen[s] = true
			queue = append(queue, item{s, []string{ix.Files[s.File].Units[s.I].Name}})
		}
	}
	var out []candidate
	var notes []string
	noted := map[string]bool{}
	for len(queue) > 0 && len(seen) < maxTraceUnits {
		it := queue[0]
		queue = queue[1:]
		u := ix.Files[it.ref.File].Units[it.ref.I]
		if u.Public {
			out = append(out, candidate{Ref: it.ref, Path: it.path})
		}
		if len(it.path) > maxTraceDepth {
			continue
		}
		var up []unitRef
		// A constructor is called through its class's name, never by its
		// own (every subclass's super().__init__ names it).
		names := []string{u.Short}
		if u.Short == "__init__" || u.Short == "__new__" || u.Short == "constructor" {
			names = nil
		}
		for _, n := range names {
			// A method name called from many places (get, write, close) is
			// mostly other types' methods: a name match says nothing.
			if u.Parent >= 0 && fanIn(callers[n]) > maxMethodFanIn {
				if note := fmt.Sprintf("callers of %s were not followed: %d units call a method by that name", u.Name, fanIn(callers[n])); !noted[note] {
					noted[note] = true
					notes = append(notes, note)
				}
				continue
			}
			up = append(up, callers[n]...)
		}
		fu := ix.Files[it.ref.File]
		if u.Parent >= 0 && fu.Units[u.Parent].Kind != "class" {
			// A nested function is called by the function it sits in.
			up = append(up, unitRef{it.ref.File, u.Parent})
		}
		if u.Parent >= 0 && fu.Units[u.Parent].Kind == "class" {
			// A method is reached through its own class (this.m) and by
			// whoever has an instance: the class itself.
			up = append(up, selfRefs[fmt.Sprintf("%s\x00%d\x00%s", it.ref.File, u.Parent, u.Short)]...)
			up = append(up, unitRef{it.ref.File, u.Parent})
		}
		for _, r := range up {
			if seen[r] {
				continue
			}
			seen[r] = true
			name := ix.Files[r.File].Units[r.I].Name
			queue = append(queue, item{r, append([]string{name}, it.path...)})
		}
	}
	return out, notes
}

// fanIn counts the distinct units in refs.
func fanIn(refs []unitRef) int {
	seen := map[unitRef]bool{}
	for _, r := range refs {
		seen[r] = true
	}
	return len(seen)
}

// selfCallRE matches a call through this, self or super; selfRefRE finds each
// this.<name> or self.<name> in a unit's own text.
var (
	selfCallRE     = regexp.MustCompile(`^\s*(this|self|super\(\)|super)\.`)
	indirectCallRE = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\.(?:call|apply|bind)\s*\(`)
	selfRefRE      = regexp.MustCompile(`\b(this|self)\.([A-Za-z_$][\w$]*)`)
)

// classOf is the index of the class unit i is a member of, or -1.
func classOf(fu fileUnits, i int) int {
	for p := fu.Units[i].Parent; p >= 0; p = fu.Units[p].Parent {
		if fu.Units[p].Kind == "class" {
			return p
		}
	}
	return -1
}

// dedupeCandidates folds candidates with the same attribute (the same code
// built twice, as CommonJS and as ES modules): their modules united, the
// first (nearest) path kept.
func dedupeCandidates(in []candidate, ix *pkgIndex) []candidate {
	at := map[string]int{}
	var out []candidate
	for _, c := range in {
		u := ix.Files[c.Ref.File].Units[c.Ref.I]
		if i, ok := at[u.Attribute]; ok {
			o := ix.Files[out[i].Ref.File].Units[out[i].Ref.I]
			if len(u.Modules) > 0 && strings.Join(o.Modules, ",") != strings.Join(sortedSet(append(o.Modules, u.Modules...)), ",") {
				ix.Files[out[i].Ref.File].Units[out[i].Ref.I].Modules = sortedSet(append(o.Modules, u.Modules...))
			}
			continue
		}
		at[u.Attribute] = len(out)
		out = append(out, c)
	}
	return out
}

// Trace caps.
const (
	maxTraceDepth = 6
	// maxMethodFanIn is how many calling units a method name may have
	// before a name match is not followed.
	maxMethodFanIn = 25
	maxTraceUnits  = 4000
)
