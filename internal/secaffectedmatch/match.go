package secaffectedmatch

import (
	"path"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/secreach"
)

// Lang is a file's language family.
type Lang string

// The languages.
const (
	JS     Lang = "js"
	Python Lang = "python"
)

// File is one app file and its parse (with ExtraQueries).
type File struct {
	// Path is project-relative, forward slashes.
	Path   string
	Lang   Lang
	Src    []byte
	Parsed Parsed
}

// Target is one advisory's function list for one package.
type Target struct {
	// Ecosystem is "npm" or "PyPI".
	Ecosystem string
	Package   string
	Imports   []secaffected.Import
}

// Verdict is the matcher's answer.
type Verdict string

// The verdicts.
const (
	// Called: the app calls a listed function (Result.Hit says where).
	Called Verdict = "called"
	// NoCallFound: the app imports the package and no call to a listed
	// function was found. Never "not affected".
	NoCallFound Verdict = "no_call_found"
	// NotImported: no file in scope imports the package.
	NotImported Verdict = "not_imported"
)

// Hit is one call to a listed function.
type Hit struct {
	File string
	Line int
	// Function is the listed function as the app reaches it
	// ("yaml.load", "tar.extract", "pkg.Parser.parse").
	Function string
	// In is the app function the call sits in ("" at the top level).
	In   string
	Test bool
}

// Result is one target's answer.
type Result struct {
	Verdict Verdict
	// Hit is the first call (a non-test one when there is one).
	Hit Hit
	// TestsOnly: every call (Called) or every import (NoCallFound) is in
	// a test file.
	TestsOnly bool
}

// ref is something a name in the app refers to: a package module and an
// attribute path inside it, or (JavaScript) an app file and a path.
type ref struct {
	local string // an app file (JavaScript only); "" for a package
	spec  string // a package specifier (npm) or dotted module (Python)
	path  []string
}

func (r ref) with(more []string) ref {
	p := make([]string, 0, len(r.path)+len(more))
	p = append(p, r.path...)
	p = append(p, more...)
	return ref{local: r.local, spec: r.spec, path: p}
}

func (r ref) key() string { return r.local + "\x00" + r.spec + "\x00" + strings.Join(r.path, ".") }

// classInfo is one class of a file whose bases are imported.
type classInfo struct {
	name       string
	start, end int
	bases      [][]string
	refs       []ref
}

// alias is `name = a.b.c` (or a destructured entry of it).
type alias struct {
	name  string
	chain []string
}

// assign is `name = <call>` at a call site.
type assign struct {
	name string
	ch   chain
	pos  int
}

// fileInfo is what the matcher keeps per file.
type fileInfo struct {
	File
	test    bool
	binds   map[string][]ref
	exports map[string][]ref // JavaScript; "" is the whole module (module.exports = x)
	expText map[string][][]string
	stars   []ref // JavaScript: export * from; Python: from m import *
	classes []*classInfo
	aliases []alias
	assigns []assign
	// specs are the package specifiers the file imports.
	specs []string
}

func (fi *fileInfo) bind(name string, refs ...ref) bool {
	if name == "" {
		return false
	}
	added := false
	for _, r := range refs {
		dup := false
		for _, have := range fi.binds[name] {
			if have.key() == r.key() {
				dup = true
				break
			}
		}
		if !dup {
			fi.binds[name] = append(fi.binds[name], r)
			added = true
		}
	}
	return added
}

// resolvedCall is one call whose callee resolved to a package attribute.
type resolvedCall struct {
	file string
	line int
	in   string
	test bool
	ref  ref
}

// Project is the matcher's view of an app: every file's imports, names
// and calls, resolved once and then matched per target.
type Project struct {
	files   map[string]*fileInfo
	paths   []string
	pyIndex map[string][]string
	calls   []resolvedCall
}

// maxRounds bounds the passes that resolve names built from other names
// (an alias of an instance of a subclass).
const maxRounds = 4

// maxDepth bounds re-export and alias chains.
const maxDepth = 8

// NewProject reads every file's imports, names and calls.
func NewProject(files []File) *Project {
	p := &Project{files: map[string]*fileInfo{}, pyIndex: map[string][]string{}}
	for _, f := range files {
		fi := &fileInfo{File: f, binds: map[string][]ref{}, exports: map[string][]ref{}, expText: map[string][][]string{}}
		fi.test = secreach.IsTestFile(testLang(f.Lang), f.Path)
		p.files[f.Path] = fi
		p.paths = append(p.paths, f.Path)
		if f.Lang == Python {
			for _, name := range pyModuleNames(f.Path) {
				p.pyIndex[name] = append(p.pyIndex[name], f.Path)
			}
		}
	}
	sort.Strings(p.paths)
	for _, path := range p.paths {
		fi := p.files[path]
		switch fi.Lang {
		case JS:
			p.readJS(fi)
		case Python:
			p.readPython(fi)
		}
		p.readClasses(fi)
		p.readAssigns(fi)
	}
	for round := 0; round < maxRounds; round++ {
		changed := false
		for _, path := range p.paths {
			if p.resolveNames(p.files[path]) {
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, path := range p.paths {
		p.resolveCalls(p.files[path])
	}
	return p
}

func testLang(l Lang) string {
	if l == Python {
		return secreach.LangPython
	}
	return secreach.LangJS
}

// resolveNames adds the bindings of aliases, class bases and assignments
// that resolve with what is known; reports whether anything was added.
func (p *Project) resolveNames(fi *fileInfo) bool {
	changed := false
	for _, a := range fi.aliases {
		if fi.bind(a.name, p.resolveParts(fi, a.chain, -1, 0)...) {
			changed = true
		}
	}
	for _, c := range fi.classes {
		var refs []ref
		for _, b := range c.bases {
			refs = append(refs, p.resolveParts(fi, b, -1, 0)...)
		}
		if len(refs) > len(c.refs) {
			c.refs = refs
			changed = true
		}
		if fi.bind(c.name, refs...) {
			changed = true
		}
	}
	for _, a := range fi.assigns {
		if fi.bind(a.name, p.resolveChain(fi, a.ch, a.pos, 0)...) {
			changed = true
		}
	}
	return changed
}

// resolveCalls records every call whose callee resolves to a package.
func (p *Project) resolveCalls(fi *fileInfo) {
	seen := map[string]bool{}
	for _, c := range fi.Parsed.Calls {
		if c.StartByte <= 0 || c.StartByte > len(fi.Src) {
			continue
		}
		ch := readChain(fi.Src, c.StartByte, 0)
		ch.parts = append(ch.parts, c.Name)
		in := ""
		if c.Enclosing >= 0 && c.Enclosing < len(fi.Parsed.Nodes) {
			in = fi.Parsed.Nodes[c.Enclosing].Name
		}
		for _, r := range p.resolveChain(fi, ch, c.StartByte, 0) {
			for _, n := range p.normalize(r, 0) {
				k := n.key() + "\x00" + itoa(c.StartLine)
				if seen[k] {
					continue
				}
				seen[k] = true
				p.calls = append(p.calls, resolvedCall{file: fi.Path, line: c.StartLine, in: in, test: fi.test, ref: n})
			}
		}
	}
}

// resolveChain resolves a call's receiver chain (with the callee name as
// its last part) to what it refers to.
func (p *Project) resolveChain(fi *fileInfo, ch chain, pos, depth int) []ref {
	if depth > maxDepth {
		return nil
	}
	if ch.root != nil {
		var base []ref
		if spec, ok := requireSpec(ch.root, ch.args); ok {
			base = []ref{p.specRef(fi, spec)}
		} else {
			base = p.resolveChain(fi, *ch.root, pos, depth+1)
		}
		return withAll(base, ch.parts)
	}
	return p.resolveParts(fi, ch.parts, pos, depth)
}

// resolveParts resolves a dotted name: the longest prefix bound in the
// file wins; `this`, `self` and `super` inside a class refer to its
// imported base; a Python bare name may come from a star import.
func (p *Project) resolveParts(fi *fileInfo, parts []string, pos, depth int) []ref {
	if len(parts) == 0 || depth > maxDepth {
		return nil
	}
	for k := len(parts); k >= 1; k-- {
		refs := fi.binds[strings.Join(parts[:k], ".")]
		if k == 1 && selfWord(parts[0]) && pos >= 0 {
			refs = append(append([]ref(nil), refs...), fi.classAt(pos)...)
		}
		if len(refs) > 0 {
			return withAll(refs, parts[k:])
		}
	}
	if fi.Lang == Python && len(fi.stars) > 0 && !selfWord(parts[0]) {
		return withAll(fi.stars, parts)
	}
	return nil
}

func selfWord(s string) bool { return s == "this" || s == "self" || s == "super" || s == "cls" }

// classAt returns the imported bases of the innermost class around pos.
func (fi *fileInfo) classAt(pos int) []ref {
	var best *classInfo
	for _, c := range fi.classes {
		if pos >= c.start && pos < c.end && len(c.refs) > 0 && (best == nil || c.start >= best.start) {
			best = c
		}
	}
	if best == nil {
		return nil
	}
	return best.refs
}

func withAll(refs []ref, more []string) []ref {
	if len(refs) == 0 {
		return nil
	}
	out := make([]ref, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.with(more))
	}
	return out
}

// specRef is what an import specifier refers to: an app file for a
// relative JavaScript specifier, a package module otherwise.
func (p *Project) specRef(fi *fileInfo, spec string) ref {
	if fi.Lang == JS && (strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || spec == "." || spec == "..") {
		if local := p.resolveLocal(fi.Path, spec); local != "" {
			return ref{local: local}
		}
		return ref{local: "?" + spec}
	}
	return ref{spec: spec}
}

// jsLocalExts are tried in order after a relative specifier.
var jsLocalExts = []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"}

// resolveLocal finds the app file a relative JavaScript specifier names.
func (p *Project) resolveLocal(importer, spec string) string {
	base := path.Join(path.Dir(importer), spec)
	try := []string{base}
	for _, e := range jsLocalExts {
		try = append(try, base+e)
	}
	for _, e := range jsLocalExts {
		try = append(try, base+"/index"+e)
	}
	if ext := path.Ext(base); ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".jsx" {
		stem := strings.TrimSuffix(base, ext)
		for _, e := range []string{".ts", ".tsx", ".mts", ".cts"} {
			try = append(try, stem+e)
		}
	}
	for _, t := range try {
		if _, ok := p.files[t]; ok {
			return t
		}
	}
	return ""
}

// normalize follows a reference through the app's own modules until it
// names a package attribute (re-exports, `module.exports`, Python package
// `__init__` names). An app file's own definitions resolve to nothing.
func (p *Project) normalize(r ref, depth int) []ref {
	if depth > maxDepth {
		return nil
	}
	if r.local != "" {
		return p.normalizeJS(r, depth)
	}
	if r.spec == "" {
		return nil
	}
	out := []ref{r}
	full := append(strings.Split(r.spec, "."), r.path...)
	for i := len(full); i >= 1; i-- {
		mods := p.pyIndex[strings.Join(full[:i], ".")]
		if len(mods) == 0 {
			continue
		}
		rest := full[i:]
		if len(rest) == 0 {
			break
		}
		for _, m := range mods {
			fi := p.files[m]
			found := false
			for _, b := range fi.binds[rest[0]] {
				out = append(out, p.normalize(b.with(rest[1:]), depth+1)...)
				found = true
			}
			if !found {
				for _, s := range fi.stars {
					out = append(out, p.normalize(s.with(rest), depth+1)...)
				}
			}
		}
		break
	}
	return out
}

func (p *Project) normalizeJS(r ref, depth int) []ref {
	fi := p.files[r.local]
	if fi == nil || len(r.path) == 0 {
		return nil
	}
	var out []ref
	for _, w := range p.exportRefs(fi, "", depth) {
		rest := r.path
		if rest[0] == "default" {
			rest = rest[1:]
		}
		out = append(out, p.normalize(w.with(rest), depth+1)...)
	}
	for _, e := range p.exportRefs(fi, r.path[0], depth) {
		out = append(out, p.normalize(e.with(r.path[1:]), depth+1)...)
	}
	if len(out) == 0 {
		for _, s := range fi.stars {
			out = append(out, p.normalize(s.with(r.path), depth+1)...)
		}
	}
	return out
}

// exportRefs is what a JavaScript file exports under name: an export-from
// entry, or a local name it exports.
func (p *Project) exportRefs(fi *fileInfo, name string, depth int) []ref {
	out := append([]ref(nil), fi.exports[name]...)
	for _, parts := range fi.expText[name] {
		out = append(out, p.resolveParts(fi, parts, -1, depth+1)...)
	}
	return out
}

// Match answers one target for the files under scope (project-relative
// directories; empty, "" or "." is the whole project).
func (p *Project) Match(t Target, scope []string) Result {
	var hits []Hit
	for _, c := range p.calls {
		if !inScope(c.file, scope) {
			continue
		}
		if fn, ok := matches(t, c.ref); ok {
			hits = append(hits, Hit{File: c.file, Line: c.line, Function: fn, In: c.in, Test: c.test})
		}
	}
	if len(hits) > 0 {
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].Test != hits[j].Test {
				return !hits[i].Test
			}
			if hits[i].File != hits[j].File {
				return hits[i].File < hits[j].File
			}
			return hits[i].Line < hits[j].Line
		})
		return Result{Verdict: Called, Hit: hits[0], TestsOnly: hits[0].Test}
	}
	nonTest, test := false, false
	for _, path := range p.paths {
		fi := p.files[path]
		if !inScope(path, scope) || fi.Lang != ecoLang(t.Ecosystem) {
			continue
		}
		for _, s := range fi.specs {
			if importsPackage(t, s) {
				if fi.test {
					test = true
				} else {
					nonTest = true
				}
			}
		}
	}
	switch {
	case nonTest:
		return Result{Verdict: NoCallFound}
	case test:
		return Result{Verdict: NoCallFound, TestsOnly: true}
	}
	return Result{Verdict: NotImported}
}

func ecoLang(eco string) Lang {
	if eco == "PyPI" {
		return Python
	}
	return JS
}

func inScope(file string, scope []string) bool {
	if len(scope) == 0 {
		return true
	}
	for _, d := range scope {
		if d == "" || d == "." || strings.HasPrefix(file, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

// matches reports whether a resolved package reference is one of the
// target's listed functions, and how to name it.
func matches(t Target, r ref) (string, bool) {
	if r.local != "" || r.spec == "" {
		return "", false
	}
	if t.Ecosystem == "PyPI" {
		full := r.spec
		if len(r.path) > 0 {
			full += "." + strings.Join(r.path, ".")
		}
		for _, im := range t.Imports {
			for _, m := range im.Modules {
				if full == m+"."+im.Attribute {
					return full, true
				}
			}
		}
		return "", false
	}
	names := jsNames(r.path)
	for _, im := range t.Imports {
		for _, m := range im.Modules {
			if r.spec != m {
				continue
			}
			for _, n := range names {
				if n == im.Attribute {
					if n == "default" {
						return m, true
					}
					return m + "." + n, true
				}
			}
		}
	}
	return "", false
}

// jsNames are the export names a JavaScript path can stand for: a default
// import or require() of the whole module is the default export, and a
// path through `default` also reads without it (CommonJS interop).
func jsNames(path []string) []string {
	if len(path) == 0 {
		return []string{"default"}
	}
	out := []string{strings.Join(path, ".")}
	if path[0] == "default" && len(path) > 1 {
		out = append(out, strings.Join(path[1:], "."))
	}
	return out
}

// importsPackage reports whether an import specifier is the target's
// package (or one of its listed modules).
func importsPackage(t Target, spec string) bool {
	if t.Ecosystem == "PyPI" {
		top := spec
		if i := strings.IndexByte(top, '.'); i >= 0 {
			top = top[:i]
		}
		if top == "" {
			return false
		}
		if top == strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(t.Package)) {
			return true
		}
		for _, im := range t.Imports {
			for _, m := range im.Modules {
				mt := m
				if i := strings.IndexByte(mt, '.'); i >= 0 {
					mt = mt[:i]
				}
				if mt == top {
					return true
				}
			}
		}
		return false
	}
	if spec == t.Package || strings.HasPrefix(spec, t.Package+"/") {
		return true
	}
	for _, im := range t.Imports {
		for _, m := range im.Modules {
			if spec == m {
				return true
			}
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
