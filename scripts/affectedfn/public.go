package main

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// public.go decides which units an app can call and from which modules:
// the public surface the trace stops at and the bar counts. It reads
// source text and package.json only, never runs anything. The reviewers
// check each candidate, so this errs towards listing.

var pyIdentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// pyModule turns a file path into its import path, or "" for a file an app
// does not import (a script, or a path that is not a package).
func pyModule(p string) string {
	p = strings.TrimSuffix(p, ".py")
	for _, pre := range []string{"src/", "lib/"} {
		p = strings.TrimPrefix(p, pre)
	}
	segs := strings.Split(p, "/")
	if segs[len(segs)-1] == "__init__" {
		segs = segs[:len(segs)-1]
	}
	if len(segs) == 0 {
		return ""
	}
	for _, s := range segs {
		if !pyIdentRE.MatchString(s) {
			return ""
		}
	}
	return strings.Join(segs, ".")
}

// pyPrivateModule reports a module with a segment an app is not meant to
// import (a leading underscore).
func pyPrivateModule(m string) bool {
	for _, s := range strings.Split(m, ".") {
		if strings.HasPrefix(s, "_") {
			return true
		}
	}
	return false
}

var (
	pyFromImportRE = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([.\w]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)`)
	pyAllRE        = regexp.MustCompile(`(?s)__all__\s*(?::[^=]*)?[+]?=\s*[\[(]([^\])]*)[\])]`)
	pyQuotedRE     = regexp.MustCompile(`['"]([A-Za-z_][A-Za-z0-9_]*)['"]`)
)

// pyReexports reads the names a module re-exports from other modules of
// the package (source module -> names): every "from .x import a" of a
// package __init__, and those of any other module that lists them in
// __all__ or re-exports explicitly (a as a). A renamed import (a as b) is
// not followed.
func pyReexports(src, mod string, isInit bool) map[string][]string {
	all := map[string]bool{}
	for _, m := range pyAllRE.FindAllStringSubmatch(src, -1) {
		for _, q := range pyQuotedRE.FindAllStringSubmatch(m[1], -1) {
			all[q[1]] = true
		}
	}
	pkg := mod
	if !isInit {
		pkg = ""
		if i := strings.LastIndex(mod, "."); i >= 0 {
			pkg = mod[:i]
		}
	}
	root := strings.Split(mod, ".")[0]
	out := map[string][]string{}
	for _, m := range pyFromImportRE.FindAllStringSubmatch(src, -1) {
		if !strings.HasPrefix(m[1], ".") && m[1] != root && !strings.HasPrefix(m[1], root+".") {
			continue
		}
		srcMod := resolvePyRelative(pkg, m[1])
		for _, part := range strings.Split(strings.Trim(m[2], "() \t\r"), ",") {
			part = strings.TrimSpace(strings.SplitN(part, "#", 2)[0])
			name, alias, renamed := strings.Cut(part, " as ")
			name = strings.TrimSpace(name)
			// "a as a" is the explicit re-export idiom, not a rename.
			if renamed && strings.TrimSpace(alias) == name {
				renamed = false
			}
			if name == "" || renamed || (!isInit && name != "*" && !all[name] && !strings.Contains(part, " as ")) {
				continue
			}
			out[srcMod] = append(out[srcMod], name)
		}
	}
	return out
}

// markPublicPython marks top-level functions and classes, and the methods
// of public classes, in importable non-private modules; a name another
// public module re-exports (a package __init__, or __all__) also lists
// that module, following re-exports of re-exports.
func markPublicPython(ix *pkgIndex) {
	modOf := map[string]string{}
	for _, f := range ix.Order {
		modOf[f] = pyModule(f)
	}
	// reexport[module][name] lists the modules that re-export it.
	reexport := map[string]map[string][]string{}
	for _, f := range ix.Order {
		mod := modOf[f]
		if mod == "" || pyPrivateModule(mod) {
			continue
		}
		for src, names := range pyReexports(ix.Files[f].Src, mod, path.Base(f) == "__init__.py") {
			if reexport[src] == nil {
				reexport[src] = map[string][]string{}
			}
			for _, n := range names {
				reexport[src][n] = append(reexport[src][n], mod)
			}
		}
	}
	via := func(mod, name string) []string {
		out := []string{mod}
		seen := map[string]bool{mod: true}
		for i := 0; i < len(out) && i < 16; i++ {
			for _, m := range append(append([]string{}, reexport[out[i]][name]...), reexport[out[i]]["*"]...) {
				if !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		}
		return out
	}
	for _, f := range ix.Order {
		mod := modOf[f]
		if mod == "" || pyPrivateModule(mod) {
			continue
		}
		fu := ix.Files[f]
		for i := range fu.Units {
			u := &fu.Units[i]
			attr := ""
			switch {
			case u.Parent == -1 && !strings.HasPrefix(u.Short, "_"):
				attr = u.Name
			case u.Parent >= 0 && fu.Units[u.Parent].Kind == "class" && fu.Units[u.Parent].Parent == -1 &&
				!strings.HasPrefix(fu.Units[u.Parent].Short, "_"):
				switch {
				case u.Short == "__init__" || u.Short == "__new__":
					attr = fu.Units[u.Parent].Name
				case strings.HasPrefix(u.Short, "__") && strings.HasSuffix(u.Short, "__"):
					attr = u.Name
				case !strings.HasPrefix(u.Short, "_"):
					attr = u.Name
				}
			}
			if attr == "" {
				continue
			}
			top := strings.Split(attr, ".")[0]
			u.Public, u.Attribute, u.Modules = true, attr, sortedSet(via(mod, top))
		}
		ix.Files[f] = fu
	}
}

// resolvePyRelative resolves "from .x import" against the package pkg.
func resolvePyRelative(pkg, from string) string {
	if !strings.HasPrefix(from, ".") {
		return from
	}
	dots := len(from) - len(strings.TrimLeft(from, "."))
	segs := strings.Split(pkg, ".")
	if dots-1 > len(segs) {
		return strings.TrimLeft(from, ".")
	}
	base := strings.Join(segs[:len(segs)-(dots-1)], ".")
	rest := strings.TrimLeft(from, ".")
	if rest == "" {
		return base
	}
	if base == "" {
		return rest
	}
	return base + "." + rest
}

// npmPackageJSON is the part of package.json the trace reads.
type npmPackageJSON struct {
	Name    string          `json:"name"`
	Main    string          `json:"main"`
	Module  string          `json:"module"`
	Exports json.RawMessage `json:"exports"`
}

// jsEntries maps each importable file to its import specifier: the entry
// points package.json names, or, with no exports map, every source file by
// its deep path.
func jsEntries(pkg string, rel archiveFiles, files []string) map[string][]string {
	var pj npmPackageJSON
	_ = json.Unmarshal(rel.Files["package.json"], &pj)
	if pj.Name == "" {
		pj.Name = pkg
	}
	resolve := func(p string) string {
		p = strings.TrimPrefix(path.Clean(strings.TrimPrefix(p, "./")), "/")
		cands := []string{p, p + ".js", p + ".cjs", p + ".mjs", p + ".ts", p + "/index.js", p + "/index.ts"}
		// A minified entry is not read; the plain build beside it, made
		// from the same source, stands in for it.
		for _, ext := range []string{".js", ".cjs", ".mjs"} {
			if strings.HasSuffix(p, ".min"+ext) {
				cands = []string{strings.TrimSuffix(p, ".min"+ext) + ext}
			}
		}
		for _, cand := range cands {
			if _, ok := rel.Files[cand]; ok {
				return cand
			}
		}
		return ""
	}
	// One file can be several specifiers' target (./list and ./t).
	out := map[string][]string{}
	add := func(f, spec string) { out[f] = sortedSet(append(out[f], spec)) }
	var exportsMap map[string]json.RawMessage
	var exportsStr string
	if len(pj.Exports) > 0 && json.Unmarshal(pj.Exports, &exportsStr) != nil {
		if json.Unmarshal(pj.Exports, &exportsMap) == nil {
			isSubpaths := false
			for k := range exportsMap {
				if strings.HasPrefix(k, ".") {
					isSubpaths = true
				}
			}
			if !isSubpaths {
				exportsMap = map[string]json.RawMessage{".": pj.Exports}
			}
		}
	}
	if exportsStr != "" {
		exportsMap = map[string]json.RawMessage{".": json.RawMessage(`"` + exportsStr + `"`)}
	}
	if len(exportsMap) > 0 {
		for sub, target := range exportsMap {
			if strings.Contains(sub, "*") {
				continue
			}
			spec := pj.Name
			if sub != "." {
				spec = pj.Name + "/" + strings.TrimPrefix(sub, "./")
			}
			for _, t := range exportTargets(target) {
				if f := resolve(t); f != "" {
					add(f, spec)
				}
			}
		}
		return out
	}
	for _, f := range files {
		add(f, pj.Name+"/"+stripExt(f))
	}
	main := pj.Main
	if main == "" {
		main = "index.js"
	}
	for _, m := range []string{main, pj.Module} {
		if f := resolve(m); f != "" {
			out[f] = []string{pj.Name}
		}
	}
	return out
}

// exportTargets reads an exports value: a string, or a conditions object
// (every condition but "types", nested to any depth).
func exportTargets(raw json.RawMessage) []string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		if k != "types" {
			out = append(out, exportTargets(m[k])...)
		}
	}
	return out
}

// markPublicJS marks the units an app reaches through an importable
// file's exports, following re-exports into the files that define them
// (compiled TypeScript, bundles, export ... from): exported functions and
// classes, and the methods of exported classes whose names are not
// private.
func markPublicJS(ix *pkgIndex, pkg string, rel archiveFiles) {
	entries := jsEntries(pkg, rel, ix.Order)
	m := &jsModules{ix: ix, mods: map[string]*jsModule{}}
	files := make([]string, 0, len(entries))
	for f := range entries {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		if _, ok := ix.Files[f]; ok {
			for _, spec := range entries[f] {
				m.markAll(f, "", spec, 0)
			}
		}
	}
}

// jsModule is one file's imports and exports, read from its text.
type jsModule struct {
	// bindings: local name -> the file and the name it imports ("*" for
	// the whole module).
	bindings map[string]jsRef
	// exports: exported name -> the local reference ("x", "mod_1.x").
	exports map[string]string
	// stars are the files whose exports this one re-exports whole.
	stars []string
}

type jsRef struct{ File, Name string }

type jsModules struct {
	ix   *pkgIndex
	mods map[string]*jsModule
}

const jsIdent = `[A-Za-z_$][\w$]*`

var (
	jsImportNamedRE   = regexp.MustCompile(`(?s)\bimport\s+(?:type\s+)?(?:(` + jsIdent + `)\s*,\s*)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]`)
	jsImportDefaultRE = regexp.MustCompile(`\bimport\s+(` + jsIdent + `)\s+from\s*['"]([^'"]+)['"]`)
	jsImportNSRE      = regexp.MustCompile(`\bimport\s+\*\s+as\s+(` + jsIdent + `)\s+from\s*['"]([^'"]+)['"]`)
	jsRequireRE       = regexp.MustCompile(`\b(?:const|let|var)\s+(` + jsIdent + `)\s*=\s*(?:__importDefault\(|__importStar\(|__toESM\()?\s*require\(\s*['"]([^'"]+)['"]\s*\)`)
	jsRequireDestRE   = regexp.MustCompile(`(?s)\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)`)
	jsExportFromRE    = regexp.MustCompile(`(?s)\bexport\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]`)
	jsExportListRE    = regexp.MustCompile(`(?s)\bexport\s+\{([^}]*)\}(\s*from\b)?`)
	jsExportStarRE    = regexp.MustCompile(`\bexport\s+\*\s+(?:as\s+(` + jsIdent + `)\s+)?from\s*['"]([^'"]+)['"]`)
	jsExportDeclRE    = regexp.MustCompile(`(?m)^\s*export\s+(?:declare\s+)?(default\s+)?(?:async\s+)?(?:abstract\s+)?(?:function\*?|class|const|let|var)\s+(` + jsIdent + `)`)
	jsExportDefaultRE = regexp.MustCompile(`(?m)\bexport\s+default\s+(` + jsIdent + `)\s*;?\s*$`)
	jsCJSAssignRE     = regexp.MustCompile(`\b(?:module\.)?exports\.(` + jsIdent + `)\s*=\s*(` + jsIdent + `(?:\.` + jsIdent + `)?)\s*;`)
	jsCJSFuncRE       = regexp.MustCompile(`\b(?:module\.)?exports\.(` + jsIdent + `)\s*=\s*(?:async\s+)?(?:function|class)\b`)
	jsDefinePropRE    = regexp.MustCompile(`(?s)Object\.defineProperty\(\s*exports\s*,\s*['"](` + jsIdent + `)['"]\s*,\s*\{[^}]*?return\s+(` + jsIdent + `(?:\.` + jsIdent + `)?)`)
	jsModExpIdentRE   = regexp.MustCompile(`(?m)\bmodule\.exports\s*=\s*(` + jsIdent + `)\s*;?\s*$`)
	jsModExpObjRE     = regexp.MustCompile(`(?s)\bmodule\.exports\s*=\s*\{([^}]*)\}`)
	jsModExpReqRE     = regexp.MustCompile(`\bmodule\.exports\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)`)
	jsExportStarCJSRE = regexp.MustCompile(`__exportStar\(\s*require\(\s*['"]([^'"]+)['"]\s*\)`)
	jsEsbuildExportRE = regexp.MustCompile(`(?s)__export\(\s*` + jsIdent + `\s*,\s*\{([^}]*)\}\s*\)`)
	jsArrowPairRE     = regexp.MustCompile(`(` + jsIdent + `)\s*:\s*\(\)\s*=>\s*(` + jsIdent + `)`)
	jsFuncModExpRE    = regexp.MustCompile(`\bmodule\.exports\s*=\s*(?:async\s+)?(?:function|class)\b`)
)

// splitList reads a list into pairs: with asWord "as" (import and export
// lists) "b as c" is (c, b), the new name first; with ":" (object literals
// and destructuring) "d: e" is (d, e), the key first.
func splitList(list, asWord string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "type "))
		if part == "" || strings.HasPrefix(part, "...") {
			continue
		}
		local, exported := part, part
		if asWord == "as" {
			if a, b, ok := strings.Cut(part, " as "); ok {
				local, exported = strings.TrimSpace(a), strings.TrimSpace(b)
			}
		} else if a, b, ok := strings.Cut(part, ":"); ok {
			exported, local = strings.TrimSpace(a), strings.TrimSpace(b)
		}
		local = strings.TrimSpace(strings.SplitN(local, "(", 2)[0])
		local = strings.TrimSpace(strings.SplitN(local, "=", 2)[0])
		out = append(out, [2]string{exported, local})
	}
	return out
}

// resolveSpec resolves a relative import from file to a package file.
func (m *jsModules) resolveSpec(file, spec string) (string, bool) {
	if !strings.HasPrefix(spec, ".") {
		return "", false
	}
	p := path.Clean(path.Join(path.Dir(file), spec))
	base := strings.TrimSuffix(p, path.Ext(p))
	for _, c := range []string{p, p + ".js", p + ".cjs", p + ".mjs", p + ".ts", p + ".tsx", base + ".ts", base + ".tsx", p + "/index.js", p + "/index.cjs", p + "/index.mjs", p + "/index.ts"} {
		if _, ok := m.ix.Files[c]; ok {
			return c, true
		}
	}
	return "", false
}

// module reads one file's imports and exports.
func (m *jsModules) module(file string) *jsModule {
	if mod, ok := m.mods[file]; ok {
		return mod
	}
	src := m.ix.Files[file].Src
	mod := &jsModule{bindings: map[string]jsRef{}, exports: map[string]string{}}
	m.mods[file] = mod
	bind := func(local, spec, name string) {
		if f, ok := m.resolveSpec(file, spec); ok {
			mod.bindings[local] = jsRef{f, name}
		}
	}
	for _, x := range jsImportNamedRE.FindAllStringSubmatch(src, -1) {
		if x[1] != "" {
			bind(x[1], x[3], "default")
		}
		for _, p := range splitList(x[2], "as") {
			bind(p[0], x[3], p[1])
		}
	}
	for _, x := range jsImportDefaultRE.FindAllStringSubmatch(src, -1) {
		bind(x[1], x[2], "default")
	}
	for _, x := range jsImportNSRE.FindAllStringSubmatch(src, -1) {
		bind(x[1], x[2], "*")
	}
	for _, x := range jsRequireRE.FindAllStringSubmatch(src, -1) {
		bind(x[1], x[2], "*")
	}
	for _, x := range jsRequireDestRE.FindAllStringSubmatch(src, -1) {
		for _, p := range splitList(x[1], ":") {
			bind(p[1], x[2], p[0])
		}
	}
	// export { a as b } from "./x": a binding under a private name.
	for i, x := range jsExportFromRE.FindAllStringSubmatch(src, -1) {
		for _, p := range splitList(x[1], "as") {
			local := fmt.Sprintf("\x00from%d.%s", i, p[0])
			bind(local, x[2], p[1])
			mod.exports[p[0]] = local
		}
	}
	for _, x := range jsExportListRE.FindAllStringSubmatch(src, -1) {
		if x[2] != "" {
			continue
		}
		for _, p := range splitList(x[1], "as") {
			mod.exports[p[0]] = p[1]
		}
	}
	for _, x := range jsExportStarRE.FindAllStringSubmatch(src, -1) {
		if f, ok := m.resolveSpec(file, x[2]); ok {
			if x[1] != "" {
				mod.bindings["\x00ns."+x[1]] = jsRef{f, "*"}
				mod.exports[x[1]] = "\x00ns." + x[1]
			} else {
				mod.stars = append(mod.stars, f)
			}
		}
	}
	for _, x := range jsExportDeclRE.FindAllStringSubmatch(src, -1) {
		mod.exports[x[2]] = x[2]
		if x[1] != "" {
			mod.exports["default"] = x[2]
		}
	}
	for _, x := range jsExportDefaultRE.FindAllStringSubmatch(src, -1) {
		mod.exports["default"] = x[1]
	}
	for _, x := range jsCJSFuncRE.FindAllStringSubmatch(src, -1) {
		mod.exports[x[1]] = x[1]
	}
	for _, re := range []*regexp.Regexp{jsCJSAssignRE, jsDefinePropRE} {
		for _, x := range re.FindAllStringSubmatch(src, -1) {
			if !strings.HasPrefix(x[2], "exports.") && x[2] != "void" {
				mod.exports[x[1]] = x[2]
			}
		}
	}
	for _, x := range jsModExpIdentRE.FindAllStringSubmatch(src, -1) {
		mod.exports["default"] = x[1]
	}
	if jsFuncModExpRE.MatchString(src) {
		mod.exports["default"] = "default"
	}
	for _, x := range jsModExpObjRE.FindAllStringSubmatch(src, -1) {
		for _, p := range splitList(x[1], ":") {
			mod.exports[p[0]] = p[1]
		}
	}
	for _, x := range jsEsbuildExportRE.FindAllStringSubmatch(src, -1) {
		for _, p := range jsArrowPairRE.FindAllStringSubmatch(x[1], -1) {
			mod.exports[p[1]] = p[2]
		}
	}
	for _, re := range []*regexp.Regexp{jsModExpReqRE, jsExportStarCJSRE} {
		for _, x := range re.FindAllStringSubmatch(src, -1) {
			if f, ok := m.resolveSpec(file, x[1]); ok {
				mod.stars = append(mod.stars, f)
			}
		}
	}
	return mod
}

// maxReexportDepth bounds the re-export chain followed.
const maxReexportDepth = 8

// markAll marks every export of file, each attribute prefixed by prefix.
func (m *jsModules) markAll(file, prefix, spec string, depth int) {
	if depth > maxReexportDepth {
		return
	}
	mod := m.module(file)
	names := make([]string, 0, len(mod.exports))
	for n := range mod.exports {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		m.markRef(file, prefix+n, mod.exports[n], spec, depth)
	}
	for _, f := range mod.stars {
		m.markAll(f, prefix, spec, depth+1)
	}
}

// markExport marks export name of file as attribute attr.
func (m *jsModules) markExport(file, name, attr, spec string, depth int) {
	if depth > maxReexportDepth {
		return
	}
	mod := m.module(file)
	if local, ok := mod.exports[name]; ok {
		m.markRef(file, attr, local, spec, depth)
		return
	}
	for _, f := range mod.stars {
		m.markExport(f, name, attr, spec, depth+1)
	}
	// An export the text scan missed: a top-level unit of the same name.
	m.markUnitNamed(file, name, attr, spec)
}

// markRef marks what local (a name, or binding.member) refers to in file.
func (m *jsModules) markRef(file, attr, local, spec string, depth int) {
	mod := m.module(file)
	base, member, dotted := strings.Cut(local, ".")
	if b, ok := mod.bindings[base]; ok {
		switch {
		case dotted && b.Name == "*":
			m.markExport(b.File, member, attr, spec, depth+1)
		case dotted:
			m.markExport(b.File, b.Name, attr, spec, depth+1)
		case b.Name == "*":
			m.markAll(b.File, attr+".", spec, depth+1)
		default:
			m.markExport(b.File, b.Name, attr, spec, depth+1)
		}
		return
	}
	m.markUnitNamed(file, local, attr, spec)
}

// markUnitNamed marks the top-level unit named local in file as attr, with
// its public methods and the units assigned onto it (local.x, prototype).
func (m *jsModules) markUnitNamed(file, local, attr, spec string) {
	fu, ok := m.ix.Files[file]
	if !ok {
		return
	}
	for i := range fu.Units {
		u := &fu.Units[i]
		switch {
		case u.Parent == -1 && u.Name == local:
			markJSUnit(u, attr, spec)
			for j := range fu.Units {
				c := &fu.Units[j]
				if c.Parent != i || fu.Units[i].Kind != "class" || jsPrivate(fu, c) {
					continue
				}
				if c.Short == "constructor" {
					markJSUnit(c, attr, spec)
				} else {
					markJSUnit(c, attr+"."+c.Short, spec)
				}
			}
		case u.Parent == -1 && strings.HasPrefix(u.Name, local+".") && !jsPrivate(fu, u):
			markJSUnit(u, attr+strings.TrimPrefix(u.Name, local), spec)
		}
	}
}

func markJSUnit(u *unit, attr, spec string) {
	if u.Attribute != "" && u.Attribute != attr && len(attr) > len(u.Attribute) {
		// Keep the shorter name an app uses; add the module.
		attr = u.Attribute
	}
	u.Public, u.Attribute = true, attr
	u.Modules = sortedSet(append(u.Modules, spec))
}

// jsPrivate reports a member an app is not meant to call.
func jsPrivate(fu fileUnits, u *unit) bool {
	if strings.HasPrefix(u.Short, "_") || strings.HasPrefix(u.Short, "#") {
		return true
	}
	head := strings.TrimSpace(fu.Src[u.StartByte:min(u.StartByte+40, u.EndByte)])
	return strings.HasPrefix(head, "private ") || strings.HasPrefix(head, "protected ")
}

func sortedSet(in []string) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
