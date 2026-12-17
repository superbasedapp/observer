package secaffectedmatch

import (
	"regexp"
	"strings"
)

// js.go reads a JavaScript or TypeScript file's imports, exports and
// names. Every import site comes from the tree-sitter parse (an ES
// import, an export-from, require(), import(), `import x = require()`);
// the statement around it is read back from the source.

const ident = `[A-Za-z_$][\w$]*`

var (
	jsRequireOpenRE = regexp.MustCompile(`\brequire\s*\(\s*$`)
	jsDynImportRE   = regexp.MustCompile(`\bimport\s*\(\s*$`)
	jsKeywordRE     = regexp.MustCompile(`\b(import|export)\b`)
	jsFromTailRE    = regexp.MustCompile(`\s*\bfrom\s*$`)
	jsMemberTailRE  = regexp.MustCompile(`^(?:\s*\??\.\s*` + ident + `)+`)
	jsDefaultRE     = regexp.MustCompile(`^\s*(` + ident + `)\s*(?:,\s*(.*))?$`)
	jsNamespaceRE   = regexp.MustCompile(`^\s*\*\s*as\s+(` + ident + `)\s*$`)

	// The targets of `<target> = require('m')`, tried in order.
	jsRequireTargets = []struct {
		re   *regexp.Regexp
		kind targetKind
	}{
		{regexp.MustCompile(`(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*$`), targetDestructure},
		{regexp.MustCompile(`\bimport\s+(` + ident + `)\s*=\s*$`), targetName},
		{regexp.MustCompile(`\bmodule\.exports\s*=\s*$`), targetWholeExport},
		{regexp.MustCompile(`\b(?:module\.)?exports\.(` + ident + `)\s*=\s*$`), targetNamedExport},
	}

	// Names a file exports from its own scope.
	jsExportListRE    = regexp.MustCompile(`\bexport\s*\{([^{}]*)\}\s*(from\b)?`)
	jsExportDeclRE    = regexp.MustCompile(`\bexport\s+(default\s+)?(?:async\s+)?(?:const|let|var|class|function\*?)\s+(` + ident + `)`)
	jsExportDefaultRE = regexp.MustCompile(`\bexport\s+default\s+(` + ident + `(?:\.` + ident + `)*)\s*;?[ \t]*(?:\n|$)`)
	cjsWholeRE        = regexp.MustCompile(`\bmodule\.exports\s*=\s*(` + ident + `(?:\.` + ident + `)*)\s*;?[ \t]*(?:\n|$)`)
	cjsNamedRE        = regexp.MustCompile(`\b(?:module\.)?exports\.(` + ident + `)\s*=\s*(` + ident + `(?:\.` + ident + `)*)\s*;?[ \t]*(?:\n|$)`)
	cjsObjectRE       = regexp.MustCompile(`\bmodule\.exports\s*=\s*\{([^{}]*)\}`)

	// `const x = a.b` and `const {a, b: c} = x`.
	jsAliasRE = regexp.MustCompile(`\b(?:const|let|var)\s+(` + ident + `)\s*=\s*(` + ident + `(?:\s*\??\.\s*` + ident + `)*)\s*(?:;|\n|$)`)
	jsDestrRE = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(` + ident + `(?:\s*\.\s*` + ident + `)*)\s*(?:;|\n|$)`)

	// `<target> = [new] [await] <call>`.
	jsAssignRE = regexp.MustCompile(`(?:(?:const|let|var)\s+)?((?:this\.)?` + ident + `)\s*(?::[^=;{}()]{1,80})?=\s*(?:new\s+)?(?:await\s+)?$`)
)

type targetKind int

const (
	targetName targetKind = iota
	targetDestructure
	targetWholeExport
	targetNamedExport
)

// maxStatementBack bounds how far back an import statement is read.
const maxStatementBack = 8000

// readJS reads one JavaScript or TypeScript file.
func (p *Project) readJS(fi *fileInfo) {
	src := fi.Src
	for _, im := range fi.Parsed.Imports {
		spec := im.Path
		off := im.StartByte
		if spec == "" || off <= 0 || off > len(src) {
			continue
		}
		if !strings.HasPrefix(spec, ".") && !strings.HasPrefix(spec, "/") {
			fi.specs = append(fi.specs, spec)
		}
		r := p.specRef(fi, spec)
		lo := off - maxStatementBack
		if lo < 0 {
			lo = 0
		}
		before := string(src[lo:off])
		switch {
		case jsRequireOpenRE.MatchString(before):
			loc := jsRequireOpenRE.FindStringIndex(before)
			p.jsRequire(fi, r, lo+loc[0], off)
		case jsDynImportRE.MatchString(before):
			loc := jsDynImportRE.FindStringIndex(before)
			if name := jsTargetBefore(src, lo+loc[0]); name != "" {
				fi.bind(name, r)
			}
		default:
			p.jsStatement(fi, r, before)
		}
	}
	p.jsLocalNames(fi)
}

// jsRequire binds `<target> = require('m')[.a.b]`.
func (p *Project) jsRequire(fi *fileInfo, r ref, reqStart, strStart int) {
	src := fi.Src
	q := src[strStart]
	end := strStart + 1
	for end < len(src) && src[end] != q && src[end] != '\n' {
		end++
	}
	end++
	rest := src[min(end, len(src)):]
	rest = []byte(strings.TrimLeft(string(rest[:min(len(rest), 400)]), " \t"))
	if len(rest) == 0 || rest[0] != ')' {
		return
	}
	if m := jsMemberTailRE.Find(rest[1:]); m != nil {
		tail := strings.Join(strings.Fields(string(m)), "")
		r = r.with(splitChainText(strings.TrimPrefix(strings.TrimPrefix(tail, "?"), ".")))
	}
	lo := reqStart - 400
	if lo < 0 {
		lo = 0
	}
	before := statementTail(string(src[lo:reqStart]), JS)
	for _, t := range jsRequireTargets {
		m := t.re.FindStringSubmatch(before)
		if m == nil {
			continue
		}
		switch t.kind {
		case targetDestructure:
			for _, e := range destructure(m[1]) {
				fi.bind(e[1], r.with([]string{e[0]}))
			}
		case targetName:
			fi.bind(m[1], r)
		case targetWholeExport:
			fi.exports[""] = append(fi.exports[""], r)
		case targetNamedExport:
			fi.exports[m[1]] = append(fi.exports[m[1]], r)
		}
		return
	}
	if name := jsTargetBefore(src, reqStart); name != "" {
		fi.bind(name, r)
	}
}

// jsTargetBefore is the name an expression starting at start is assigned
// to (`x = `, `const x = `, `this.x = `, `const x: T = `), "" when none.
func jsTargetBefore(src []byte, start int) string {
	lo := start - 400
	if lo < 0 {
		lo = 0
	}
	before := statementTail(string(src[lo:start]), JS)
	return assignTarget(jsAssignRE, before)
}

// assignTarget applies an assignment pattern and refuses a member target
// other than this.x / self.x (`a.b = x` binds nothing).
func assignTarget(re *regexp.Regexp, before string) string {
	m := re.FindStringSubmatchIndex(before)
	if m == nil {
		return ""
	}
	name := before[m[2]:m[3]]
	if m[2] > 0 && before[m[2]-1] == '.' {
		return ""
	}
	return name
}

// statementTail keeps the end of text after the last statement boundary
// (a semicolon; for Python also a line break), so a pattern anchored at
// the end sees only the current statement.
func statementTail(s string, lang Lang) string {
	if lang == Python {
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
	}
	if i := strings.LastIndexByte(s, ';'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// jsStatement binds a static import or records an export-from.
func (p *Project) jsStatement(fi *fileInfo, r ref, before string) {
	locs := jsKeywordRE.FindAllStringSubmatchIndex(before, -1)
	if len(locs) == 0 {
		return
	}
	last := locs[len(locs)-1]
	kw := before[last[2]:last[3]]
	clause := before[last[1]:]
	hasFrom := jsFromTailRE.MatchString(clause)
	clause = strings.TrimSpace(jsFromTailRE.ReplaceAllString(clause, ""))
	clause = strings.TrimSpace(strings.TrimPrefix(clause, "type "))
	if kw == "export" {
		if !hasFrom {
			return
		}
		switch {
		case clause == "*":
			fi.stars = append(fi.stars, r)
		case jsNamespaceRE.MatchString(clause):
			n := jsNamespaceRE.FindStringSubmatch(clause)[1]
			fi.exports[n] = append(fi.exports[n], r)
		case strings.HasPrefix(clause, "{"):
			for _, e := range namedList(clause) {
				fi.exports[e[1]] = append(fi.exports[e[1]], r.with([]string{e[0]}))
			}
		}
		return
	}
	if !hasFrom || clause == "" {
		return // import 'm': a side effect, no name
	}
	if m := jsNamespaceRE.FindStringSubmatch(clause); m != nil {
		fi.bind(m[1], r)
		return
	}
	rest := clause
	if !strings.HasPrefix(clause, "{") && !strings.HasPrefix(clause, "*") {
		m := jsDefaultRE.FindStringSubmatch(clause)
		if m == nil {
			return
		}
		fi.bind(m[1], r.with([]string{"default"}))
		rest = strings.TrimSpace(m[2])
	}
	if m := jsNamespaceRE.FindStringSubmatch(rest); m != nil {
		fi.bind(m[1], r)
		return
	}
	if strings.HasPrefix(rest, "{") {
		for _, e := range namedList(rest) {
			fi.bind(e[1], r.with([]string{e[0]}))
		}
	}
}

// namedList reads `{ a, b as c, type d, default as e }` into (imported,
// local) pairs.
func namedList(s string) [][2]string {
	s = strings.Trim(strings.TrimSpace(s), "{}")
	var out [][2]string
	for _, part := range strings.Split(s, ",") {
		f := strings.Fields(part)
		if len(f) > 0 && f[0] == "type" {
			continue
		}
		switch {
		case len(f) == 1:
			out = append(out, [2]string{f[0], f[0]})
		case len(f) == 3 && f[1] == "as":
			out = append(out, [2]string{strings.Trim(f[0], `'"`), f[2]})
		}
	}
	return out
}

// destructure reads `{ a, b: c, d = 1, ...rest }` into (property, local)
// pairs.
func destructure(s string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "...") {
			continue
		}
		if i := strings.IndexByte(part, '='); i >= 0 {
			part = strings.TrimSpace(part[:i])
		}
		prop, local := part, part
		if i := strings.IndexByte(part, ':'); i >= 0 {
			prop, local = strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		}
		if splitChainText(prop) == nil || len(splitChainText(local)) != 1 {
			continue
		}
		out = append(out, [2]string{prop, local})
	}
	return out
}

// jsLocalNames reads the names a file makes from other names: aliases,
// destructuring, and what it exports from its own scope.
func (p *Project) jsLocalNames(fi *fileInfo) {
	s := string(fi.Src)
	for _, m := range jsAliasRE.FindAllStringSubmatch(s, -1) {
		if parts := splitChainText(strings.Join(strings.Fields(m[2]), "")); parts != nil && m[2] != "require" {
			fi.aliases = append(fi.aliases, alias{name: m[1], chain: parts})
		}
	}
	for _, m := range jsDestrRE.FindAllStringSubmatch(s, -1) {
		base := splitChainText(strings.Join(strings.Fields(m[2]), ""))
		if base == nil {
			continue
		}
		for _, e := range destructure(m[1]) {
			fi.aliases = append(fi.aliases, alias{name: e[1], chain: append(append([]string(nil), base...), e[0])})
		}
	}
	addText := func(name string, parts []string) {
		if name != "" && parts != nil {
			fi.expText[name] = append(fi.expText[name], parts)
		}
	}
	for _, m := range jsExportListRE.FindAllStringSubmatch(s, -1) {
		if m[2] != "" {
			continue // export {..} from: read from the parse
		}
		for _, e := range namedList(m[1]) {
			addText(e[1], []string{e[0]})
		}
	}
	for _, m := range jsExportDeclRE.FindAllStringSubmatch(s, -1) {
		addText(m[2], []string{m[2]})
		if m[1] != "" {
			addText("default", []string{m[2]})
		}
	}
	for _, m := range jsExportDefaultRE.FindAllStringSubmatch(s, -1) {
		addText("default", splitChainText(m[1]))
	}
	for _, m := range cjsWholeRE.FindAllStringSubmatch(s, -1) {
		addText("", splitChainText(m[1]))
	}
	for _, m := range cjsNamedRE.FindAllStringSubmatch(s, -1) {
		addText(m[1], splitChainText(m[2]))
	}
	for _, m := range cjsObjectRE.FindAllStringSubmatch(s, -1) {
		for _, e := range destructure(m[1]) {
			// `{ a, b: c }` exports a (local a) and b (local c).
			addText(e[0], splitChainText(e[1]))
		}
	}
}
