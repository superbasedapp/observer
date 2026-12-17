package secaffectedmatch

import (
	"path"
	"regexp"
	"strings"
)

// py.go reads a Python file's imports and names, and (for both languages)
// its classes with imported bases and its `name = <call>` assignments.

var (
	pyFromRE   = regexp.MustCompile(`(?s)^\s*from\s+(\.*[\w.]*)\s+import\s+(.*)$`)
	pyAsTailRE = regexp.MustCompile(`^\s+as\s+([A-Za-z_]\w*)`)
	pyAliasRE  = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)[ \t]*(?:#.*)?$`)
	pyWithRE   = regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?with[ \t]+([A-Za-z_][\w.]*)[ \t]*\(.*\)[ \t]+as[ \t]+([A-Za-z_]\w*)[ \t]*:`)
	pyAssignRE = regexp.MustCompile(`((?:self\.)?[A-Za-z_]\w*)\s*(?::[^=\n]{1,80})?=\s*(?:await\s+)?$`)
	pyClassRE  = regexp.MustCompile(`^\s*class\s+([A-Za-z_]\w*)\s*\(([^)]*)\)`)
	jsClassRE  = regexp.MustCompile(`\bclass\s+(` + ident + `)\s+extends\s+(` + ident + `(?:\s*\.\s*` + ident + `)*)`)
)

// maxStatementForward bounds how far an import statement is read.
const maxStatementForward = 4000

// readPython reads one Python file's imports.
func (p *Project) readPython(fi *fileInfo) {
	src := fi.Src
	for _, im := range fi.Parsed.Imports {
		off := im.StartByte
		if im.Path == "" || off < 0 || off > len(src) {
			continue
		}
		ls := strings.LastIndexByte(string(src[:off]), '\n') + 1
		head := string(src[ls:off])
		if strings.HasPrefix(strings.TrimSpace(head), "from") {
			mod, ok := pyAbsolute(fi.Path, im.Path)
			if !ok {
				continue
			}
			if !strings.HasPrefix(im.Path, ".") {
				fi.specs = append(fi.specs, mod)
			}
			stmt := pyStatement(src, ls)
			m := pyFromRE.FindStringSubmatch(stmt)
			if m == nil {
				continue
			}
			names := strings.NewReplacer("(", " ", ")", " ", "\\", " ", "\n", " ").Replace(m[2])
			for _, part := range strings.Split(names, ",") {
				f := strings.Fields(part)
				switch {
				case len(f) == 1 && f[0] == "*":
					fi.stars = append(fi.stars, ref{spec: mod})
				case len(f) == 1:
					fi.bind(f[0], ref{spec: mod, path: []string{f[0]}})
				case len(f) == 3 && f[1] == "as":
					fi.bind(f[2], ref{spec: mod, path: []string{f[0]}})
				}
			}
			continue
		}
		// import a.b [as c]
		fi.specs = append(fi.specs, im.Path)
		tail := string(src[off+len(im.Path) : min(len(src), off+len(im.Path)+80)])
		if m := pyAsTailRE.FindStringSubmatch(tail); m != nil {
			fi.bind(m[1], ref{spec: im.Path})
			continue
		}
		top := im.Path
		if i := strings.IndexByte(top, '.'); i >= 0 {
			top = top[:i]
		}
		fi.bind(top, ref{spec: top})
	}
	s := string(src)
	for _, m := range pyAliasRE.FindAllStringSubmatch(s, -1) {
		if parts := splitChainText(m[2]); parts != nil && m[1] != m[2] {
			fi.aliases = append(fi.aliases, alias{name: m[1], chain: parts})
		}
	}
	for _, m := range pyWithRE.FindAllStringSubmatchIndex(s, -1) {
		if parts := splitChainText(s[m[2]:m[3]]); parts != nil {
			fi.assigns = append(fi.assigns, assign{name: s[m[4]:m[5]], ch: chain{parts: parts}, pos: m[2]})
		}
	}
}

// pyStatement reads the statement starting at ls: to the end of the line,
// or past a parenthesized list, or past backslash continuations.
func pyStatement(src []byte, ls int) string {
	depth := 0
	end := ls
	for end < len(src) && end-ls < maxStatementForward {
		c := src[end]
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case '#':
			for end < len(src) && src[end] != '\n' {
				end++
			}
			continue
		case '\n':
			if depth <= 0 && (end == 0 || src[end-1] != '\\') {
				return string(src[ls:end])
			}
		}
		end++
	}
	return string(src[ls:end])
}

// pyAbsolute turns an import's module (possibly relative: ".", "..x")
// into a dotted name from the file's directory.
func pyAbsolute(file, mod string) (string, bool) {
	level := 0
	for level < len(mod) && mod[level] == '.' {
		level++
	}
	if level == 0 {
		return mod, true
	}
	rest := mod[level:]
	dir := path.Dir(file)
	var parts []string
	if dir != "." && dir != "" {
		parts = strings.Split(dir, "/")
	}
	up := level - 1
	if up > len(parts) {
		return "", false
	}
	parts = parts[:len(parts)-up]
	if rest != "" {
		parts = append(parts, strings.Split(rest, ".")...)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "."), true
}

// pyModuleNames are the dotted names a Python file can be imported as,
// from each directory above it (src/app/util.py: util, app.util,
// src.app.util; a package's __init__.py stands for the package).
func pyModuleNames(file string) []string {
	parts := strings.Split(strings.TrimSuffix(file, ".py"), "/")
	if len(parts) > 0 && parts[len(parts)-1] == "__init__" {
		parts = parts[:len(parts)-1]
	}
	var out []string
	for i := range parts {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// readClasses records each class whose bases may be imported, with its
// span, so `this`/`self`/`super` inside it refer to the base.
func (p *Project) readClasses(fi *fileInfo) {
	for _, n := range fi.Parsed.Nodes {
		if n.Kind != "class" || n.EndByte <= n.StartByte {
			continue
		}
		head := n.Signature
		if fi.Lang == JS {
			hi := min(len(fi.Src), n.StartByte+400)
			head = string(fi.Src[n.StartByte:hi])
			if i := strings.IndexByte(head, '{'); i >= 0 {
				head = head[:i]
			}
		}
		var name string
		var bases [][]string
		if fi.Lang == JS {
			m := jsClassRE.FindStringSubmatch(head)
			if m == nil {
				continue
			}
			name = m[1]
			if parts := splitChainText(strings.Join(strings.Fields(m[2]), "")); parts != nil {
				bases = append(bases, parts)
			}
		} else {
			m := pyClassRE.FindStringSubmatch(head)
			if m == nil {
				continue
			}
			name = m[1]
			for _, b := range strings.Split(m[2], ",") {
				b = strings.TrimSpace(b)
				if b == "" || strings.Contains(b, "=") {
					continue
				}
				if parts := splitChainText(b); parts != nil {
					bases = append(bases, parts)
				}
			}
		}
		if len(bases) > 0 {
			fi.classes = append(fi.classes, &classInfo{name: name, start: n.StartByte, end: n.EndByte, bases: bases})
		}
	}
}

// readAssigns records `x = <call>` (JavaScript also `x = new X()`), so x
// refers to what the call was made on: an instance of an imported class,
// or the result of an imported function.
func (p *Project) readAssigns(fi *fileInfo) {
	re := jsAssignRE
	if fi.Lang == Python {
		re = pyAssignRE
	}
	for _, c := range fi.Parsed.Calls {
		if c.StartByte <= 0 || c.StartByte > len(fi.Src) {
			continue
		}
		ch := readChain(fi.Src, c.StartByte, 0)
		ch.parts = append(ch.parts, c.Name)
		lo := max(0, ch.start-400)
		before := statementTail(string(fi.Src[lo:ch.start]), fi.Lang)
		if name := assignTarget(re, before); name != "" {
			fi.assigns = append(fi.assigns, assign{name: name, ch: ch, pos: c.StartByte})
		}
	}
}
