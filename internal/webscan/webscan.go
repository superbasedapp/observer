// Package webscan reads a web app's TypeScript sources and answers whether
// the app calls a route (T18, the reverse of T10: every CLI verb has a web
// twin). It is a static scan, so it accepts the ways the apps spell a call:
// the whole path as a literal ("/api/guard/policy"), a template with the ids
// filled in (`/api/project/${id}/cost`), or a base constant plus the rest in
// the same file (BASE = "/api/obs/review-queues" and `${BASE}/${id}/next`).
// Test files (*.test.ts, *.test.tsx), declaration files and dev mocks do not
// count: a route only a test or a mock names has no page. The parity tests
// of cmd/observer and cmd/observer-cloud use it.
package webscan

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Sources is one web app's non-test sources and the path literals in them.
type Sources struct {
	Root  string
	files map[string]string   // file -> content
	lits  map[string][]string // file -> normalized path literals
	all   map[string]bool     // every normalized path literal
}

// webPathLit captures a quoted or backtick string that starts like a path.
var webPathLit = regexp.MustCompile("[\"'`](/[A-Za-z0-9_][^\"'`\\s]*)")

// webTemplateHole is one ${...} of a template literal.
var webTemplateHole = regexp.MustCompile(`\$\{[^}]*\}`)

// routeHole is one {name} of a Go route pattern.
var routeHole = regexp.MustCompile(`\{[^}]*\}`)

// normWebPath turns a literal into the comparable form: holes as {}, no query.
func normWebPath(s string) string {
	s = webTemplateHole.ReplaceAllString(s, "{}")
	// A hole with a nested template (`${qs ? `?${qs}` : ""}`) ends the
	// capture inside the hole: keep the path before it.
	if i := strings.Index(s, "${"); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

// Load reads dir (relative to this package) recursively.
func Load(dir string) (*Sources, error) {
	w := &Sources{Root: dir, files: map[string]string{}, lits: map[string][]string{}, all: map[string]bool{}}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		n := d.Name()
		if !(strings.HasSuffix(n, ".ts") || strings.HasSuffix(n, ".tsx")) ||
			strings.Contains(n, ".test.") || strings.HasPrefix(n, "devmock") || strings.HasSuffix(n, ".d.ts") {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G122: the parity tests' read-only scan of the repo's own web sources
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		w.files[rel] = string(b)
		for _, m := range webPathLit.FindAllStringSubmatch(string(b), -1) {
			l := normWebPath(m[1])
			w.lits[rel] = append(w.lits[rel], l)
			w.all[l] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(w.files) < 20 {
		return nil, fmt.Errorf("webscan: only %d source files under %s; the scan would be vacuous", len(w.files), dir)
	}
	return w, nil
}

// RoutePath strips the method of "METHOD /path" and returns the path with
// every {name} as {}.
func RoutePath(route string) string {
	p := route
	if _, rest, ok := strings.Cut(route, " "); ok && !strings.HasPrefix(route, "/") {
		p = rest
	}
	return routeHole.ReplaceAllString(p, "{}")
}

// Callers reports the files that call route (empty: none does). strip is a
// base prefix the app leaves out of its literals (the staff console's
// request("GET", "/api/log") is /staff/api/log).
func (w *Sources) Callers(route, strip string) []string {
	n := RoutePath(route)
	if strip != "" {
		n = strings.TrimPrefix(n, strip)
	}
	var out []string
	subtree := strings.HasSuffix(n, "/")
	for f, lits := range w.lits {
		if w.fileCalls(f, lits, n, subtree) {
			out = append(out, f)
		}
	}
	return out
}

func (w *Sources) fileCalls(f string, lits []string, n string, subtree bool) bool {
	for _, l := range lits {
		l2 := strings.TrimSuffix(l, "/")
		n2 := strings.TrimSuffix(n, "/")
		switch {
		case l2 == n2:
			return true
		case subtree && strings.HasPrefix(l, n):
			// A bare subtree registration ("/api/session/") serves every
			// path under it.
			return true
		case strings.Contains(l2, "{}") && holeMatch(l2, n2):
			return true
		case strings.Count(l2, "/") >= 3 && strings.HasPrefix(n2, l2+"/"):
			// A base constant: the rest of the route's fixed segments must
			// be spelled in the same file, or as a quoted string in a file
			// that imports it (a client that takes the action word as an
			// argument). A word quoted in some unrelated file does not count.
			ok := true
			for _, seg := range strings.Split(strings.TrimPrefix(n2, l2), "/") {
				if seg == "" || seg == "{}" {
					continue
				}
				if !segSpelled(w.files[f], seg) && !w.quotedInImporter(f, seg) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

// holeMatch reports whether the literal lit (holes as {}) spells route n
// (holes as {}): segment by segment, a hole on either side matches anything.
func holeMatch(lit, n string) bool {
	a, b := strings.Split(lit, "/"), strings.Split(n, "/")
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == b[i] || a[i] == "{}" || b[i] == "{}" {
			continue
		}
		// A segment with a hole inside ("{}.json") matches by its fixed parts.
		if strings.Contains(a[i], "{}") {
			re := regexp.QuoteMeta(a[i])
			re = strings.ReplaceAll(re, `\{\}`, `[^/]*`)
			if regexp.MustCompile("^" + re + "$").MatchString(b[i]) {
				continue
			}
		}
		return false
	}
	return true
}

// segSpelled reports whether src spells seg as a whole path segment or
// string: "/hold" inside "/holds" does not count.
func segSpelled(src, seg string) bool {
	re := regexp.MustCompile("[/\"'`]" + regexp.QuoteMeta(seg) + "([/\"'`?$]|$)")
	return re.MatchString(src)
}

// importRe captures an import specifier.
var importRe = regexp.MustCompile(`(?:from|import)\s*\(?\s*["']([^"']+)["']`)

// quotedInImporter reports whether seg is a quoted string in a file that
// imports f ("@/lib/x" or a relative "./x", resolved against the importer).
func (w *Sources) quotedInImporter(f, seg string) bool {
	mod := strings.TrimSuffix(strings.TrimSuffix(f, ".tsx"), ".ts")
	for g, c := range w.files {
		if g == f || !(strings.Contains(c, `"`+seg+`"`) || strings.Contains(c, "'"+seg+"'")) {
			continue
		}
		for _, m := range importRe.FindAllStringSubmatch(c, -1) {
			spec := strings.TrimSuffix(strings.TrimSuffix(m[1], ".tsx"), ".ts")
			switch {
			case strings.HasPrefix(spec, "@/"):
				spec = spec[2:]
			case strings.HasPrefix(spec, "."):
				spec = path.Join(path.Dir(g), spec)
			default:
				continue
			}
			if spec == mod || spec+"/index" == mod {
				return true
			}
		}
	}
	return false
}
