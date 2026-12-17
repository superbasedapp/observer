package secupgrade

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"
)

// chain.go finds who pulls a package in (lane S6, indirect packages): the
// chains from the project's own (direct) packages down to the finding's
// package, read from the committed lock file (npm's package-lock.json,
// uv.lock) or from Go's module graph (`go mod graph`, which a lookup box
// prints). A chain starts at a direct package and ends at the finding's
// package.

// Pkg is one package of a chain.
type Pkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Chain is a direct package, the packages between, and the finding's
// package last.
type Chain []Pkg

// Chain limits.
const (
	// MaxChains caps the chains shown and evaluated per direct package.
	MaxChains = 32
	// MaxChainDepth caps a chain's length.
	MaxChainDepth = 12
	// MaxShownChains caps the chains a plan lists.
	MaxShownChains = 5
)

// Chains are a finding's chains and whether the list was cut at MaxChains.
type Chains struct {
	Chains []Chain `json:"chains"`
	Capped bool    `json:"capped,omitempty"`
}

// Direct are the chains' direct packages, in first-seen order.
func (c Chains) Direct() []Pkg {
	seen := map[string]bool{}
	var out []Pkg
	for _, ch := range c.Chains {
		if len(ch) > 0 && !seen[ch[0].Name] {
			seen[ch[0].Name] = true
			out = append(out, ch[0])
		}
	}
	return out
}

// From are the chains that start at one direct package.
func (c Chains) From(direct string) []Chain {
	var out []Chain
	for _, ch := range c.Chains {
		if len(ch) > 0 && ch[0].Name == direct {
			out = append(out, ch)
		}
	}
	return out
}

// Shown is the first MaxShownChains, shortest first.
func (c Chains) Shown() []Chain {
	out := append([]Chain(nil), c.Chains...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) < len(out[j]) })
	if len(out) > MaxShownChains {
		out = out[:MaxShownChains]
	}
	return out
}

// npmLockEntry is one package of package-lock.json's "packages".
type npmLockEntry struct {
	Version              string            `json:"version"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// npmLock is a parsed package-lock.json (v2 or v3).
type npmLock struct {
	Packages map[string]npmLockEntry `json:"packages"`
}

// parseNPMLock parses a package-lock.json of version 2 or 3 (version 1
// has no "packages" and is not read).
func parseNPMLock(b []byte) (npmLock, bool) {
	var l npmLock
	if json.Unmarshal(b, &l) != nil || l.Packages == nil {
		return npmLock{}, false
	}
	if _, ok := l.Packages[""]; !ok {
		return npmLock{}, false
	}
	return l, true
}

// npmKeyName is a lock key's package name ("node_modules/a/node_modules/@s/b"
// -> "@s/b").
func npmKeyName(key string) string {
	i := strings.LastIndex(key, "node_modules/")
	if i < 0 {
		return ""
	}
	return key[i+len("node_modules/"):]
}

// resolve finds the lock key a package at key reaches for dependency name,
// the way Node walks up node_modules folders.
func (l npmLock) resolve(key, name string) (string, bool) {
	for {
		cand := "node_modules/" + name
		if key != "" {
			cand = key + "/node_modules/" + name
		}
		if e, ok := l.Packages[cand]; ok && !e.Link {
			return cand, true
		}
		if key == "" {
			return "", false
		}
		i := strings.LastIndex(key, "/node_modules/")
		if i < 0 {
			key = ""
		} else {
			key = key[:i]
		}
	}
}

// deps are an entry's dependency names (the root's dev, optional and peer
// ones too; a package's peer ones are left out).
func (e npmLockEntry) deps(root bool) []string {
	seen := map[string]bool{}
	maps := []map[string]string{e.Dependencies, e.OptionalDependencies}
	if root {
		maps = append(maps, e.DevDependencies, e.PeerDependencies)
	}
	for _, m := range maps {
		for k := range m {
			seen[k] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// rangeFor is the range an entry gives a dependency.
func (e npmLockEntry) rangeFor(name string) (string, bool) {
	for _, m := range []map[string]string{e.Dependencies, e.OptionalDependencies, e.PeerDependencies, e.DevDependencies} {
		if r, ok := m[name]; ok {
			return r, true
		}
	}
	return "", false
}

// npmWalkBudget caps the steps one NPMChains walk takes.
const npmWalkBudget = 200000

// NPMChains are the chains of a package-lock.json from the root's own
// packages to name at version; ok is false when the lock file does not
// read (version 1, or not JSON). Only packages that can reach the target
// are walked, so a large lock file costs its size, not its paths.
func NPMChains(lock []byte, name, version string) (Chains, bool) {
	l, ok := parseNPMLock(lock)
	if !ok {
		return Chains{}, false
	}
	fwd := map[string][]string{}
	rev := map[string][]string{}
	var queue []string
	reach := map[string]bool{}
	for key, e := range l.Packages {
		if key == "" || e.Link {
			continue
		}
		for _, dep := range e.deps(false) {
			if next, ok := l.resolve(key, dep); ok {
				fwd[key] = append(fwd[key], next)
				rev[next] = append(rev[next], key)
			}
		}
		if npmKeyName(key) == name && e.Version == version {
			reach[key] = true
			queue = append(queue, key)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, p := range rev[n] {
			if !reach[p] {
				reach[p] = true
				queue = append(queue, p)
			}
		}
	}
	for k := range fwd {
		sort.Strings(fwd[k])
	}
	var out Chains
	budget := npmWalkBudget
	for _, d := range l.Packages[""].deps(true) {
		key, ok := l.resolve("", d)
		if !ok || !reach[key] {
			continue
		}
		n := 0
		var walk func(key string, path []string) bool
		walk = func(key string, path []string) bool {
			if budget--; budget < 0 {
				out.Capped = true
				return false
			}
			path = append(path, key)
			e := l.Packages[key]
			if npmKeyName(key) == name && e.Version == version {
				if n >= MaxChains {
					out.Capped = true
					return false
				}
				n++
				ch := make(Chain, 0, len(path))
				for _, k := range path {
					ch = append(ch, Pkg{Name: npmKeyName(k), Version: l.Packages[k].Version})
				}
				out.Chains = append(out.Chains, ch)
				return true
			}
			if len(path) >= MaxChainDepth {
				return true
			}
			for _, next := range fwd[key] {
				if !reach[next] || contains(path, next) {
					continue
				}
				if !walk(next, path) {
					return false
				}
			}
			return true
		}
		walk(key, nil)
	}
	return out, true
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// NPMLockRange is the range the lock file records for the dependency next
// of the package prev of a chain at position i (prev = chain[i-1]); it
// reads the root's own range for i == 0.
func NPMLockRange(lock []byte, ch Chain, i int) (string, bool) {
	l, ok := parseNPMLock(lock)
	if !ok || i < 0 || i >= len(ch) {
		return "", false
	}
	key := ""
	for j := 0; j < i; j++ {
		next, ok := l.resolve(key, ch[j].Name)
		if !ok {
			return "", false
		}
		key = next
	}
	return l.Packages[key].rangeFor(ch[i].Name)
}

// GoDirect are the go.mod's own (not "// indirect") requirements.
func GoDirect(gomod []byte) (map[string]string, bool) {
	f, err := modfile.ParseLax("go.mod", gomod, nil)
	if err != nil || f.Module == nil {
		return nil, false
	}
	out := map[string]string{}
	for _, r := range f.Require {
		if !r.Indirect {
			out[r.Mod.Path] = r.Mod.Version
		}
	}
	return out, true
}

// GoRequires are every requirement of a go.mod (path to version).
func GoRequires(gomod []byte) (map[string]string, bool) {
	f, err := modfile.ParseLax("go.mod", gomod, nil)
	if err != nil {
		return nil, false
	}
	out := map[string]string{}
	for _, r := range f.Require {
		out[r.Mod.Path] = r.Mod.Version
	}
	return out, true
}

// GoModulePath is a go.mod's own module path.
func GoModulePath(gomod []byte) string {
	f, err := modfile.ParseLax("go.mod", gomod, nil)
	if err != nil || f.Module == nil {
		return ""
	}
	return f.Module.Mod.Path
}

// GoChains are the chains of `go mod graph` output from each direct
// requirement of gomod to the module path name: the shortest chain to the
// vulnerable version when there is one, else to any version of it.
func GoChains(graph string, gomod []byte, name, version string) (Chains, bool) {
	direct, ok := GoDirect(gomod)
	if !ok {
		return Chains{}, false
	}
	edges := map[string][]string{}
	for _, line := range strings.Split(graph, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		edges[f[0]] = append(edges[f[0]], f[1])
	}
	want := name + "@" + goVersion(version)
	var ds []string
	for d := range direct {
		ds = append(ds, d)
	}
	sort.Strings(ds)
	var out Chains
	for _, d := range ds {
		if d == name {
			continue
		}
		start := d + "@" + direct[d]
		path := goShortest(edges, start, func(n string) bool { return n == want })
		if path == nil {
			path = goShortest(edges, start, func(n string) bool { return strings.HasPrefix(n, name+"@") })
		}
		if path == nil {
			continue
		}
		ch := make(Chain, 0, len(path))
		for _, n := range path {
			p, v, _ := strings.Cut(n, "@")
			ch = append(ch, Pkg{Name: p, Version: v})
		}
		out.Chains = append(out.Chains, ch)
	}
	return out, true
}

// goShortest is the shortest path from start to a node goal accepts.
func goShortest(edges map[string][]string, start string, goal func(string) bool) []string {
	prev := map[string]string{start: ""}
	queue := []string{start}
	depth := map[string]int{start: 1}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if goal(n) {
			var path []string
			for at := n; at != ""; at = prev[at] {
				path = append([]string{at}, path...)
			}
			return path
		}
		if depth[n] >= MaxChainDepth {
			continue
		}
		for _, next := range edges[n] {
			if _, seen := prev[next]; seen {
				continue
			}
			prev[next] = n
			depth[next] = depth[n] + 1
			queue = append(queue, next)
		}
	}
	return nil
}

// uvLock is the part of uv.lock read here.
type uvLock struct {
	Package []struct {
		Name         string         `toml:"name"`
		Version      string         `toml:"version"`
		Source       map[string]any `toml:"source"`
		Dependencies []struct {
			Name string `toml:"name"`
		} `toml:"dependencies"`
		DevDependencies map[string][]struct {
			Name string `toml:"name"`
		} `toml:"dev-dependencies"`
		OptionalDependencies map[string][]struct {
			Name string `toml:"name"`
		} `toml:"optional-dependencies"`
	} `toml:"package"`
}

// UVChains are the chains of a uv.lock from the project's own packages to
// name at version.
func UVChains(lock []byte, name, version string) (Chains, bool) {
	var l uvLock
	if _, err := toml.Decode(string(lock), &l); err != nil {
		return Chains{}, false
	}
	type node struct {
		version string
		deps    []string
	}
	nodes := map[string]node{}
	var roots []string
	for _, p := range l.Package {
		n := NormalizePyName(p.Name)
		var deps []string
		for _, d := range p.Dependencies {
			deps = append(deps, NormalizePyName(d.Name))
		}
		_, editable := p.Source["editable"]
		_, virtual := p.Source["virtual"]
		if editable || virtual {
			for _, g := range p.DevDependencies {
				for _, d := range g {
					deps = append(deps, NormalizePyName(d.Name))
				}
			}
			for _, g := range p.OptionalDependencies {
				for _, d := range g {
					deps = append(deps, NormalizePyName(d.Name))
				}
			}
			roots = append(roots, deps...)
			continue
		}
		nodes[n] = node{version: p.Version, deps: deps}
	}
	target := NormalizePyName(name)
	sort.Strings(roots)
	var out Chains
	seenRoot := map[string]bool{}
	for _, r := range roots {
		if seenRoot[r] || r == target {
			continue
		}
		seenRoot[r] = true
		prev := map[string]string{r: ""}
		queue := []string{r}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if n == target && nodes[n].version == version {
				var ch Chain
				for at := n; at != ""; at = prev[at] {
					ch = append(Chain{{Name: at, Version: nodes[at].version}}, ch...)
				}
				out.Chains = append(out.Chains, ch)
				break
			}
			for _, d := range nodes[n].deps {
				if _, seen := prev[d]; !seen {
					prev[d] = n
					queue = append(queue, d)
				}
			}
		}
	}
	return out, true
}
