package secupgrade

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// facts.go turns the committed files the caller read into Facts. The caller
// lists the folder's tracked files (Listing) and reads the few manifests
// FactFiles names, from the commit the copy is made from, so the plan
// describes exactly what will be copied.

// npmExactSpec is a package.json spec that names one exact version
// ("1.2.5", "=1.2.5", "v1.2.5", with a prerelease or build suffix).
var npmExactSpec = regexp.MustCompile(`^=?v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)

// Listing is what the caller read from the commit: the paths of the folder's
// tracked files (relative to the folder, any depth) and the bytes of the
// manifests FactFiles named (keyed by base name; a missing file is absent).
type Listing struct {
	Paths []string
	Files map[string][]byte
}

// MaxManifestBytes caps one manifest the caller reads.
const MaxManifestBytes = 1 << 20

// FactFiles are the manifests to read from the folder: package.json,
// pyproject.toml and every requirements*.txt the listing holds at its top.
func FactFiles(paths []string) []string {
	out := []string{"package.json", "pyproject.toml"}
	for _, p := range paths {
		if strings.Contains(p, "/") {
			continue
		}
		l := strings.ToLower(p)
		if strings.HasPrefix(l, "requirements") && strings.HasSuffix(l, ".txt") {
			out = append(out, p)
		}
	}
	return out
}

// FactsFrom builds Facts from a listing. reqFile is the requirements file the
// finding was located in ("" when it is not one): its names are the
// project's own; other requirements files only tell whether pytest is used.
func FactsFrom(l Listing, reqFile string) Facts {
	f := Facts{Files: map[string]bool{}, NPMScripts: map[string]string{}, NPMDeps: map[string]bool{}, NPMExact: map[string]bool{}, PyNames: map[string]bool{}}
	for _, p := range l.Paths {
		if !strings.Contains(p, "/") {
			f.Files[p] = true
		}
		if isTestFile(p) {
			f.HasTests = true
		}
	}
	if b, ok := l.Files["package.json"]; ok {
		var pj struct {
			Scripts              map[string]string `json:"scripts"`
			Dependencies         map[string]any    `json:"dependencies"`
			DevDependencies      map[string]any    `json:"devDependencies"`
			OptionalDependencies map[string]any    `json:"optionalDependencies"`
			PeerDependencies     map[string]any    `json:"peerDependencies"`
		}
		if json.Unmarshal(b, &pj) == nil {
			for k, v := range pj.Scripts {
				f.NPMScripts[k] = v
			}
			for _, m := range []map[string]any{pj.Dependencies, pj.DevDependencies, pj.OptionalDependencies, pj.PeerDependencies} {
				for k, v := range m {
					f.NPMDeps[k] = true
					if spec, ok := v.(string); ok && npmExactSpec.MatchString(strings.TrimSpace(spec)) {
						f.NPMExact[k] = true
					}
				}
			}
		}
	}
	testNames := map[string]bool{}
	for name, b := range l.Files {
		l := strings.ToLower(name)
		if !strings.HasPrefix(l, "requirements") || !strings.HasSuffix(l, ".txt") {
			continue
		}
		for _, n := range requirementNames(string(b)) {
			testNames[n] = true
			if name == path.Base(reqFile) {
				f.PyNames[n] = true
			}
		}
	}
	if b, ok := l.Files["pyproject.toml"]; ok {
		f.PyToolUV = pyprojectHasToolUV(b)
		own, all := pyprojectNames(b)
		for _, n := range own {
			f.PyNames[n] = true
		}
		for _, n := range all {
			testNames[n] = true
		}
	}
	f.HasPytest = testNames["pytest"]
	return f
}

// isTestFile reports a Go or Python test file, or a file under a tests
// folder.
func isTestFile(p string) bool {
	base := path.Base(p)
	switch {
	case strings.HasSuffix(base, "_test.go"):
		return true
	case strings.HasSuffix(base, ".py") && (strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py")):
		return true
	}
	return strings.HasPrefix(p, "tests/") || strings.Contains(p, "/tests/")
}

// requirementName is the leading name of a requirements line.
var requirementName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)`)

// requirementNames are the normalized package names of a requirements file
// (options, URLs and editable lines are skipped).
func requirementNames(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue
		}
		if m := requirementName.FindStringSubmatch(line); m != nil {
			out = append(out, NormalizePyName(m[1]))
		}
	}
	return out
}

// pyprojectNames are pyproject.toml's dependency names: own are the
// project's runtime dependencies (PEP 621 [project].dependencies and
// Poetry's [tool.poetry.dependencies]); all adds the optional, group and
// development lists, which only tell whether pytest is used.
func pyprojectNames(b []byte) (own, all []string) {
	var doc struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		DependencyGroups map[string][]any `toml:"dependency-groups"`
		Tool             struct {
			Poetry struct {
				Dependencies    map[string]any `toml:"dependencies"`
				DevDependencies map[string]any `toml:"dev-dependencies"`
				Group           map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(b), &doc); err != nil {
		return nil, nil
	}
	spec := func(s string) string {
		if m := requirementName.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
			return NormalizePyName(m[1])
		}
		return ""
	}
	for _, s := range doc.Project.Dependencies {
		if n := spec(s); n != "" {
			own = append(own, n)
		}
	}
	for k := range doc.Tool.Poetry.Dependencies {
		if n := NormalizePyName(k); n != "python" {
			own = append(own, n)
		}
	}
	all = append(all, own...)
	for _, list := range doc.Project.OptionalDependencies {
		for _, s := range list {
			if n := spec(s); n != "" {
				all = append(all, n)
			}
		}
	}
	for _, list := range doc.DependencyGroups {
		for _, v := range list {
			if s, ok := v.(string); ok {
				if n := spec(s); n != "" {
					all = append(all, n)
				}
			}
		}
	}
	for k := range doc.Tool.Poetry.DevDependencies {
		all = append(all, NormalizePyName(k))
	}
	for _, g := range doc.Tool.Poetry.Group {
		for k := range g.Dependencies {
			all = append(all, NormalizePyName(k))
		}
	}
	return own, all
}

// pyprojectHasToolUV reports a [tool.uv] table in pyproject.toml (an
// unreadable file counts as having one, so nothing is appended to it).
func pyprojectHasToolUV(b []byte) bool {
	var doc struct {
		Tool map[string]any `toml:"tool"`
	}
	if _, err := toml.Decode(string(b), &doc); err != nil {
		return true
	}
	_, ok := doc.Tool["uv"]
	return ok
}
