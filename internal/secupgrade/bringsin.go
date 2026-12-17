package secupgrade

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"
)

// bringsin.go says what a trial's upgrade brings in (Try this upgrade
// result lane, 2026-12-15): the lock file of the commit that came back
// against the one the trial started from, the package versions that are new
// in it, and which of them the local advisory database knows a
// vulnerability in. The host reads both files and the database; this file
// compares and says it ("The upgrade adds 7 packages and changes 1: no new
// known vulnerabilities.").

// MaxBringsIn caps the new package versions one check lists and looks up.
const MaxBringsIn = 200

// VulnerablePkg is a new package version the local database knows an
// advisory of.
type VulnerablePkg struct {
	Pkg
	Advisories []string `json:"advisories"`
}

// BringsIn is what an upgrade brings in.
type BringsIn struct {
	File string `json:"file"`
	// Known says both lock files were read.
	Known bool `json:"known"`
	// Added are packages the lock file did not hold before; Changed are new
	// versions of packages it held.
	Added   []Pkg `json:"added,omitempty"`
	Changed []Pkg `json:"changed,omitempty"`
	// Capped says more new versions were found than were looked up.
	Capped bool `json:"capped,omitempty"`
	// Checked says the local database was read for every new version;
	// NotChecked is why not ("" when it was).
	Checked    bool   `json:"checked"`
	NotChecked string `json:"not_checked,omitempty"`
	// Vulnerable are the new versions with a known advisory.
	Vulnerable []VulnerablePkg `json:"vulnerable,omitempty"`
	Words      string          `json:"words"`
}

// LockPackages reads every package version a lock file of the manager
// holds. ok is false when the file does not parse.
func LockPackages(m Manager, b []byte) ([]Pkg, bool) {
	if len(b) == 0 {
		return nil, false
	}
	seen := map[Pkg]bool{}
	var out []Pkg
	add := func(name, version string) {
		p := Pkg{Name: name, Version: version}
		if name != "" && version != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	switch m {
	case ManagerNPM:
		l, ok := parseNPMLock(b)
		if !ok {
			return nil, false
		}
		for key, e := range l.Packages {
			if key != "" && !e.Link {
				add(npmKeyName(key), e.Version)
			}
		}
	case ManagerGo:
		mf, err := modfile.ParseLax("go.mod", b, nil)
		if err != nil {
			return nil, false
		}
		for _, r := range mf.Require {
			add(r.Mod.Path, strings.TrimPrefix(r.Mod.Version, "v"))
		}
	case ManagerUV, ManagerPoetry:
		var l struct {
			Package []struct {
				Name    string         `toml:"name"`
				Version string         `toml:"version"`
				Source  map[string]any `toml:"source"`
			} `toml:"package"`
		}
		if _, err := toml.Decode(string(b), &l); err != nil {
			return nil, false
		}
		for _, p := range l.Package {
			if _, own := p.Source["editable"]; own {
				continue // the project itself
			}
			if _, own := p.Source["virtual"]; own {
				continue
			}
			add(NormalizePyName(p.Name), p.Version)
		}
	case ManagerPip:
		for _, line := range strings.Split(string(b), "\n") {
			if m := pipPin.FindStringSubmatch(line); m != nil {
				add(NormalizePyName(m[1]), m[2])
			}
		}
	default:
		return nil, false
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, true
}

// pipPin is one exact requirements pin: "name==version", with extras and an
// environment marker or a comment allowed after.
var pipPin = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*([;#].*)?$`)

// NewVersions are the package versions after holds that before did not:
// Added when before held no version of the name, Changed otherwise. capped
// says the two lists were cut at MaxBringsIn together.
func NewVersions(before, after []Pkg) (added, changed []Pkg, capped bool) {
	had := map[string]bool{}
	held := map[Pkg]bool{}
	for _, p := range before {
		had[p.Name], held[p] = true, true
	}
	n := 0
	for _, p := range after {
		if held[p] {
			continue
		}
		if n == MaxBringsIn {
			return added, changed, true
		}
		n++
		if had[p.Name] {
			changed = append(changed, p)
		} else {
			added = append(added, p)
		}
	}
	return added, changed, false
}

// CheckBringsIn composes the result. vulnerable are the new versions the
// database knows an advisory of; checked says the database was read for
// every one, notChecked why not.
func CheckBringsIn(file string, known bool, added, changed []Pkg, capped bool, vulnerable []VulnerablePkg, checked bool, notChecked string) BringsIn {
	b := BringsIn{File: file, Known: known, Added: added, Changed: changed, Capped: capped, Checked: checked, NotChecked: notChecked, Vulnerable: vulnerable}
	if !checked {
		b.Vulnerable = nil
	}
	b.Words = bringsInWords(b)
	return b
}

func bringsInWords(b BringsIn) string {
	if !b.Known {
		return "Could not tell what the upgrade brings in: " + b.File + " could not be read before and after."
	}
	na, nc := len(b.Added), len(b.Changed)
	var s strings.Builder
	switch {
	case na == 0 && nc == 0:
		return "The upgrade brings in no new package versions."
	case nc == 0:
		fmt.Fprintf(&s, "The upgrade adds %d %s", na, plural(na, "package", "packages"))
	case na == 0:
		fmt.Fprintf(&s, "The upgrade changes %d %s", nc, plural(nc, "package", "packages"))
	default:
		fmt.Fprintf(&s, "The upgrade adds %d %s and changes %d", na, plural(na, "package", "packages"), nc)
	}
	if b.Capped {
		fmt.Fprintf(&s, " (the first %d were checked)", MaxBringsIn)
	}
	switch {
	case !b.Checked:
		s.WriteString(". Not checked for known vulnerabilities: " + b.NotChecked)
		if !strings.HasSuffix(b.NotChecked, ".") {
			s.WriteString(".")
		}
	case len(b.Vulnerable) == 0:
		s.WriteString(": no new known vulnerabilities.")
	default:
		fmt.Fprintf(&s, ". Known vulnerabilities in %d of them: %s.", len(b.Vulnerable), vulnerableList(b.Vulnerable))
	}
	return s.String()
}

func vulnerableList(v []VulnerablePkg) string {
	items := make([]string, 0, len(v))
	for _, p := range v {
		items = append(items, p.Name+" "+p.Version+" ("+strings.Join(p.Advisories, ", ")+")")
	}
	return strings.Join(items, "; ")
}

// NotCheckedTooMany is CheckBringsIn's notChecked when the local database
// holds more advisories of some new packages (names) than one check reads
// (read, secdepdetail.MaxPackageAdvisories): those were checked against
// the first ones only, so the upgrade is not called free of known
// vulnerabilities. found are the vulnerabilities the check did find in
// any new version; they are named here, since a result that is not
// checked lists none.
func NotCheckedTooMany(names []string, read int, found []VulnerablePkg) string {
	var s strings.Builder
	fmt.Fprintf(&s, "the local advisory database holds more than %d advisories of %s, and only the first %d were read", read, strings.Join(names, ", "), read)
	if len(found) > 0 {
		s.WriteString("; known vulnerabilities found: " + vulnerableList(found))
	}
	s.WriteString(". Once the upgrade is in the project, scan it again: the dependency scan checks every advisory.")
	return s.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
