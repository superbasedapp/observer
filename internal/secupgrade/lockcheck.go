package secupgrade

import (
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// lockcheck.go reads the lock file of the commit a trial brought back
// (lane S6): does it still hold the vulnerable version? The host reads the
// file from the returned branch and passes the bytes in.

// LockCheck is a trial's lock file check.
type LockCheck struct {
	File string `json:"file"`
	// Holds says the vulnerable version is still there; Known that the
	// file was read and answers it.
	Holds bool `json:"holds"`
	Known bool `json:"known"`
	// Words is one plain sentence.
	Words string `json:"words"`
}

// CheckLock reads a lock file of the manager for the finding's version.
func CheckLock(f Finding, m Manager, file string, b []byte) LockCheck {
	holds, known := lockHolds(f, m, b)
	c := LockCheck{File: file, Holds: holds, Known: known}
	switch {
	case !known:
		c.Words = "Could not tell from " + file + " whether " + f.Name + " " + f.Version + " is still there."
	case holds:
		c.Words = file + " still holds " + f.Name + " " + f.Version + "."
	default:
		c.Words = file + " no longer holds " + f.Name + " " + f.Version + "."
	}
	return c
}

func lockHolds(f Finding, m Manager, b []byte) (holds, known bool) {
	if len(b) == 0 {
		return false, false
	}
	switch m {
	case ManagerNPM:
		l, ok := parseNPMLock(b)
		if !ok {
			return false, false
		}
		for key, e := range l.Packages {
			if key != "" && npmKeyName(key) == f.Name && e.Version == f.Version {
				return true, true
			}
		}
		return false, true
	case ManagerGo:
		mf, err := modfile.ParseLax("go.mod", b, nil)
		if err != nil {
			return false, false
		}
		for _, r := range mf.Require {
			if r.Mod.Path == f.Name {
				return r.Mod.Version == goVersion(f.Version), true
			}
		}
		// A go.mod from Go 1.17 on lists every module the build needs.
		if mf.Go != nil && semver.Compare("v"+mf.Go.Version, "v1.17") >= 0 {
			return false, true
		}
		return false, false
	case ManagerUV, ManagerPoetry:
		var l struct {
			Package []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
			} `toml:"package"`
		}
		if _, err := toml.Decode(string(b), &l); err != nil {
			return false, false
		}
		for _, p := range l.Package {
			if NormalizePyName(p.Name) == NormalizePyName(f.Name) && p.Version == f.Version {
				return true, true
			}
		}
		return false, true
	case ManagerPip:
		pin := regexp.MustCompile(`^\s*` + pyNamePattern(f.Name) + `\s*==\s*` + regexp.QuoteMeta(f.Version) + `\s*([;#].*)?$`)
		for _, line := range strings.Split(string(b), "\n") {
			if pin.MatchString(line) {
				return true, true
			}
		}
		return false, true
	}
	return false, false
}

// pyNamePattern matches a Python name in any case and PEP 503 spelling.
func pyNamePattern(name string) string {
	var n strings.Builder
	n.WriteString("(?i)")
	for i, part := range pep503Run.Split(strings.ToLower(name), -1) {
		if i > 0 {
			n.WriteString("[-_.]+")
		}
		n.WriteString(regexp.QuoteMeta(part))
	}
	return n.String()
}

// MaxLockBytes caps one lock file read for a lock check or a lookup.
const MaxLockBytes = 32 << 20
