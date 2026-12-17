package secupgrade

import (
	"fmt"
	"path"
	"strings"
)

// choice.go turns a lookup's answers into what a person may try for a
// package pulled in by others (lane S6): upgrade a direct package that
// brings in a fixed version, refresh the package within the ranges already
// allowed, or, when no direct upgrade exists, the package manager's own
// override, a separate and clearly named choice. Each choice is one
// command; the trial runs it in place of the direct version change.

// Choice kinds.
const (
	ChoiceDirect   = "direct"
	ChoiceRefresh  = "refresh"
	ChoiceOverride = "override"
)

// ChoiceThisOnly picks, for a package the project lists itself, the smaller
// version that clears this finding alone in place of the suggested one.
const ChoiceThisOnly = "this_only"

// VersionChoice is one version a person may try for a package the project
// lists itself.
type VersionChoice struct {
	// ID is "" for the suggested version, or ChoiceThisOnly.
	ID      string `json:"id"`
	Version string `json:"version"`
	// Words say what the version is, next to it.
	Words string `json:"words"`
}

// VersionChoices are the versions to pick from, nil when there is only the
// suggested one.
func VersionChoices(f Finding) []VersionChoice {
	if f.Suggested == "" || f.ThisOnly == "" || f.ThisOnly == f.Suggested || f.Relationship == "transitive" {
		return nil
	}
	return []VersionChoice{
		{Version: f.Suggested, Words: "suggested"},
		{ID: ChoiceThisOnly, Version: f.ThisOnly, Words: "the smaller upgrade, for this finding"},
	}
}

// WithVersionChoice is the finding with the picked version as the one to
// try, and the choice left for a package pulled in by others ("" once the
// version is picked).
func (f Finding) WithVersionChoice(id string) (Finding, string) {
	if id != ChoiceThisOnly || VersionChoices(f) == nil {
		return f, id
	}
	f.Suggested = f.ThisOnly
	return f, ""
}

// Choice is one thing a person may try.
type Choice struct {
	// ID is "direct:<package>", "refresh" or "override".
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Label is the plain sentence the person picks.
	Label string `json:"label"`
	// Note says what the choice leaves, or what it forces.
	Note string `json:"note,omitempty"`
	// Apply is the command the trial runs to make the change.
	Apply string `json:"apply"`
	// Package, From and To are the change, for the commit message.
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// lookupManagers are the managers whose direct-package answers come from a
// lookup box (Python's is not built yet).
var lookupManagers = map[Manager]bool{ManagerNPM: true, ManagerGo: true}

// NeedsLookup reports whether the choices of an indirect offer wait for a
// lookup.
func NeedsLookup(o Offer) bool { return o.Indirect && lookupManagers[o.Manager] }

// ChoicesFor are an indirect offer's choices, given the lookup (nil before
// one ran; the npm and Go choices wait for it).
func ChoicesFor(f Finding, facts Facts, o Offer, lk *Lookup) []Choice {
	if !o.Indirect {
		return nil
	}
	var out []Choice
	if o.Manager == ManagerUV {
		out = append(out, uvRefresh(f))
		if c, ok := uvConstraint(f, facts); ok {
			out = append(out, c)
		}
		return out
	}
	if lk == nil {
		return nil
	}
	direct := 0
	for _, a := range lk.Answers {
		if a.Kind == AnswerUpgrade || a.Kind == AnswerRefresh {
			direct++
		}
	}
	refreshed := false
	for _, a := range lk.Answers {
		switch a.Kind {
		case AnswerUpgrade:
			c := directChoice(f, facts, o.Manager, a)
			if others := otherDirect(lk.Answers, a.Direct.Name); len(others) > 0 {
				c.Note = f.Name + " is also brought in by " + strings.Join(others, ", ") + ": this upgrade alone may leave " + f.Name + " " + f.Version + " there."
			}
			out = append(out, c)
		case AnswerRefresh:
			if !refreshed && o.Manager == ManagerNPM {
				refreshed = true
				out = append(out, Choice{
					ID: ChoiceRefresh, Kind: ChoiceRefresh, Package: f.Name, From: f.Version, To: a.Brings,
					Label: fmt.Sprintf("Refresh %s within the ranges the packages that pull it in already allow (npm update %s)", f.Name, f.Name),
					Apply: "npm update " + Quote(f.Name) + " --no-audit --no-fund",
				})
			}
		}
	}
	if direct == 0 {
		if c, ok := overrideChoice(f, o.Manager); ok {
			out = append(out, c)
		}
	}
	return out
}

// otherDirect are the other direct packages that bring the package in.
func otherDirect(as []Answer, except string) []string {
	var out []string
	for _, a := range as {
		if a.Direct.Name != except {
			out = append(out, a.Direct.Name)
		}
	}
	return out
}

// directChoice upgrades one direct package to the answer's version.
func directChoice(f Finding, facts Facts, m Manager, a Answer) Choice {
	c := Choice{
		ID: ChoiceDirect + ":" + a.Direct.Name, Kind: ChoiceDirect,
		Package: a.Direct.Name, From: a.Direct.Version, To: a.To,
		Label: fmt.Sprintf("Upgrade %s from %s to %s (it brings in %s %s)", a.Direct.Name, a.Direct.Version, a.To, f.Name, a.Brings),
	}
	if a.Brings == "" {
		c.Label = fmt.Sprintf("Upgrade %s from %s to %s (it no longer brings in %s)", a.Direct.Name, a.Direct.Version, a.To, f.Name)
	}
	switch m {
	case ManagerNPM:
		c.Apply = "npm install " + Quote(a.Direct.Name+"@"+a.To) + " --no-audit --no-fund"
		if facts.NPMExact[a.Direct.Name] {
			c.Apply = "npm install --save-exact " + Quote(a.Direct.Name+"@"+a.To) + " --no-audit --no-fund"
		}
		if a.NeedUpdate {
			// npm keeps a locked version the new range still allows.
			c.Apply += " && npm update " + Quote(f.Name) + " --no-audit --no-fund"
		}
	case ManagerGo:
		c.Apply = "go get " + Quote(a.Direct.Name+"@"+goVersion(a.To))
	}
	return c
}

// overrideChoice is the manager's own override to the suggested version.
func overrideChoice(f Finding, m Manager) (Choice, bool) {
	if f.Suggested == "" {
		return Choice{}, false
	}
	c := Choice{ID: ChoiceOverride, Kind: ChoiceOverride, Package: f.Name, From: f.Version, To: f.Suggested}
	switch m {
	case ManagerNPM:
		c.Label = fmt.Sprintf("Override: force %s to %s for every package that pulls it in (npm overrides in package.json)", f.Name, f.Suggested)
		c.Note = "An override sets the version whatever the packages that pull it in ask for; they were not built against it."
		c.Apply = "npm pkg set " + Quote("overrides["+f.Name+"]="+f.Suggested) + " && npm install --no-audit --no-fund"
	case ManagerGo:
		v := goVersion(f.Suggested)
		c.Label = fmt.Sprintf("Override: require %s %s in go.mod (go get %s@%s)", f.Name, v, f.Name, v)
		c.Note = "Go then uses that version for every module that pulls it in."
		c.Apply = "go get " + Quote(f.Name+"@"+v)
	default:
		return Choice{}, false
	}
	return c, true
}

// uvRefresh moves the lock file to the fixed version where the ranges
// already allow it.
func uvRefresh(f Finding) Choice {
	return Choice{
		ID: ChoiceRefresh, Kind: ChoiceRefresh, Package: f.Name, From: f.Version, To: f.Suggested,
		Label: fmt.Sprintf("Refresh %s to %s within the ranges the packages that pull it in allow (uv lock --upgrade-package)", f.Name, f.Suggested),
		Note:  "Looking up which Python package to upgrade is not built yet; this works only when those ranges already allow the fixed version.",
		Apply: "uv lock --upgrade-package " + Quote(f.Name+"=="+f.Suggested),
	}
}

// uvConstraint is uv's own constraint: a [tool.uv] constraint-dependencies
// table appended to pyproject.toml, offered when the file has no [tool.uv]
// table yet.
func uvConstraint(f Finding, facts Facts) (Choice, bool) {
	if f.Suggested == "" || facts.PyToolUV || !facts.Files["pyproject.toml"] || strings.ContainsAny(f.Name+f.Suggested, "\"'\\\n") {
		return Choice{}, false
	}
	table := fmt.Sprintf("\n[tool.uv]\nconstraint-dependencies = [\"%s>=%s\"]\n", f.Name, f.Suggested)
	return Choice{
		ID: ChoiceOverride, Kind: ChoiceOverride, Package: f.Name, From: f.Version, To: f.Suggested,
		Label: fmt.Sprintf("Constraint: require %s %s or later for every package that pulls it in (uv constraint-dependencies in pyproject.toml)", f.Name, f.Suggested),
		Note:  "A constraint narrows what uv may pick; if a package that pulls it in forbids the fixed version, the lock fails and the trial says so.",
		Apply: "printf '%s' " + Quote(table) + " >> pyproject.toml && uv lock",
	}, true
}

// ChoiceByID finds a choice ("" picks the first).
func ChoiceByID(cs []Choice, id string) (Choice, bool) {
	for _, c := range cs {
		if id == "" || c.ID == id {
			return c, true
		}
	}
	return Choice{}, false
}

// WithChoice is the plan with the choice's command as its version change.
func (p Plan) WithChoice(c Choice) Plan {
	p.Apply = c.Apply
	p.Choice = c.ID
	switch c.Kind {
	case ChoiceOverride:
		p.CommitMessage = fmt.Sprintf("Override %s from %s to %s\n\nMade by Observer's Try this upgrade.", c.Package, c.From, c.To)
	case ChoiceRefresh:
		p.CommitMessage = fmt.Sprintf("Refresh %s from %s\n\nMade by Observer's Try this upgrade.", c.Package, c.From)
	default:
		p.CommitMessage = fmt.Sprintf("Upgrade %s from %s to %s\n\nMade by Observer's Try this upgrade.", c.Package, c.From, c.To)
	}
	return p
}

// lockFileOf is the lock file whose content a lock check reads.
func lockFileOf(m Manager, relPath string) string {
	switch m {
	case ManagerNPM:
		return "package-lock.json"
	case ManagerGo:
		return "go.mod"
	case ManagerUV:
		return "uv.lock"
	case ManagerPoetry:
		return "poetry.lock"
	}
	return path.Base(relPath)
}

// LockFile is the file of the plan's folder a lock check reads.
func LockFile(m Manager, relPath string) string { return lockFileOf(m, relPath) }
