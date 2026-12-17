package secupgrade

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Manager is a package manager the trial applies a version with.
type Manager string

// The package managers of v1 (direct dependencies only).
const (
	ManagerNPM    Manager = "npm"
	ManagerGo     Manager = "go"
	ManagerPip    Manager = "pip"
	ManagerUV     Manager = "uv"
	ManagerPoetry Manager = "poetry"
)

// Step kinds, in the order a plan runs them.
const (
	KindInstall = "install"
	KindBuild   = "build"
	KindTest    = "test"
	KindReset   = "reset"
	KindApply   = "apply"
	KindCommit  = "commit"
)

// Phases a step belongs to.
const (
	PhaseBefore = "before"
	PhaseApply  = "apply"
	PhaseAfter  = "after"
	PhaseCommit = "commit"
)

// MaxCommandBytes caps one command a person may edit.
const MaxCommandBytes = 2000

// Facts are what the caller read from the project before the run, from the
// folder that holds the finding's manifest or lockfile (Subdir). Every map
// may be nil.
type Facts struct {
	// Files are the base names present in Subdir (package.json,
	// package-lock.json, go.mod, requirements.txt, pyproject.toml, uv.lock,
	// poetry.lock).
	Files map[string]bool
	// NPMScripts are package.json's scripts.
	NPMScripts map[string]string
	// NPMDeps are the names package.json lists in dependencies,
	// devDependencies, optionalDependencies and peerDependencies.
	NPMDeps map[string]bool
	// NPMExact are the names package.json pins to one exact version: the
	// version change keeps such a pin exact (npm would write a caret range).
	NPMExact map[string]bool
	// PyNames are the normalized (PEP 503) names pyproject.toml or the
	// requirements file lists as the project's own dependencies.
	PyNames map[string]bool
	// HasTests says the folder holds test files of its language (Go:
	// *_test.go; Python: test_*.py, *_test.py or a tests folder).
	HasTests bool
	// HasPytest says pytest is listed among the dependencies.
	HasPytest bool
	// PyToolUV says pyproject.toml has a [tool.uv] table.
	PyToolUV bool
}

// Finding is the dependency finding the trial is for.
type Finding struct {
	// Ecosystem is the OSV ecosystem ("npm", "Go", "PyPI").
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Suggested is the smallest version that clears this finding and every
	// other known advisory of the package (the other open findings of the
	// same package and version, and the local database), "" when none is
	// clear.
	Suggested string `json:"suggested"`
	// SuggestedWords says why Suggested and not a smaller version: "3.1.10
	// fixes this and 1 other finding in ejs. 3.1.7 fixes only this one."
	// ("" when there is nothing to add).
	SuggestedWords string `json:"suggested_words,omitempty"`
	// ThisOnly is the smaller version that clears this finding but leaves
	// another known advisory of the package ("" when Suggested is already
	// the smallest). A person may try it instead (VersionChoices).
	ThisOnly string `json:"this_only,omitempty"`
	// Relationship is what the lockfile states: "direct", "transitive" or
	// "" when it does not say.
	Relationship string `json:"relationship,omitempty"`
	// IntroducedBy are the packages the lockfile says depend on it.
	IntroducedBy []string `json:"introduced_by,omitempty"`
	// RelPath is the manifest or lockfile the finding was located in, from
	// the project root ("" when it was not located).
	RelPath string `json:"rel_path,omitempty"`
	// Affected are the affected ranges of every known advisory of the
	// package: a version is fixed when it is in none of them (lane S6).
	// Empty: fixed from Suggested on.
	Affected []Range `json:"affected,omitempty"`
}

// Offer is whether the trial is offered for a finding, and why not.
type Offer struct {
	Offered bool
	// Reason is one plain sentence when not offered.
	Reason  string
	Manager Manager
	// Subdir is the folder the commands run in, relative to the project
	// root ("." for the root).
	Subdir string
	// Indirect says the package is pulled in by others: the version change
	// is a choice (ChoicesFor), made after a lookup for npm and Go (lane
	// S6).
	Indirect bool
}

// managerRow is one package manager: how it is picked, the registry hosts
// its installs reach and the commands of a plan.
type managerRow struct {
	manager   Manager
	ecosystem string
	// lockfile picks the row from the base name of the finding's file.
	lockfile func(base string) bool
	// tool is the program the steps need on PATH.
	tool  string
	hosts []string
	// direct reports whether the project lists the package itself.
	direct              func(f Finding, facts Facts) bool
	install, build, tst func(f Finding, facts Facts) string
	apply               func(f Finding, facts Facts) string
}

var npmTestPlaceholder = regexp.MustCompile(`no test specified`)

var managerRows = []managerRow{
	{
		manager: ManagerNPM, ecosystem: "npm", tool: "npm",
		lockfile: named("package-lock.json", "npm-shrinkwrap.json"),
		hosts:    []string{"registry.npmjs.org"},
		direct: func(f Finding, facts Facts) bool {
			return f.Relationship == "direct" || (f.Relationship == "" && facts.NPMDeps[f.Name])
		},
		install: func(_ Finding, facts Facts) string {
			if facts.Files["package-lock.json"] || facts.Files["npm-shrinkwrap.json"] {
				return "npm ci"
			}
			return "npm install"
		},
		build: func(_ Finding, facts Facts) string {
			if strings.TrimSpace(facts.NPMScripts["build"]) == "" {
				return ""
			}
			return "npm run build"
		},
		tst: func(_ Finding, facts Facts) string {
			t := strings.TrimSpace(facts.NPMScripts["test"])
			if t == "" || npmTestPlaceholder.MatchString(t) {
				return ""
			}
			return "npm test"
		},
		apply: func(f Finding, facts Facts) string {
			if facts.NPMExact[f.Name] {
				return "npm install --save-exact " + Quote(f.Name+"@"+f.Suggested)
			}
			return "npm install " + Quote(f.Name+"@"+f.Suggested)
		},
	},
	{
		manager: ManagerGo, ecosystem: "Go", tool: "go",
		lockfile: named("go.mod", "go.sum"),
		hosts:    []string{"proxy.golang.org", "sum.golang.org"},
		direct:   func(f Finding, _ Facts) bool { return f.Relationship == "direct" },
		install:  func(Finding, Facts) string { return "go mod download" },
		build:    func(Finding, Facts) string { return "go build ./..." },
		tst: func(_ Finding, facts Facts) string {
			if !facts.HasTests {
				return ""
			}
			return "go test ./..."
		},
		apply: func(f Finding, _ Facts) string {
			v := f.Suggested
			if !strings.HasPrefix(v, "v") {
				v = "v" + v
			}
			return "go get " + Quote(f.Name+"@"+v)
		},
	},
	{
		manager: ManagerUV, ecosystem: "PyPI", tool: "uv",
		lockfile: named("uv.lock"),
		hosts:    []string{"pypi.org", "files.pythonhosted.org"},
		direct:   pyDirect,
		install:  func(Finding, Facts) string { return "uv sync" },
		build:    func(Finding, Facts) string { return "" },
		tst: func(_ Finding, facts Facts) string {
			if !facts.HasTests {
				return ""
			}
			return "uv run python -m pytest -q"
		},
		// The lockfile only, within the project's own constraints: the
		// smallest change. A constraint that forbids the version fails the
		// step, and the trial reads "could not run".
		apply: func(f Finding, _ Facts) string {
			return "uv lock --upgrade-package " + Quote(f.Name+"=="+f.Suggested)
		},
	},
	{
		manager: ManagerPoetry, ecosystem: "PyPI", tool: "poetry",
		lockfile: named("poetry.lock"),
		hosts:    []string{"pypi.org", "files.pythonhosted.org"},
		direct:   pyDirect,
		install:  func(Finding, Facts) string { return "poetry install --no-root" },
		build:    func(Finding, Facts) string { return "" },
		tst: func(_ Finding, facts Facts) string {
			if !facts.HasTests {
				return ""
			}
			return "poetry run python -m pytest -q"
		},
		apply: func(f Finding, _ Facts) string {
			return "poetry add " + Quote(f.Name+"@^"+f.Suggested)
		},
	},
	{
		manager: ManagerPip, ecosystem: "PyPI", tool: "python3",
		lockfile: func(b string) bool {
			l := strings.ToLower(b)
			return strings.HasPrefix(l, "requirements") && strings.HasSuffix(l, ".txt")
		},
		hosts:  []string{"pypi.org", "files.pythonhosted.org"},
		direct: pyDirect,
		install: func(f Finding, _ Facts) string {
			return "python3 -m venv .venv && .venv/bin/python -m pip install -q -r " + Quote(path.Base(f.RelPath))
		},
		build: func(Finding, Facts) string { return "" },
		tst: func(_ Finding, facts Facts) string {
			switch {
			case !facts.HasTests:
				return ""
			case facts.HasPytest:
				return ".venv/bin/python -m pytest -q"
			default:
				return ".venv/bin/python -m unittest discover -q"
			}
		},
		// pip has no command that edits a requirements file, so the pinned
		// line is rewritten in place: the exact name (any case, PEP 503
		// separators) and the exact old version, nothing else on the line.
		apply: func(f Finding, _ Facts) string {
			return "sed -i -E " + Quote(requirementsSed(f.Name, f.Version, f.Suggested)) + " " + Quote(path.Base(f.RelPath))
		},
	},
}

// named matches any of the base names, ignoring case.
func named(names ...string) func(string) bool {
	return func(b string) bool {
		for _, n := range names {
			if strings.EqualFold(b, n) {
				return true
			}
		}
		return false
	}
}

// pyDirect: the project's own manifest lists the package.
func pyDirect(f Finding, facts Facts) bool { return facts.PyNames[NormalizePyName(f.Name)] }

var pep503Run = regexp.MustCompile(`[-_.]+`)

// NormalizePyName is PEP 503's comparable form of a Python package name.
func NormalizePyName(name string) string {
	return pep503Run.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// requirementsSed is the sed expression that rewrites one exact pin.
func requirementsSed(name, from, to string) string {
	var n strings.Builder
	for _, part := range pep503Run.Split(strings.ToLower(name), -1) {
		if n.Len() > 0 {
			n.WriteString("[-_.]+")
		}
		for _, r := range part {
			if r >= 'a' && r <= 'z' {
				n.WriteString("[" + string(r) + string(r-'a'+'A') + "]")
			} else {
				n.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
	}
	return fmt.Sprintf(`s/^(%s[[:space:]]*==[[:space:]]*)%s([[:space:]]*([;#].*)?)$/\1%s\2/`, n.String(), regexp.QuoteMeta(from), to)
}

// rowFor picks the manager row of a finding: its ecosystem and the base
// name of the file it was located in.
func rowFor(f Finding) (managerRow, bool) {
	base := path.Base(f.RelPath)
	for _, r := range managerRows {
		if r.ecosystem == f.Ecosystem && r.lockfile(base) {
			return r, true
		}
	}
	return managerRow{}, false
}

// offerRules are the reasons a trial is not offered, walked top-down; the
// first that applies is the answer.
var offerRules = []struct {
	applies func(f Finding, row managerRow, found bool, facts Facts) bool
	reason  func(f Finding) string
}{
	{
		applies: func(f Finding, _ managerRow, _ bool, _ Facts) bool {
			return f.Ecosystem != "npm" && f.Ecosystem != "Go" && f.Ecosystem != "PyPI"
		},
		reason: func(f Finding) string {
			return "Not offered yet for " + f.Ecosystem + " packages: npm, Go and Python come first."
		},
	},
	{
		applies: func(f Finding, _ managerRow, _ bool, _ Facts) bool { return f.Suggested == "" },
		reason: func(Finding) string {
			return "Not offered: the advisories give no single smallest fixed version to try."
		},
	},
	{
		applies: func(f Finding, _ managerRow, found bool, _ Facts) bool { return !found },
		reason: func(f Finding) string {
			if f.RelPath == "" {
				return "Not offered: the finding was not located in a manifest or lockfile."
			}
			return "Not offered yet for " + path.Base(f.RelPath) + ": npm (package-lock.json), Go (go.mod) and Python (requirements.txt, uv.lock, poetry.lock) come first."
		},
	},
	{
		applies: func(f Finding, row managerRow, _ bool, facts Facts) bool {
			return isIndirect(f, row, facts) && !indirectManagers[row.manager]
		},
		reason: func(f Finding) string {
			by := " is not one of the project's own dependencies"
			if len(f.IntroducedBy) > 0 {
				by = " is pulled in by " + strings.Join(f.IntroducedBy, ", ")
			}
			return "Not offered yet: " + f.Name + by + ", and for " + path.Base(f.RelPath) + " upgrading a package pulled in by others comes later (npm, Go and uv come first)."
		},
	},
}

// indirectManagers are the managers that offer a trial for a package
// pulled in by others (lane S6).
var indirectManagers = map[Manager]bool{ManagerNPM: true, ManagerGo: true, ManagerUV: true}

// isIndirect reports a package the project does not list itself.
func isIndirect(f Finding, row managerRow, facts Facts) bool {
	return f.Relationship == "transitive" || !row.direct(f, facts)
}

// OfferFor decides whether the trial is offered for a finding. It is
// offered for a dependency of a supported package manager with one
// suggested version: a direct one changes its own version, one pulled in
// by others (npm, Go, uv) is Indirect and waits for a choice.
func OfferFor(f Finding, facts Facts) Offer {
	row, found := rowFor(f)
	for _, rule := range offerRules {
		if rule.applies(f, row, found, facts) {
			return Offer{Reason: rule.reason(f)}
		}
	}
	sub := path.Dir(path.Clean("/" + f.RelPath))
	sub = strings.TrimPrefix(sub, "/")
	if sub == "" {
		sub = "."
	}
	return Offer{Offered: true, Manager: row.manager, Subdir: sub, Indirect: isIndirect(f, row, facts)}
}

// Step is one command of a plan.
type Step struct {
	Phase   string `json:"phase"`
	Kind    string `json:"kind"`
	Command string `json:"command"`
	// Editable says a person may change the command before the run.
	Editable bool `json:"editable"`
}

// Plan is the trial's command list and its registry hosts.
type Plan struct {
	Manager Manager `json:"manager"`
	// Tool is the program the steps need on PATH.
	Tool   string `json:"tool"`
	Subdir string `json:"subdir"`
	// Hosts are the package manager's registry hosts, before the machine's
	// and the organization's lists narrow them.
	Hosts []string `json:"hosts"`
	// Install, Build and Test are the editable commands ("" skips the
	// step; an empty test means nothing is proved).
	Install string `json:"install"`
	Build   string `json:"build"`
	Test    string `json:"test"`
	// Apply is the version change, CommitMessage the commit's message.
	// For a package pulled in by others both come from the chosen Choice
	// ("" until one is chosen: such a plan does not run).
	Apply         string `json:"apply"`
	CommitMessage string `json:"commit_message"`
	// Choice is the chosen Choice's ID ("" for a direct package).
	Choice string `json:"choice,omitempty"`
}

// PlanFor builds the default plan of an offered finding.
func PlanFor(f Finding, facts Facts, o Offer) (Plan, error) {
	if !o.Offered {
		return Plan{}, fmt.Errorf("secupgrade: not offered: %s", o.Reason)
	}
	row, ok := rowFor(f)
	if !ok || row.manager != o.Manager {
		return Plan{}, fmt.Errorf("secupgrade: no package manager for %s", f.RelPath)
	}
	hosts := append([]string(nil), row.hosts...)
	sort.Strings(hosts)
	p := Plan{
		Manager: row.manager, Tool: row.tool, Subdir: o.Subdir, Hosts: hosts,
		Install: row.install(f, facts), Build: row.build(f, facts), Test: row.tst(f, facts),
	}
	if !o.Indirect {
		p.Apply = row.apply(f, facts)
		p.CommitMessage = fmt.Sprintf("Upgrade %s from %s to %s\n\nMade by Observer's Try this upgrade.", f.Name, f.Version, f.Suggested)
	}
	return p, nil
}

// WithEdits returns the plan with the person's install, build and test
// commands, each checked.
func (p Plan) WithEdits(install, build, test string) (Plan, error) {
	for _, c := range []struct{ name, v string }{{"install", install}, {"build", build}, {"test", test}} {
		if err := checkCommand(c.v); err != nil {
			return Plan{}, fmt.Errorf("the %s command %w", c.name, err)
		}
	}
	p.Install, p.Build, p.Test = strings.TrimSpace(install), strings.TrimSpace(build), strings.TrimSpace(test)
	if p.Install == "" {
		return Plan{}, fmt.Errorf("the install command is empty: the trial needs one")
	}
	return p, nil
}

// checkCommand refuses a command that is too long or holds a control
// character other than a tab.
func checkCommand(c string) error {
	if len(c) > MaxCommandBytes {
		return fmt.Errorf("is longer than %d bytes", MaxCommandBytes)
	}
	for _, r := range c {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return fmt.Errorf("holds a control character (one line only)")
		}
	}
	return nil
}

// Steps is the plan's fixed order. An empty build or test is left out.
func (p Plan) Steps() []Step {
	var out []Step
	add := func(phase, kind, cmd string, editable bool) {
		if strings.TrimSpace(cmd) != "" {
			out = append(out, Step{Phase: phase, Kind: kind, Command: cmd, Editable: editable})
		}
	}
	for _, phase := range []string{PhaseBefore, PhaseAfter} {
		if phase == PhaseAfter {
			// The copy goes back to its commit before the version is applied,
			// so the commit holds the upgrade and nothing the first run wrote.
			add(PhaseApply, KindReset, "git checkout -- .", false)
			add(PhaseApply, KindApply, p.Apply, false)
		}
		add(phase, KindInstall, p.Install, true)
		add(phase, KindBuild, p.Build, true)
		add(phase, KindTest, p.Test, true)
	}
	add(PhaseCommit, KindCommit, "git add -u && git -c core.hooksPath=/dev/null commit -q -m "+Quote(p.CommitMessage), false)
	return out
}

// Quote quotes s for a POSIX shell.
func Quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./_^-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RunHosts are the registry hosts the run may reach: those of the plan that
// the machine's and the organization's lists allow (allowed is the
// effective list's check; nil allows every host).
func RunHosts(registry []string, allowed func(host string) bool) []string {
	var out []string
	for _, h := range registry {
		if allowed == nil || allowed(h) {
			out = append(out, h)
		}
	}
	return out
}
