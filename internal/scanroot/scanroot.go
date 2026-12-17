package scanroot

import (
	"path/filepath"
	"strings"
)

// The reasons Decide gives.
const (
	// ReasonFilesystemRoot: the folder is a filesystem root ("/", "C:\").
	ReasonFilesystemRoot = "filesystem_root"
	// ReasonHome: the folder is the person's home folder.
	ReasonHome = "home"
	// ReasonKnownProject: the folder is inside a project already known.
	ReasonKnownProject = "known_project"
	// ReasonGitRoot: the folder is inside a git working tree.
	ReasonGitRoot = "git_root"
	// ReasonOwn: the folder is a project of its own.
	ReasonOwn = "own"
)

// Input is the resolved folder and what surrounds it. Every path is
// absolute with its symlinks resolved; the caller does that I/O.
type Input struct {
	// Folder is what the person named.
	Folder string
	// Home is the person's home folder ("" when not known).
	Home string
	// GitRoot is the git working tree containing Folder ("" when none).
	GitRoot string
	// Projects are the project roots already known.
	Projects []string
}

// Decision is what to scan and whether to record it as a project.
type Decision struct {
	// Root is the folder to scan: Folder itself, or the project it is part
	// of.
	Root string
	// Register is false for a folder that must never become a project (a
	// filesystem root, the home folder): the command line may still scan
	// it once, the dashboard refuses it.
	Register bool
	// Reason is one of the Reason* constants.
	Reason string
}

// PartOf reports whether the folder resolved to a project that contains
// it, so the caller says so ("web is part of shop: scan shop").
func (d Decision) PartOf(folder string) bool {
	return d.Register && d.Root != "" && filepath.Clean(d.Root) != filepath.Clean(folder)
}

// rule is one row: its id (the reason it gives, or "containing" for the
// row that names the container's own reason) and its test.
type rule struct {
	id    string
	apply func(in Input) (Decision, bool)
}

// rules are walked top-down; the first that applies decides.
var rules = []rule{
	{ReasonFilesystemRoot, func(in Input) (Decision, bool) {
		return Decision{Root: in.Folder, Reason: ReasonFilesystemRoot}, isFilesystemRoot(in.Folder)
	}},
	{ReasonHome, func(in Input) (Decision, bool) {
		return Decision{Root: in.Folder, Reason: ReasonHome}, in.Home != "" && samePath(in.Folder, in.Home)
	}},
	{"containing", func(in Input) (Decision, bool) {
		root, reason := containing(in)
		if root == "" {
			return Decision{}, false
		}
		return Decision{Root: root, Register: true, Reason: reason}, true
	}},
	{ReasonOwn, func(in Input) (Decision, bool) {
		return Decision{Root: in.Folder, Register: true, Reason: ReasonOwn}, true
	}},
}

// Decide applies the rule table to in.
func Decide(in Input) Decision {
	in.Folder = filepath.Clean(in.Folder)
	for _, r := range rules {
		if d, ok := r.apply(in); ok {
			return d
		}
	}
	return Decision{Root: in.Folder, Register: true, Reason: ReasonOwn}
}

// containing picks the closest project or git working tree that holds the
// folder (the folder itself included). A candidate that is the home folder
// or a filesystem root never counts: it is no project.
func containing(in Input) (string, string) {
	best, reason := "", ""
	consider := func(c, why string) {
		if c == "" {
			return
		}
		c = filepath.Clean(c)
		if isFilesystemRoot(c) || (in.Home != "" && samePath(c, in.Home)) || !within(in.Folder, c) {
			return
		}
		if len(c) > len(best) || (len(c) == len(best) && why == ReasonKnownProject) {
			best, reason = c, why
		}
	}
	for _, p := range in.Projects {
		consider(p, ReasonKnownProject)
	}
	consider(in.GitRoot, ReasonGitRoot)
	return best, reason
}

// within reports whether p is root or below it.
func within(p, root string) bool {
	if samePath(p, root) {
		return true
	}
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// isFilesystemRoot reports "/" or a volume root such as "C:\".
func isFilesystemRoot(p string) bool {
	p = filepath.Clean(p)
	return filepath.Dir(p) == p
}

func samePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }
