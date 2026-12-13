//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_hosts.go is the cmd side of a box assessment's extra hosts
// (secassess/box_hosts.go): whether the tree is a Go project that fetches modules,
// which extra hosts a box may be asked for, and the ones the run's boxes were read
// back as reaching, for the report.
//
// Ported from the fork's security_assess_box_hosts.go. The fork read what a box
// could reach from the create answer's own words (madeBox.allow); here it is the
// network the row reported when the box's posture was read back, the same read the
// posture rule judges (a limited network whose hosts the row did not report is
// refused before this is ever read).

// boxGoModMax bounds the go.mod read.
const boxGoModMax = 1 << 20

// boxExtraNames are the extra hosts of one box ("run" or "fetch").
func boxExtraNames(box string) []string {
	var out []string
	for _, e := range secassess.BoxExtraHosts() {
		if e.Box == box {
			out = append(out, e.Host)
		}
	}
	return out
}

// boxWithout is hosts less the ones in drop (case does not matter).
func boxWithout(hosts, drop []string) []string {
	var out []string
	for _, h := range hosts {
		if !slices.ContainsFunc(drop, func(d string) bool { return strings.EqualFold(strings.TrimSpace(d), strings.TrimSpace(h)) }) {
			out = append(out, h)
		}
	}
	return out
}

// boxGoModulesAt says whether dir is a Go project whose tests fetch modules: a
// go.mod (a regular file, read up to 1 MiB) that requires a module, and no
// vendor/modules.txt. A link is not followed, in go.mod's own name or in a folder
// below dir: the file is opened by boxOpenRegular, which checks the file and opens
// it as one step (a swap between the check and the open is refused), the way the
// upload and the review read a project file.
func boxGoModulesAt(dir string) bool {
	if dir == "" {
		return false
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	f, err := boxOpenRegular(real, "go.mod")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, boxGoModMax))
	if err != nil {
		return false
	}
	_, verr := os.Lstat(filepath.Join(real, "vendor", "modules.txt")) //nolint:gosec // G703: the project's own folder, resolved above; only whether it exists is read
	return secassess.BoxGoNeedsModules(b, verr == nil || !errors.Is(verr, os.ErrNotExist))
}

// boxReaches says the box was read back as able to reach every host named. A box
// that is not made, or whose posture was not read, reaches nothing.
func boxReaches(l *boxLeg, hosts []string) bool {
	if l == nil || l.box == nil {
		return false
	}
	for _, h := range hosts {
		if !slices.ContainsFunc(l.reached, func(a string) bool { return strings.EqualFold(a, h) }) {
			return false
		}
	}
	return true
}

// narrowHosts is a box's asked hosts less its extra hosts when they are off now: the
// run's own choice, or the setting as it is on disk at the time of the run (a
// Settings change applies without a restart). It only ever narrows what the plan
// showed and the consent named.
func (r *assessBoxRun) narrowHosts(hosts []string, box string) []string {
	if r.in.NoExtraHosts || !r.cfg.Security.Assessments.BoxExtraHosts {
		return boxWithout(hosts, boxExtraNames(box))
	}
	return hosts
}

// extraHostsReached are the extra hosts the run's boxes were read back as reaching
// (the fetch box's too: it is deleted before the others are made).
func (r *assessBoxRun) extraHostsReached() []string {
	var lists [][]string
	for _, k := range boxKinds {
		if l := r.legs[k]; l != nil {
			lists = append(lists, l.reached)
		}
	}
	var out []string
	for _, l := range lists {
		for _, h := range l {
			if _, ok := secassess.BoxExtraHostOf(h); ok && !slices.Contains(out, strings.ToLower(h)) {
				out = append(out, strings.ToLower(h))
			}
		}
	}
	return out
}
