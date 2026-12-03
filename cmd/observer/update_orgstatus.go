//go:build !sbo_omit_org_update

package main

import (
	"fmt"

	"github.com/marmutapp/superbased-observer/internal/update"
)

// update_orgstatus.go is the one update line `observer org status` prints
// (ledger UPD-13): when this node holds a verified manifest from its
// organization that is newer than the running binary, say so, and say how
// THIS install gets it. It matters most on a hosted organization, where the
// service publishes every stable release automatically: a node installed by a
// package manager (npm, pip, brew, a system package, the VS Code extension)
// is blocked{install_method} by design and would otherwise stay behind
// without a word. It reads only local state (buildUpdateStatus), adds no
// request, and is fail-soft: no line when the state cannot be read.

// updateHintRule is one row of the hint table.
type updateHintRule struct {
	match func(updateStatusReport) bool
	line  func(updateStatusReport) string
}

// updateHintRules is walked top-down; the first match decides.
func updateHintRules() []updateHintRule {
	head := func(r updateStatusReport) string {
		return fmt.Sprintf("Update: %s is published by your organization; this machine runs %s.", r.TargetVersion, r.InstalledVersion)
	}
	return []updateHintRule{
		{
			match: func(r updateStatusReport) bool { return !update.IsUpdateAvailable(r.InstalledVersion, r.TargetVersion) },
			line:  func(updateStatusReport) string { return "" },
		},
		{
			match: func(r updateStatusReport) bool { return !r.SelfApply },
			line: func(r updateStatusReport) string {
				return fmt.Sprintf("%s This install (%s) does not update itself: %s", head(r), r.InstallMethod, r.Advice)
			},
		},
		{
			match: func(r updateStatusReport) bool { return r.AutoApply },
			line: func(r updateStatusReport) string {
				return head(r) + " It applies automatically (`observer update status` shows the window)."
			},
		},
		{
			match: func(updateStatusReport) bool { return true },
			line: func(r updateStatusReport) string {
				return head(r) + " Apply it with `observer update apply`."
			},
		},
	}
}

// updateHintLine returns the org status update line for rep, "" for none.
func updateHintLine(rep updateStatusReport) string {
	for _, r := range updateHintRules() {
		if r.match(rep) {
			return r.line(rep)
		}
	}
	return ""
}

// orgStatusUpdateLines is the line for this node, read from its local update
// state; none when that state cannot be read.
func orgStatusUpdateLines() []string {
	rep, err := buildUpdateStatus()
	if err != nil {
		return nil
	}
	if l := updateHintLine(rep); l != "" {
		return []string{l}
	}
	return nil
}
