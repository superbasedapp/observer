package credscrub

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the detector pure and dependency-free: it is
// the ONE credential detector of both planes' tool-call recorders (the org
// admin assistant's chat gate and step traces, and the node side), so it may
// import the standard library only, and none of the I/O packages.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden:         []string{"database/sql", "net/http", "os/exec", "net", "os"},
		ForbiddenTrees:    []string{"github.com/fsnotify/fsnotify"},
		ForbiddenPrefixes: []string{"github.com/marmutapp/superbased-observer/"},
		Reason:            "internal/credscrub must stay pure, standard library only",
	})
}
