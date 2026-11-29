package idjag

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins the verifier pure: no network, no SQL, no file
// watching, and nothing of the org server, the gateway or Agent Access's
// stores (the issuer trust policy arrives as a value).
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net/http",
			"net",
			"os/exec",
			"github.com/fsnotify/fsnotify",
		},
		ForbiddenPrefixes: []string{
			"github.com/marmutapp/superbased-observer/internal/orgserver",
			"github.com/marmutapp/superbased-observer/internal/aigateway",
			"github.com/marmutapp/superbased-observer/internal/mcpgw",
		},
		Reason: "internal/agentid/idjag is a pure ID-JAG verifier, tested against mock keys only (plan decision D-33)",
	})
}
