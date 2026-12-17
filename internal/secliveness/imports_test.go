package secliveness

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/importpin"
)

// TestNoForbiddenImports pins internal/secliveness pure (CLAUDE.md "Module
// Boundaries" rule 1): it decides; internal/seclivenessnet is the only
// package that sends, and the cmd layer reads the file.
func TestNoForbiddenImports(t *testing.T) {
	importpin.Check(t, importpin.Spec{
		Forbidden: []string{
			"database/sql",
			"net",
			"net/http",
			"net/http/httptest",
			"crypto/tls",
			"os",
			"os/exec",
			"io/ioutil",
			"log",
			"log/slog",
			"syscall",
			"github.com/fsnotify/fsnotify",
		},
		ForbiddenTrees: []string{
			"github.com/marmutapp/superbased-observer/internal/store",
			"github.com/marmutapp/superbased-observer/internal/seclivenessnet",
		},
		Reason: "internal/secliveness must stay pure: internal/seclivenessnet is the only package that sends",
	})
}
