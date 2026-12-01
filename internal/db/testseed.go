package db

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// testFreshSeeder is the function [Open] offers a brand-new database path to
// inside a test binary (see [SetTestFreshSeeder]); nil means none.
var testFreshSeeder atomic.Pointer[func(path string)]

// SetTestFreshSeeder installs seed for the rest of this TEST BINARY: before
// [Open] opens a file path under os.TempDir(), it calls seed(path), which may
// write a fully migrated database image there (internal/db/dbtemplate
// SeedFresh) so Open finds the schema at head and skips replaying the whole
// migration chain. A package whose production code opens its own databases
// (cmd/observer: every CLI command opens the node database through Open)
// installs it once in TestMain; without it every test that runs such a
// command on a fresh temp config migrated from scratch, about 13 seconds
// under -race (2026-12-01 test-load review).
//
// It is inert outside a test binary (testing.Testing() is false: the call
// does nothing, so a production build never seeds), it only ever offers a
// plain file path under os.TempDir() (never a "file:" URI, never ":memory:",
// never the live data directory: [GuardLiveDB] runs first), and seed must
// leave the path either untouched or holding a complete database. nil
// uninstalls it.
func SetTestFreshSeeder(seed func(path string)) {
	if !testing.Testing() {
		return
	}
	if seed == nil {
		testFreshSeeder.Store(nil)
		return
	}
	testFreshSeeder.Store(&seed)
}

// seedFreshForTest offers path to the installed test seeder, if any.
func seedFreshForTest(path string) {
	p := testFreshSeeder.Load()
	if p == nil || !seedablePath(path) {
		return
	}
	(*p)(path)
}

// seedablePath reports whether path is a plain file path under
// os.TempDir(): the only paths a test seeder is offered.
func seedablePath(path string) bool {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file:") || strings.ContainsRune(path, '?') {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(tmp, abs)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}
