package dbtemplate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/db/forkmigrations"
	"github.com/marmutapp/superbased-observer/internal/db/migrations"
	"github.com/marmutapp/superbased-observer/internal/db/templatecache"
)

// DisableEnv names the opt-out switch. Setting it to "0" on the command line
// makes every [Open] in the run behave exactly like [db.Open] — see the
// package doc.
const DisableEnv = "OBSERVER_DBTEST_SQLITE_TEMPLATE"

// enabled is resolved ONCE at package-init time, before any test function can
// run. Reading it per call would let t.Setenv flip the mechanism halfway
// through a binary, which would make a "template artefact" bisect meaningless
// and would race the sync.Once below under t.Parallel.
var enabled = os.Getenv(DisableEnv) != "0"

// Enabled reports whether this binary is using the template. Exported so a
// staleness guard can skip itself when the operator opted out.
func Enabled() bool { return enabled }

// Open is a drop-in replacement for [db.Open] in test code: same arguments,
// same results, same cleanup obligations. It seeds opt.Path from a
// pre-migrated template when the path is brand new, then calls [db.Open].
//
// It is deliberately behaviour-preserving:
//
//   - [db.GuardLiveDB] runs FIRST, so a refused path still gets no file
//     created. Copying before the guard would defeat the point of it.
//   - An EXISTING file is never touched. Tests that close and reopen a path,
//     that pre-seed a file to observe how Open handles it, or that hand Open
//     a snapshot they just wrote, see their own bytes.
//   - ":memory:" and an empty path fall straight through.
//   - Every template failure falls back to a plain [db.Open]. The fallback is
//     correct, only slow; the callers' staleness guards (for example
//     internal/intelligence/dashboard's TestTemplateDBMatchesMigrationSet)
//     are what keep a silent permanent fallback from going unnoticed.
func Open(ctx context.Context, opts db.Options) (*sql.DB, error) {
	database, _, err := OpenSeeded(ctx, opts)
	return database, err
}

// OpenSeeded is [Open] plus the fact of whether this call actually seeded
// from the template.
//
// That second return exists so a test can assert the speedup. Without it the
// mechanism is unpinnable: if the copy silently stopped happening every test
// would still PASS — just slowly — and the suite would drift back to the
// 40-minute cliff with nothing red. Returning the fact per call, rather than
// counting copies in a package global, keeps it correct under t.Parallel.
func OpenSeeded(ctx context.Context, opts db.Options) (*sql.DB, bool, error) {
	seeded := false
	if enabled && opts.Path != "" && opts.Path != ":memory:" {
		if err := db.GuardLiveDB(opts.Path); err != nil {
			return nil, false, err
		}
		if isFreshPath(opts.Path) {
			if image, terr := Bytes(); terr == nil {
				if writeFile(opts.Path, image) == nil {
					seeded = true
				}
			}
		}
	}
	database, err := db.Open(ctx, opts)
	return database, seeded, err
}

// OpenFresh is [db.Open] under an explicit name. Migration-behaviour tests
// call it instead of [Open] so that "this test exercises the real chain from
// scratch" is stated in the code rather than inferred from which helper the
// file happened to use.
func OpenFresh(ctx context.Context, opts db.Options) (*sql.DB, error) {
	// A test binary that installed SeedFresh as db's fresh-path seeder must
	// still migrate this path from scratch: mark it so SeedFresh leaves it.
	freshPaths.Store(opts.Path, true)
	defer freshPaths.Delete(opts.Path)
	return db.Open(ctx, opts)
}

// freshPaths are the paths an OpenFresh call is migrating from scratch, and
// buildingPath the one buildTemplate is migrating: SeedFresh leaves both
// alone (the second would otherwise wait on the template it is building).
var (
	freshPaths   sync.Map
	buildingPath atomic.Pointer[string]
)

// SeedFresh writes the migrated template image at path when nothing at all
// lives there yet (isFreshPath), and does nothing otherwise or when the
// template is disabled or cannot be built (the caller then migrates as
// before). It is the seeder a test binary installs with
// db.SetTestFreshSeeder, so production code under test that opens its own
// database (a CLI command, the daemon) starts from the template the way
// Open does for a test's own fixture. OpenFresh's paths and the template
// build are never seeded.
func SeedFresh(path string) {
	if !enabled || path == "" || path == ":memory:" {
		return
	}
	if _, ok := freshPaths.Load(path); ok {
		return
	}
	if b := buildingPath.Load(); b != nil && *b == path {
		return
	}
	if !isFreshPath(path) {
		return
	}
	if image, err := Bytes(); err == nil {
		_ = writeFile(path, image)
	}
}

var (
	templateOnce  sync.Once
	templateImage []byte
	templateErr   error
)

// Bytes returns the fully migrated template database as a byte image, read
// once per process.
//
// The image comes from internal/db/templatecache, which keeps one template per
// migration set in the OS temp directory and builds it at most once per
// machine under a file lock, so a run of many test binaries pays the
// migration chain once rather than once per binary. The image is then held in
// memory, so no TestMain is required of any caller. A failed build is
// remembered and returned to EVERY later caller, so the failure is loud and
// uniform rather than a per-test flake.
func Bytes() ([]byte, error) {
	templateOnce.Do(func() {
		spec := templatecache.SQLite("agent", migrations.Files)
		spec.Tracks = []fs.FS{forkmigrations.Files} // db.Open runs the fork track too
		templateImage, templateErr = templatecache.Image(spec, buildTemplate)
		if templateErr != nil {
			templateErr = fmt.Errorf("dbtemplate: %w", templateErr)
		}
	})
	return templateImage, templateErr
}

// buildTemplate migrates a new database at path from scratch and closes it as
// one self-contained file.
func buildTemplate(path string) error {
	ctx := context.Background()
	buildingPath.Store(&path)
	defer buildingPath.Store(nil)
	database, err := db.Open(ctx, db.Options{Path: path})
	if err != nil {
		return fmt.Errorf("build template: %w", err)
	}
	// Fold the WAL back into the main file before closing: a copy of the main
	// file alone is only a complete database if nothing is left in the
	// sidecar. Without this the copy silently loses every migration still
	// sitting in -wal, and db.Open would replay the whole chain on top of it.
	//
	// The Exec is NOT the guarantee, and it would be easy to read it as one:
	// a busy checkpoint reports itself in the RESULT ROW, which ExecContext
	// discards. The guarantee is templatecache's post-close stat: SQLite only
	// deletes the sidecars on last-connection close after a successful
	// checkpoint, so "no non-empty -wal survives Close" does imply the main
	// file is complete. Keep both: the Exec makes the common case cheap, the
	// stat makes it correct.
	_, ckptErr := database.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	closeErr := database.Close()
	if ckptErr != nil {
		return fmt.Errorf("checkpoint template: %w", ckptErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close template: %w", closeErr)
	}
	return nil
}

// isFreshPath reports whether nothing at all lives at path yet.
//
// The sidecars are part of the question, not a detail. SQLite treats a `-wal`
// next to a main database as a journal to REPLAY, so dropping the template
// over a stale foreign `-wal` yields that WAL's tables and loses the
// template's — including schema_meta, after which db.Open re-runs every
// migration on top of a foreign image. Without a main file SQLite instead
// discards the stale WAL, so the pre-template behaviour was correct and this
// would be a real divergence.
func isFreshPath(path string) bool {
	for _, candidate := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(candidate); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// writeImage writes the image into the file writeFile creates. A variable
// so TestConcurrentSeedAndOpenOfANewPath can slow the write down and hold
// the race window open.
var writeImage = func(f *os.File, image []byte) error {
	_, err := f.Write(image)
	return err
}

// writeFile materialises the template image at path, which only ever
// appears complete: the image is written to a temporary sibling in the same
// directory and hard-linked into place. A second opener racing on the same
// brand-new path therefore finds either nothing or the whole image, never a
// half-written file ("database disk image is malformed"). The link, like
// O_EXCL, never replaces anything: isFreshPath already said nothing is
// there, and if that changed underneath us (another opener won, or db.Open
// created the file first) the result is os.ErrExist and the caller opens
// whatever is there, rather than clobbering it. The temporary file is always
// removed, so a failed write leaves nothing for db.Open to find.
func writeFile(path string, image []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	out, err := os.CreateTemp(dir, "."+filepath.Base(path)+".seed-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	defer os.Remove(tmp)
	if err := writeImage(out, image); err != nil {
		out.Close()
		return err
	}
	// Close can fail at flush (ENOSPC, EIO).
	if err := out.Close(); err != nil {
		return err
	}
	return os.Link(tmp, path)
}
