package dbtemplate

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/db"
)

// TestConcurrentSeedAndOpenOfANewPath is the race two openers of one
// brand-new path run under the cmd/observer seeder: each seeds, then opens.
// Neither may ever find a half-written image (SQLite: "database disk image
// is malformed"), so writeFile must make the path appear only complete.
// The image write is slowed (half, pause, rest) to hold the window open: an
// in-place write fails this test every round.
func TestConcurrentSeedAndOpenOfANewPath(t *testing.T) {
	if !Enabled() {
		t.Skip("template disabled (" + DisableEnv + "=0)")
	}
	if _, err := Bytes(); err != nil {
		t.Fatalf("template: %v", err)
	}
	orig := writeImage
	t.Cleanup(func() { writeImage = orig })
	writeImage = func(f *os.File, image []byte) error {
		half := len(image) / 2
		if _, err := f.Write(image[:half]); err != nil {
			return err
		}
		time.Sleep(50 * time.Millisecond)
		_, err := f.Write(image[half:])
		return err
	}
	ctx := context.Background()
	const openers = 4
	for round := 0; round < 8; round++ {
		path := filepath.Join(t.TempDir(), "race.db")
		start := make(chan struct{})
		errs := make(chan error, openers)
		var wg sync.WaitGroup
		for i := 0; i < openers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				SeedFresh(path)
				conn, err := db.Open(ctx, db.Options{Path: path})
				if err != nil {
					errs <- err
					return
				}
				defer conn.Close()
				var n int
				if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&n); err != nil {
					errs <- err
					return
				}
				if n == 0 {
					errs <- errors.New("opened an empty schema")
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("round %d: %v", round, err)
		}
		assertNoSeedTemps(t, filepath.Dir(path))
	}
}

// TestWriteFileNeverReplaces pins writeFile's no-clobber rule: an existing
// path keeps its bytes, the caller gets os.ErrExist, and the temporary
// sibling is gone either way.
func TestWriteFileNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taken.db")
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(path, []byte("image")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("writeFile over an existing file: err = %v, want os.ErrExist", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, []byte("mine")) {
		t.Fatalf("existing file changed to %q", got)
	}
	assertNoSeedTemps(t, dir)

	fresh := filepath.Join(dir, "sub", "fresh.db")
	if err := writeFile(fresh, []byte("image")); err != nil {
		t.Fatalf("writeFile on a new path: %v", err)
	}
	if got, _ := os.ReadFile(fresh); !bytes.Equal(got, []byte("image")) {
		t.Fatalf("new file holds %q", got)
	}
	assertNoSeedTemps(t, filepath.Dir(fresh))
}

func assertNoSeedTemps(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".*.seed-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) > 0 {
		t.Errorf("temporary seed files left behind: %v", left)
	}
}
