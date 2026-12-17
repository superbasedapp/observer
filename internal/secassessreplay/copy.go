package secassessreplay

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// tooLargeError says the workspace is over the copy cap.
type tooLargeError struct{ limit int64 }

func (e *tooLargeError) Error() string { return fmt.Sprintf("the workspace is over %d bytes", e.limit) }

// copySkip are the top-level entries a throwaway copy leaves out: the run
// folders (what the agent wrote) and the history.
var copySkip = map[string]bool{".observer": true, ".git": true}

// copyTree copies the workspace into dst for a box whose bubblewrap cannot
// overlay it. Regular files, folders and symlinks are copied (a symlink as a
// symlink, never followed); anything else is skipped. The copy is refused, before
// anything is written, when the regular files add up to more than max bytes.
func copyTree(ctx context.Context, src, dst string, max int64) error {
	var total int64
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rel, _ := filepath.Rel(src, p); copySkip[rel] {
			return fs.SkipDir
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			if total += info.Size(); max > 0 && total > max {
				return &tooLargeError{limit: max}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil { //nolint:gosec // a throwaway folder the box's user owns
		return err
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "." {
			return nil
		}
		if copySkip[rel] {
			return fs.SkipDir
		}
		to := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(to, 0o755) //nolint:gosec // see above
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(t, to) //nolint:gosec // G122: the link is recreated as it is (never followed) inside the throwaway copy, which the box then binds read-write
		case d.Type().IsRegular():
			return copyFile(p, to)
		}
		return nil
	})
}

func copyFile(from, to string) error {
	in, err := os.Open(from) //nolint:gosec // the project's own file
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm()|0o200) //nolint:gosec // see above
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
