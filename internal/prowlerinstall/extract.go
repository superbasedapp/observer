package prowlerinstall

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// The extractor's caps: the standalone archive unpacks to about 100 MB.
const (
	maxUnpacked = 600 << 20
	maxEntries  = 20000
)

// ErrUnsafeEntry is an archive entry that would leave the folder: an
// absolute or parent path, a link that points out of the folder, or a kind
// of file the archive has no business carrying.
var ErrUnsafeEntry = errors.New("prowlerinstall: an archive entry would leave the install folder")

// Extract unpacks the gzipped tar r into dir (created, which must not
// exist yet or be empty). Every write goes through an os.Root on dir, so
// nothing can be written outside it; a symlink is kept only when its target
// is relative and stays inside dir; hard links, devices and FIFOs are
// refused. Sizes are capped.
func Extract(r io.Reader, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	defer func() { _ = root.Close() }()
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("prowlerinstall.Extract: %w", err)
		}
		if n >= maxEntries {
			return fmt.Errorf("prowlerinstall.Extract: more than %d entries", maxEntries)
		}
		name, ok := cleanEntry(h.Name)
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnsafeEntry, h.Name)
		}
		if name == "." {
			continue
		}
		if err := mkParents(root, name); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("prowlerinstall.Extract: %w", err)
			}
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > maxUnpacked {
				return fmt.Errorf("prowlerinstall.Extract: the archive unpacks to more than %d bytes", maxUnpacked)
			}
			if err := writeFile(root, name, h, tr); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if !linkStaysInside(name, h.Linkname) {
				return fmt.Errorf("%w: %q links to %q", ErrUnsafeEntry, h.Name, h.Linkname)
			}
			if err := root.Symlink(h.Linkname, name); err != nil {
				return fmt.Errorf("prowlerinstall.Extract: %w", err)
			}
		default:
			return fmt.Errorf("%w: %q is a kind of entry the archive does not need", ErrUnsafeEntry, h.Name)
		}
	}
}

// cleanEntry is an entry's path relative to the folder, or false when it is
// absolute or climbs out.
func cleanEntry(name string) (string, bool) {
	if strings.Contains(name, "\\") || strings.HasPrefix(name, "/") {
		return "", false
	}
	c := path.Clean(name)
	if c == ".." || strings.HasPrefix(c, "../") {
		return "", false
	}
	return c, true
}

// linkStaysInside reports whether a symlink at name pointing at target
// stays inside the folder: a relative target that resolves under it.
func linkStaysInside(name, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.Contains(target, "\\") {
		return false
	}
	resolved := path.Clean(path.Join(path.Dir(name), target))
	return resolved != ".." && !strings.HasPrefix(resolved, "../")
}

func mkParents(root *os.Root, name string) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	return nil
}

func writeFile(root *os.Root, name string, h *tar.Header, r io.Reader) error {
	mode := os.FileMode(0o600)
	if h.FileInfo().Mode()&0o111 != 0 {
		mode = 0o700
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	_, err = io.Copy(f, io.LimitReader(r, h.Size))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("prowlerinstall.Extract: %w", err)
	}
	return nil
}
