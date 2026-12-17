package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// archive.go reads a package archive (an npm tarball, a PyPI sdist or
// wheel) as data: in memory only, never extracted. No entry is ever written
// to disk, so no entry can land outside a folder, and nothing in it is run.
// A link entry (symbolic or hard), a device or a FIFO is skipped; a name
// that is absolute, climbs out with "..", or carries a NUL or a backslash
// refuses the whole archive, because a published package has no reason to
// carry one. Caps bound the file count, each file and the total read, so a
// decompression bomb stops at the cap.

// archiveLimits are the caps of one read.
type archiveLimits struct {
	// MaxFiles caps the entries of any kind.
	MaxFiles int
	// MaxFileBytes is the largest file kept; a larger one is skipped
	// with a note (bundles, data files).
	MaxFileBytes int64
	// MaxTotalBytes caps every byte decompressed; past it the read fails.
	MaxTotalBytes int64
}

// defaultArchiveLimits are the pipeline's caps.
var defaultArchiveLimits = archiveLimits{MaxFiles: 20000, MaxFileBytes: 2 << 20, MaxTotalBytes: 256 << 20}

// errArchiveRefused wraps every refusal of an archive.
var errArchiveRefused = errors.New("archive refused")

// archiveFiles is what a read keeps: cleaned relative path to bytes, the
// archive's single top directory stripped.
type archiveFiles struct {
	Files map[string][]byte
	// Notes are the reader's remarks (entries skipped, files too large).
	Notes []string
}

// Paths returns the kept paths, sorted.
func (a archiveFiles) Paths() []string {
	out := make([]string, 0, len(a.Files))
	for p := range a.Files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// cleanEntryName returns the entry's cleaned relative name, or an error for
// a name no package needs.
func cleanEntryName(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "\x00\\") {
		return "", fmt.Errorf("%w: entry name %q", errArchiveRefused, name)
	}
	if strings.HasPrefix(name, "/") || (len(name) > 1 && name[1] == ':') {
		return "", fmt.Errorf("%w: absolute entry %q", errArchiveRefused, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: entry %q climbs out", errArchiveRefused, name)
		}
	}
	c := path.Clean(name)
	if c == "." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("%w: entry %q", errArchiveRefused, name)
	}
	return c, nil
}

// readArchive reads raw by its file name's form (.tgz, .tar.gz, .zip,
// .whl) and keeps the files keep accepts.
func readArchive(fileName string, raw []byte, lim archiveLimits, keep func(string) bool) (archiveFiles, error) {
	lower := strings.ToLower(fileName)
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		return readTarGz(raw, lim, keep)
	case strings.HasSuffix(lower, ".zip"):
		return readZip(raw, lim, keep, true)
	case strings.HasSuffix(lower, ".whl"):
		// A wheel's top folder is the import package itself: never stripped.
		return readZip(raw, lim, keep, false)
	}
	return archiveFiles{}, fmt.Errorf("%w: unsupported archive form %q", errArchiveRefused, fileName)
}

// collector applies the caps both readers share.
type collector struct {
	lim     archiveLimits
	keep    func(string) bool
	out     archiveFiles
	entries int
	total   int64
	// declared sums every regular entry's stated size, kept or not: a
	// skipped entry is still decompressed to reach the next one.
	declared int64
	skipped  map[string]int
	// keepTop leaves a single top folder in place (a wheel's package).
	keepTop bool
}

func newCollector(lim archiveLimits, keep func(string) bool) *collector {
	return &collector{lim: lim, keep: keep, out: archiveFiles{Files: map[string][]byte{}}, skipped: map[string]int{}}
}

// entry counts one entry and refuses the archive past the file cap.
func (c *collector) entry() error {
	c.entries++
	if c.entries > c.lim.MaxFiles {
		return fmt.Errorf("%w: more than %d entries", errArchiveRefused, c.lim.MaxFiles)
	}
	return nil
}

// file reads one regular file's bytes under the caps.
func (c *collector) file(name string, size int64, r io.Reader) error {
	c.declared += max(size, 0)
	if c.declared > 4*c.lim.MaxTotalBytes {
		return fmt.Errorf("%w: entries state more than %d bytes", errArchiveRefused, 4*c.lim.MaxTotalBytes)
	}
	if !c.keep(name) {
		return nil
	}
	if size > c.lim.MaxFileBytes {
		c.skipped["over the file size cap"]++
		return nil
	}
	room := c.lim.MaxTotalBytes - c.total
	data, err := io.ReadAll(io.LimitReader(r, min(c.lim.MaxFileBytes, room)+1))
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", errArchiveRefused, name, err)
	}
	c.total += int64(len(data))
	if c.total > c.lim.MaxTotalBytes {
		return fmt.Errorf("%w: more than %d bytes decompressed", errArchiveRefused, c.lim.MaxTotalBytes)
	}
	if int64(len(data)) > c.lim.MaxFileBytes {
		c.skipped["over the file size cap"]++
		return nil
	}
	c.out.Files[name] = data
	return nil
}

// finish strips the single top directory and writes the notes.
func (c *collector) finish() archiveFiles {
	tops := map[string]bool{}
	for p := range c.out.Files {
		top, _, ok := strings.Cut(p, "/")
		if !ok {
			top = ""
		}
		tops[top] = true
	}
	if len(tops) == 1 && !c.keepTop {
		for top := range tops {
			if top != "" {
				stripped := make(map[string][]byte, len(c.out.Files))
				for p, b := range c.out.Files {
					stripped[strings.TrimPrefix(p, top+"/")] = b
				}
				c.out.Files = stripped
			}
		}
	}
	keys := make([]string, 0, len(c.skipped))
	for k := range c.skipped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c.out.Notes = append(c.out.Notes, fmt.Sprintf("skipped %d entries: %s", c.skipped[k], k))
	}
	return c.out
}

func readTarGz(raw []byte, lim archiveLimits, keep func(string) bool) (archiveFiles, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return archiveFiles{}, fmt.Errorf("%w: gzip: %v", errArchiveRefused, err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	c := newCollector(lim, keep)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return archiveFiles{}, fmt.Errorf("%w: tar: %v", errArchiveRefused, err)
		}
		if err := c.entry(); err != nil {
			return archiveFiles{}, err
		}
		name, err := cleanEntryName(h.Name)
		if err != nil {
			return archiveFiles{}, err
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA is what old npm packs write
			if err := c.file(name, h.Size, tr); err != nil {
				return archiveFiles{}, err
			}
		case tar.TypeDir, tar.TypeXGlobalHeader, tar.TypeXHeader:
		case tar.TypeSymlink, tar.TypeLink:
			c.skipped["links"]++
		default:
			c.skipped["devices and other special entries"]++
		}
	}
	return c.finish(), nil
}

func readZip(raw []byte, lim archiveLimits, keep func(string) bool, stripTop bool) (archiveFiles, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return archiveFiles{}, fmt.Errorf("%w: zip: %v", errArchiveRefused, err)
	}
	c := newCollector(lim, keep)
	c.keepTop = !stripTop
	for _, f := range zr.File {
		if err := c.entry(); err != nil {
			return archiveFiles{}, err
		}
		name, err := cleanEntryName(f.Name)
		if err != nil {
			return archiveFiles{}, err
		}
		mode := f.Mode()
		switch {
		case mode.IsDir():
			continue
		case !mode.IsRegular():
			c.skipped["links"]++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return archiveFiles{}, fmt.Errorf("%w: zip entry %s: %v", errArchiveRefused, name, err)
		}
		size := int64(f.UncompressedSize64) //nolint:gosec // capped below by MaxFileBytes
		err = c.file(name, size, rc)
		_ = rc.Close()
		if err != nil {
			return archiveFiles{}, err
		}
	}
	return c.finish(), nil
}
