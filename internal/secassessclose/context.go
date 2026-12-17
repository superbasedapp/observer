package secassessclose

import (
	"bytes"
	"io"
	"os"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// maxContextFile bounds the file one context key reads. A bigger file, or one
// that holds a NUL byte (not text), has no second identity: the import falls
// back to the local key alone.
const maxContextFile = 2 << 20

// The bounds of the files one FileContext keeps in memory between lookups: a
// run's findings usually name a handful of files, but a large import must not
// hold every file it flagged at once. The oldest file read is dropped first, and
// read again if a later finding names it.
const (
	maxCachedFiles = 64
	maxCachedBytes = 16 << 20
)

// FileContext returns the context lookup of an import into root (the second
// identity, secfinding.ContextKey): it reads each flagged file inside the
// project root (a path that leaves it, a link out of it or a file that is not
// there has no context), and answers the key over its lines. It reads no file
// the SARIF did not name, keeps at most maxCachedFiles files and maxCachedBytes
// bytes of them while the import runs, and holds no directory open between
// lookups, so a long-running daemon grows by neither. It is nil when the root
// cannot be opened. The result is the sarifimport.ContextFunc the import takes.
func FileContext(root string) func(rel string, start, end int) string {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	_ = r.Close()
	c := &fileCache{lines: map[string][]string{}, size: map[string]int{}}
	return func(rel string, start, end int) string {
		lines, seen := c.lines[rel]
		if !seen {
			var n int
			lines, n = readLines(root, rel)
			c.put(rel, lines, n)
		}
		return secfinding.ContextKey(lines, start, end)
	}
}

// fileCache is the bounded memory of the files one import has read: first in,
// first out, by count and by bytes.
type fileCache struct {
	lines map[string][]string
	size  map[string]int
	order []string
	bytes int
}

// put remembers the lines of rel (n bytes of text), dropping the oldest files
// until the cache is inside both bounds. A file bigger than the byte bound is
// not kept at all.
func (c *fileCache) put(rel string, lines []string, n int) {
	if n > maxCachedBytes {
		return
	}
	for len(c.order) > 0 && (len(c.order) >= maxCachedFiles || c.bytes+n > maxCachedBytes) {
		old := c.order[0]
		c.order = c.order[1:]
		c.bytes -= c.size[old]
		delete(c.lines, old)
		delete(c.size, old)
	}
	c.lines[rel], c.size[rel] = lines, n
	c.order = append(c.order, rel)
	c.bytes += n
}

// readLines reads rel inside root as text lines and says how many bytes it
// read, or returns nil. The root is opened for the one read and closed again.
func readLines(root, rel string) ([]string, int) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = r.Close() }()
	f, err := r.Open(rel)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxContextFile {
		return nil, 0
	}
	data, err := io.ReadAll(io.LimitReader(f, maxContextFile+1))
	if err != nil || len(data) > maxContextFile || bytes.IndexByte(data, 0) >= 0 {
		return nil, 0
	}
	return strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n"), len(data)
}
