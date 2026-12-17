package secassessclose

import (
	"fmt"
	"testing"
)

// TestFileCacheStaysBounded: however many files an import names, the cache keeps
// at most maxCachedFiles of them and maxCachedBytes of text, the oldest going
// first, and a file bigger than the byte bound is not kept at all.
func TestFileCacheStaysBounded(t *testing.T) {
	c := &fileCache{lines: map[string][]string{}, size: map[string]int{}}
	for i := 0; i < 3*maxCachedFiles; i++ {
		c.put(fmt.Sprintf("f%d.py", i), []string{"x"}, 10)
	}
	if len(c.lines) != maxCachedFiles || len(c.order) != maxCachedFiles || len(c.size) != maxCachedFiles {
		t.Fatalf("after %d files the cache holds %d (order %d, size %d), want %d", 3*maxCachedFiles, len(c.lines), len(c.order), len(c.size), maxCachedFiles)
	}
	if _, ok := c.lines["f0.py"]; ok {
		t.Error("the oldest file was kept")
	}
	if _, ok := c.lines[fmt.Sprintf("f%d.py", 3*maxCachedFiles-1)]; !ok {
		t.Error("the newest file was dropped")
	}

	c = &fileCache{lines: map[string][]string{}, size: map[string]int{}}
	big := maxCachedBytes / 3
	for i := 0; i < 10; i++ {
		c.put(fmt.Sprintf("b%d.py", i), []string{"x"}, big)
		if c.bytes > maxCachedBytes {
			t.Fatalf("the cache holds %d bytes after %d files, bound %d", c.bytes, i+1, maxCachedBytes)
		}
	}
	c.put("huge.py", []string{"x"}, maxCachedBytes+1)
	if _, ok := c.lines["huge.py"]; ok {
		t.Error("a file bigger than the byte bound was kept")
	}
}
