package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type tarEntry struct {
	name, link string
	typ        byte
	body       string
	size       int64
}

func tgz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		size := int64(len(e.body))
		if e.typ != tar.TypeReg {
			size = 0
		}
		h := &tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.typ, Mode: 0o755, Size: size}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestHostileArchive is the lane's safety check: a hostile archive cannot
// write outside its folder or run anything. The reader writes nothing at
// all; a climbing or absolute name refuses the archive, links are skipped,
// an install script stays bytes, and a decompression bomb stops at the cap.
func TestHostileArchive(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	marker := filepath.Join(dir, "ran")
	script := "#!/bin/sh\ntouch " + marker + "\n"
	all := func(string) bool { return true }
	lim := archiveLimits{MaxFiles: 50, MaxFileBytes: 1 << 20, MaxTotalBytes: 4 << 20}

	benign := []tarEntry{
		{name: "package/package.json", typ: tar.TypeReg, body: `{"name":"x","scripts":{"preinstall":"sh install.sh","postinstall":"sh install.sh"}}`},
		{name: "package/install.sh", typ: tar.TypeReg, body: script},
		{name: "package/index.js", typ: tar.TypeReg, body: "module.exports = function () {}\n"},
		{name: "package/link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		{name: "package/hard", typ: tar.TypeLink, link: "package/index.js"},
		{name: "package/dev", typ: tar.TypeChar},
	}
	got, err := readArchive("x-1.0.0.tgz", tgz(t, benign), lim, all)
	if err != nil {
		t.Fatalf("benign archive with links refused: %v", err)
	}
	if string(got.Files["install.sh"]) != script || len(got.Files) != 3 {
		t.Fatalf("kept %v", got.Paths())
	}
	if _, ok := got.Files["link"]; ok {
		t.Fatal("a symlink was kept")
	}

	refused := map[string][]tarEntry{
		"climbs":          {{name: "package/../../escape.js", typ: tar.TypeReg, body: script}},
		"absolute":        {{name: "/tmp/escape.js", typ: tar.TypeReg, body: script}},
		"drive letter":    {{name: "C:/escape.js", typ: tar.TypeReg, body: script}},
		"backslash":       {{name: "package\\..\\escape.js", typ: tar.TypeReg, body: script}},
		"too many files":  manyEntries(60),
		"bomb past total": bomb(5),
	}
	for name, entries := range refused {
		if _, err := readArchive("x.tgz", tgz(t, entries), lim, all); !errors.Is(err, errArchiveRefused) {
			t.Errorf("%s: got %v, want a refusal", name, err)
		}
	}

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("../escape.py")
	_, _ = w.Write([]byte(script))
	_ = zw.Close()
	if _, err := readArchive("x-1.0-py3-none-any.whl", zbuf.Bytes(), lim, all); !errors.Is(err, errArchiveRefused) {
		t.Errorf("zip climbing out: %v", err)
	}

	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a script in the archive ran")
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("the reader wrote %d entries to disk", len(left))
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.js")); err == nil {
		t.Fatal("a file landed outside the folder")
	}
}

func manyEntries(n int) []tarEntry {
	out := make([]tarEntry, n)
	for i := range out {
		out[i] = tarEntry{name: "package/f" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".js", typ: tar.TypeReg, body: "x"}
	}
	return out
}

// bomb is n files of one megabyte of zeros each: tiny compressed, over the
// test's 4 MB decompressed total.
func bomb(n int) []tarEntry {
	out := make([]tarEntry, n)
	zeros := string(make([]byte, 1<<20-1))
	for i := range out {
		out[i] = tarEntry{name: "package/z" + string(rune('a'+i)) + ".js", typ: tar.TypeReg, body: zeros}
	}
	return out
}
