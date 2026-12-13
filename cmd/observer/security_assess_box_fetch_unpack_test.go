//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

type tarEntry struct {
	name, body, link string
	typ              byte
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if typ == tar.TypeDir {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

var fetchLimits = sandboxremote.ManifestLimits{MaxFiles: 10, MaxBytes: 1 << 10, MaxFileBytes: 100}

func TestUnpackFetchedKeepsOnlyRegularFilesInsideTheFolder(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "tree")
	data := makeTarGz(t, []tarEntry{
		{name: "./", typ: tar.TypeDir},
		{name: "./a.py", body: "print(1)\n"},
		{name: "./sub/", typ: tar.TypeDir},
		{name: "./sub/b.txt", body: "b"},
		{name: "./link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		{name: "./hard", typ: tar.TypeLink, link: "a.py"},
		{name: "../evil", body: "x"},
		{name: "sub/../../evil2", body: "x"},
		{name: "/abs", body: "x"},
		{name: ".git/config", body: "[core]"},
		{name: "./.git/hooks/pre-commit", body: "#!/bin/sh"},
		{name: "ctl\x01name", body: "x"},
		{name: "back\\slash", body: "x"},
		{name: "dev", typ: tar.TypeChar},
	})
	if _, err := unpackFetched(bytes.NewReader(data), dir, fetchLimits); err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = filepath.WalkDir(parent, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(parent, p)
			got = append(got, filepath.ToSlash(rel))
		}
		return nil
	})
	if strings.Join(got, ",") != "tree/a.py,tree/sub/b.txt" {
		t.Fatalf("files: %v", got)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "a.py")); fi == nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode: %v", fi)
	}
}

func TestUnpackFetchedHoldsTheUploadCaps(t *testing.T) {
	cases := map[string][]tarEntry{
		"a file over the file cap": {{name: "big", body: strings.Repeat("x", 101)}},
		"too many files": func() []tarEntry {
			var es []tarEntry
			for i := 0; i < 11; i++ {
				es = append(es, tarEntry{name: fmt.Sprintf("f%d", i), body: "x"})
			}
			return es
		}(),
		"too many bytes": func() []tarEntry {
			var es []tarEntry
			for i := 0; i < 11; i++ {
				es = append(es, tarEntry{name: fmt.Sprintf("f%d", i), body: strings.Repeat("x", 100)})
			}
			return es
		}(),
	}
	lim := fetchLimits
	lim.MaxFiles = 100
	for name, es := range cases {
		l := fetchLimits
		if name == "too many bytes" {
			l = lim
		}
		if _, err := unpackFetched(bytes.NewReader(makeTarGz(t, es)), filepath.Join(t.TempDir(), "t"), l); err == nil {
			t.Errorf("%s: unpacked", name)
		}
	}
	if _, err := unpackFetched(strings.NewReader("not gzip"), filepath.Join(t.TempDir(), "t"), fetchLimits); err == nil {
		t.Error("a non-archive unpacked")
	}
}

func TestCleanFetchedName(t *testing.T) {
	for in, want := range map[string]string{
		"./a/b.go": "a/b.go", "a/b.go": "a/b.go", "./": ".", "a/": "a", "./.github/x.yml": ".github/x.yml", ".gitignore": ".gitignore",
	} {
		if got, ok := cleanFetchedName(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"../a", "a/../../b", "/a", ".git", ".git/x", "./.git/hooks/h", "a\\b", "a\x00b", "a\nb", "a//b", "a/./b", strings.Repeat("x", 1025)} {
		if got, ok := cleanFetchedName(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}
