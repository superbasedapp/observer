//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

func TestUnpackFetchedHoldsTheFolderCap(t *testing.T) {
	lim := sandboxremote.ManifestLimits{MaxFiles: 5, MaxBytes: 1 << 10, MaxFileBytes: 100}
	dirs := func(n int) []tarEntry {
		var es []tarEntry
		for i := 0; i < n; i++ {
			es = append(es, tarEntry{name: "./d" + string(rune('a'+i)) + "/", typ: tar.TypeDir})
		}
		return es
	}
	t.Run("as many folders as the file cap are made", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tree")
		if _, err := unpackFetched(bytes.NewReader(makeTarGz(t, dirs(5))), dir, lim); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if st, err := os.Stat(filepath.Join(dir, "de")); err != nil || !st.IsDir() {
			t.Errorf("the last folder was not made: %v", err)
		}
	})
	t.Run("one more is refused", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tree")
		_, err := unpackFetched(bytes.NewReader(makeTarGz(t, dirs(6))), dir, lim)
		if err == nil || !strings.Contains(err.Error(), "folders") {
			t.Fatalf("err = %v, want a refusal that names the folders", err)
		}
	})
	t.Run("folders and files are held to their own counts", func(t *testing.T) {
		es := dirs(5)
		for i := 0; i < 5; i++ {
			es = append(es, tarEntry{name: "./da/f" + string(rune('a'+i)) + ".txt", body: "x"})
		}
		if _, err := unpackFetched(bytes.NewReader(makeTarGz(t, es)), filepath.Join(t.TempDir(), "tree"), lim); err != nil {
			t.Fatalf("five folders and five files: %v", err)
		}
	})
	t.Run("the folder the archive starts with is not counted", func(t *testing.T) {
		es := append([]tarEntry{{name: "./", typ: tar.TypeDir}}, dirs(5)...)
		if _, err := unpackFetched(bytes.NewReader(makeTarGz(t, es)), filepath.Join(t.TempDir(), "tree"), lim); err != nil {
			t.Fatalf("unpack: %v", err)
		}
	})
}

// TestUnpackFetchedCountsTheFoldersAFileImplies: a folder counts once, whether the archive
// names it or a name below it implies it, so a deep tree cannot get around the cap.
func TestUnpackFetchedCountsTheFoldersAFileImplies(t *testing.T) {
	lim := sandboxremote.ManifestLimits{MaxFiles: 5, MaxBytes: 1 << 10, MaxFileBytes: 100}
	run := func(es ...tarEntry) error {
		_, err := unpackFetched(bytes.NewReader(makeTarGz(t, es)), filepath.Join(t.TempDir(), "tree"), lim)
		return err
	}
	if err := run(tarEntry{name: "./a/b/c/d/e/f/g.txt", body: "x"}); err == nil ||
		!strings.Contains(err.Error(), "folders") || !errors.Is(err, errFetchedOverCap) {
		t.Errorf("a file six folders deep, cap five: err = %v", err)
	}
	if err := run(tarEntry{name: "./a/b/c/d/e/g.txt", body: "x"}); err != nil {
		t.Errorf("a file five folders deep, cap five: %v", err)
	}
	if err := run(tarEntry{name: "./a/b/c/d/e/f/", typ: tar.TypeDir}); err == nil || !strings.Contains(err.Error(), "folders") {
		t.Errorf("a folder entry six deep: err = %v", err)
	}
	// Shared parents count once: a, a/b, a/b/c and a/b/d are four folders.
	if err := run(
		tarEntry{name: "./a/b/c/x.txt", body: "x"}, tarEntry{name: "./a/b/c/y.txt", body: "x"},
		tarEntry{name: "./a/b/d/z.txt", body: "x"}, tarEntry{name: "./a/", typ: tar.TypeDir}, tarEntry{name: "./a/b/", typ: tar.TypeDir},
	); err != nil {
		t.Errorf("four folders reached three ways: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "tree")
	if _, err := unpackFetched(bytes.NewReader(makeTarGz(t, []tarEntry{{name: "./a/b/c/x.txt", body: "hi"}})), dir, lim); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "a", "b", "c", "x.txt")); err != nil || string(b) != "hi" {
		t.Errorf("the file was not unpacked under its folders: %q %v", b, err)
	}
}
