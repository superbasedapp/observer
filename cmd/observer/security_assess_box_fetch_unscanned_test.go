//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// A repository file the unpack does not write is never skipped silently: each kind of
// name is counted, named spelled out with its closed reason, and nothing of it is
// written. A hostile repository cannot hide code from the assessment with a name.
func TestUnpackFetchedCountsEveryFileItDoesNotWrite(t *testing.T) {
	for _, c := range []struct {
		name     string
		file     string
		wantName string
		wantWhy  string
	}{
		{"backslash", "src/a\\b.py", "src/a<U+005C>b.py", secassess.BoxUnscannedBackslash},
		{"control character", "src/c\x01d.py", "src/c<U+0001>d.py", secassess.BoxUnscannedControl},
		{"newline", "src/g\nh.py", "src/g<U+000A>h.py", secassess.BoxUnscannedControl},
		{"DEL", "src/e\x7ff.py", "src/e<U+007F>f.py", secassess.BoxUnscannedControl},
		{"too long", strings.Repeat("n", boxFetchNameMax+1), strings.Repeat("n", 256) + "...", secassess.BoxUnscannedTooLong},
		{"climbs out", "../up.py", "../up.py", secassess.BoxUnscannedUnsafe},
		{"absolute", "/abs.py", "/abs.py", secassess.BoxUnscannedUnsafe},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "tree")
			data := makeTarGz(t, []tarEntry{
				{name: "./ok.py", body: "print(1)\n"},
				{name: "./" + c.file, body: "import os\n"},
			})
			u, err := unpackFetched(bytes.NewReader(data), dir, fetchLimits)
			if err != nil {
				t.Fatal(err)
			}
			if u.Total != 1 || len(u.Files) != 1 {
				t.Fatalf("the file was skipped without a count: %+v", u)
			}
			if f := u.Files[0]; f.Name != c.wantName || f.Why != c.wantWhy {
				t.Errorf("name %q why %q, want %q %q", f.Name, f.Why, c.wantName, c.wantWhy)
			}
			// The name is held spelled out: no raw backslash or control character is kept.
			if strings.ContainsAny(u.Files[0].Name, "\\\x01\n\x7f") {
				t.Errorf("a raw character is kept in %q", u.Files[0].Name)
			}
			// Nothing of the file is written, and the clean file still is.
			var names []string
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					rel, _ := filepath.Rel(dir, p)
					names = append(names, filepath.ToSlash(rel))
				}
				return nil
			})
			if !slices.Equal(names, []string{"ok.py"}) {
				t.Errorf("the tree holds %v, want only ok.py", names)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "up.py")); err == nil {
				t.Error("a file climbed out of the folder")
			}
		})
	}
}

// Only a file is counted: a folder or a link with such a name holds no file's content,
// and a file below the folder is an entry of its own that is counted itself.
func TestUnpackFetchedCountsFilesNotFoldersOrLinks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tree")
	data := makeTarGz(t, []tarEntry{
		{name: "./d\\e/", typ: tar.TypeDir},
		{name: "./d\\e/code.py", body: "x"},
		{name: "./l\\k", typ: tar.TypeSymlink, link: "ok.py"},
		{name: "./h\x01d", typ: tar.TypeLink, link: "ok.py"},
		{name: "./ok.py", body: "x"},
	})
	u, err := unpackFetched(bytes.NewReader(data), dir, fetchLimits)
	if err != nil {
		t.Fatal(err)
	}
	if u.Total != 1 || len(u.Files) != 1 || u.Files[0].Name != "d<U+005C>e/code.py" {
		t.Fatalf("%+v", u)
	}
}

// A run with none says nothing new: the count is zero and no name is kept.
func TestUnpackFetchedWithNoRefusedFileReportsNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tree")
	data := makeTarGz(t, []tarEntry{
		{name: "./", typ: tar.TypeDir},
		{name: "./a.py", body: "x"},
		{name: "./sub/", typ: tar.TypeDir},
		{name: "./sub/b.txt", body: "x"},
		{name: "./link", typ: tar.TypeSymlink, link: "a.py"},
	})
	u, err := unpackFetched(bytes.NewReader(data), dir, fetchLimits)
	if err != nil {
		t.Fatal(err)
	}
	if u.Total != 0 || len(u.Files) != 0 {
		t.Fatalf("%+v", u)
	}
}

// Every refused file is counted, whatever the count: only the names kept are bounded,
// and the files that are not written do not count against the upload's file cap.
func TestUnpackFetchedBoundsTheNamesAndNeverTheCount(t *testing.T) {
	n := secassess.BoxUnscannedKeep + 100
	es := make([]tarEntry, 0, n+1)
	es = append(es, tarEntry{name: "./ok.py", body: "x"})
	for i := range n {
		es = append(es, tarEntry{name: "./f" + strconv.Itoa(i) + "\\x.py", body: "x"})
	}
	u, err := unpackFetched(bytes.NewReader(makeTarGz(t, es)), filepath.Join(t.TempDir(), "tree"), fetchLimits)
	if err != nil {
		t.Fatalf("the refused files were held to the file cap: %v", err)
	}
	if u.Total != n || len(u.Files) != secassess.BoxUnscannedKeep {
		t.Fatalf("total %d (want %d), names %d (want %d)", u.Total, n, len(u.Files), secassess.BoxUnscannedKeep)
	}
}

// A long name is cut before it is kept (a hostile repository cannot fill the record),
// and the reason is still read from the whole name.
func TestUnpackFetchedCutsALongHostileName(t *testing.T) {
	long := strings.Repeat("é", 300) + "\\x.py"
	u, err := unpackFetched(bytes.NewReader(makeTarGz(t, []tarEntry{{name: "./" + long, body: "x"}})), filepath.Join(t.TempDir(), "tree"), fetchLimits)
	if err != nil {
		t.Fatal(err)
	}
	if u.Total != 1 || u.Files[0].Why != secassess.BoxUnscannedBackslash || u.Files[0].Name != strings.Repeat("é", 256)+"..." {
		t.Fatalf("%+v", u)
	}
}

// fetchNameCheck and cleanFetchedName agree on every name (one rule), and a refused name
// carries the first of its faults.
func TestFetchNameCheck(t *testing.T) {
	for _, c := range []struct{ name, clean, why string }{
		{"a.py", "a.py", ""},
		{"./a.py", "a.py", ""},
		{"sub/dir/", "sub/dir", ""},
		{"", ".", ""},
		{".", ".", ""},
		{"a\\b", "", secassess.BoxUnscannedBackslash},
		{"a\x00b", "", secassess.BoxUnscannedControl},
		{"a\x1fb", "", secassess.BoxUnscannedControl},
		{"a\x7fb", "", secassess.BoxUnscannedControl},
		{"a\nb", "", secassess.BoxUnscannedControl},
		{"a\\\x01b", "", secassess.BoxUnscannedControl}, // two faults: the control character first
		{strings.Repeat("x", boxFetchNameMax+1), "", secassess.BoxUnscannedTooLong},
		{"/a", "", secassess.BoxUnscannedUnsafe},
		{"../a", "", secassess.BoxUnscannedUnsafe},
		{"a/../../b", "", secassess.BoxUnscannedUnsafe},
		{".git", "", secassess.BoxUnscannedUnsafe},
		{".git/x", "", secassess.BoxUnscannedUnsafe},
		{"a//b", "", secassess.BoxUnscannedUnsafe},
		{"a/./b", "", secassess.BoxUnscannedUnsafe},
	} {
		clean, why := fetchNameCheck(c.name)
		if clean != c.clean || why != c.why {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", c.name, clean, why, c.clean, c.why)
		}
		if got, ok := cleanFetchedName(c.name); got != c.clean || ok != (c.why == "") {
			t.Errorf("cleanFetchedName(%q) = (%q, %v)", c.name, got, ok)
		}
	}
}

// The run is told once, and only when there is something to tell; a tree that cannot be
// unpacked tells it nothing and leaves nothing behind.
func TestUnpackTreeTellsTheRunWhatItDidNotWrite(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("LocalAppData", cache)
	t.Setenv("HOME", cache)
	const runID = "0123456789abcdef"
	newRun := func(got *[]dashapi.BoxUnscanned) *assessBoxRun {
		return &assessBoxRun{in: dashapi.BoxRunIn{RunID: runID}, h: dashapi.BoxRunHooks{Unscanned: func(u dashapi.BoxUnscanned) { *got = append(*got, u) }}}
	}

	var got []dashapi.BoxUnscanned
	r := newRun(&got)
	data := makeTarGz(t, []tarEntry{{name: "./ok.py", body: "x"}, {name: "./a\\b.py", body: "x"}, {name: "./c\x01d.py", body: "x"}})
	if why := r.unpackTree(data); why != "" {
		t.Fatalf("reason %q", why)
	}
	if len(got) != 1 || got[0].Total != 2 || len(got[0].Files) != 2 {
		t.Fatalf("the run was not told: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(r.srcRoot, "ok.py")); err != nil {
		t.Errorf("the clean file was not written: %v", err)
	}

	// A tree with nothing refused tells the run nothing.
	got = nil
	r = newRun(&got)
	if why := r.unpackTree(makeTarGz(t, []tarEntry{{name: "./ok.py", body: "x"}})); why != "" || len(got) != 0 {
		t.Fatalf("reason %q, told %+v", why, got)
	}

	// An archive that cannot be unpacked is the closed reason, tells nothing and leaves no folder.
	got = nil
	r = newRun(&got)
	if why := r.unpackTree([]byte("not gzip")); why != "fetch_failed" || len(got) != 0 || r.srcRoot != "" {
		t.Fatalf("reason %q, told %+v, root %q", why, got, r.srcRoot)
	}

	// A run with no hook (a caller that does not want it) does not fail.
	if why := (&assessBoxRun{in: dashapi.BoxRunIn{RunID: runID}}).unpackTree(data); why != "" {
		t.Errorf("reason %q", why)
	}
}
