package prowlerinstall

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type entry struct {
	name, link string
	typ        byte
	body       string
}

func archive(t *testing.T, es ...entry) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.typ, Mode: 0o755, Size: int64(len(e.body))}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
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
	return &b
}

// TestExtractRefusesEscapes: the standalone Python archive is unpacked only
// inside its folder; an entry or a link that leaves it stops the install.
func TestExtractRefusesEscapes(t *testing.T) {
	cases := []struct {
		name string
		es   []entry
	}{
		{"parent path", []entry{{name: "../evil", typ: tar.TypeReg, body: "x"}}},
		{"absolute path", []entry{{name: "/tmp/evil", typ: tar.TypeReg, body: "x"}}},
		{"symlink out", []entry{{name: "python/lib/out", link: "../../../../etc", typ: tar.TypeSymlink}}},
		{"absolute symlink", []entry{{name: "python/out", link: "/etc/passwd", typ: tar.TypeSymlink}}},
		{"hard link", []entry{{name: "python/a", typ: tar.TypeReg, body: "x"}, {name: "python/b", link: "python/a", typ: tar.TypeLink}}},
		{"device", []entry{{name: "python/dev", typ: tar.TypeChar}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			err := Extract(archive(t, c.es...), dir)
			if !errors.Is(err, ErrUnsafeEntry) {
				t.Fatalf("Extract = %v, want ErrUnsafeEntry", err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil")); err == nil {
				t.Fatal("a file was written outside the folder")
			}
		})
	}
	dir := t.TempDir()
	ok := archive(t,
		entry{name: "python/", typ: tar.TypeDir},
		entry{name: "python/bin/python3.12", typ: tar.TypeReg, body: "#!"},
		entry{name: "python/bin/python3", link: "python3.12", typ: tar.TypeSymlink},
	)
	if err := Extract(ok, dir); err != nil {
		t.Fatalf("a safe archive: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "python", "bin", "python3")); err != nil || string(b) != "#!" {
		t.Fatalf("the in-folder link does not resolve: %q %v", b, err)
	}
}
