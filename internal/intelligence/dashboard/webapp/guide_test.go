package webapp

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGuideIsFresh fails when the served guide (T23) is older than its
// sources: web/public/guide/guide.stamp, written by docs/guide-site/build.py,
// holds the SHA-256 of the builder, docs/guide-site/dashboard.md, the user guide
// it follows, every screenshot and every output; each must still match, and
// the embedded build (dist/guide) must carry the same files (make web-build).
func TestGuideIsFresh(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	pub := filepath.Join(root, "web", "public", "guide")
	f, err := os.Open(filepath.Join(pub, "guide.stamp"))
	if err != nil {
		t.Fatalf("no guide stamp (run python3 docs/guide-site/build.py): %v", err)
	}
	defer f.Close()
	listed := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, rest, _ := strings.Cut(line, " ")
		sum, p, ok := strings.Cut(rest, "  ")
		if !ok || kind != "src" && kind != "out" {
			t.Fatalf("bad stamp line %q", line)
		}
		listed[filepath.ToSlash(p)] = true
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Errorf("%s: %v (run python3 docs/guide-site/build.py)", p, err)
			continue
		}
		if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != sum {
			t.Errorf("%s changed after the guide was built: run python3 docs/guide-site/build.py, then make web-build", p)
		}
	}
	if len(listed) < 5 {
		t.Fatalf("stamp lists only %d files", len(listed))
	}
	shots, _ := os.ReadDir(filepath.Join(pub, "img"))
	for _, e := range shots {
		if p := "web/public/guide/img/" + e.Name(); !listed[p] {
			t.Errorf("%s is not in the guide (run python3 docs/guide-site/build.py)", p)
		}
	}
	// The embed serves what the build made from public/guide.
	filepath.WalkDir(pub, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(pub, p)
		want, _ := os.ReadFile(p)
		got, err := distFS.ReadFile("dist/guide/" + filepath.ToSlash(rel))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("dist/guide/%s differs from web/public/guide: run make web-build", rel)
		}
		return nil
	})
}

// /guide/ is the guide's page (not the SPA shell), and its shots load; the
// page needs no script and no inline style.
func TestGuideServed(t *testing.T) {
	h := Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/guide/", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `<body class="guide-page">`) {
		t.Fatalf("/guide/: %d, not the guide page", rec.Code)
	}
	for _, bad := range []string{"<script", "<style", " style=", " onclick=", "javascript:"} {
		if strings.Contains(body, bad) {
			t.Errorf("guide page has %q", bad)
		}
	}
	shots, err := fs.ReadDir(distFS, "dist/guide/img")
	if err != nil || len(shots) == 0 {
		t.Fatalf("no guide shots in the embed: %v", err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/guide/img/"+shots[0].Name(), nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/webp" {
		t.Errorf("shot: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}
