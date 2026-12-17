package agentconfigsvc

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestEffectiveLayersSeesALinkChangeBetweenReads pins linkMemo's lifetime:
// the memo of one EffectiveLayers call ends with it, so a project file that
// becomes a link leaving the project between two reads by the SAME Service
// is refused by the second read, and a refused link that is replaced by a
// plain file is read again. A memo kept across reads would hide the change
// from the managed-integrity config layers, a security reading.
func TestEffectiveLayersSeesALinkChangeBetweenReads(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	settings := filepath.Join(h.project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"model":"inside-model"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(outside, []byte(`{"model":"outside-model"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	key := layerPathKey(h.project, "claude-code/project-settings")
	read := func() bool {
		t.Helper()
		rep, err := h.svc.EffectiveLayers(ctx, LayerOptions{Projects: []string{h.project}})
		if err != nil {
			t.Fatalf("EffectiveLayers: %v", err)
		}
		_, ok := rep.paths[key]
		return ok
	}

	if !read() {
		t.Fatal("first read: the plain project settings file was not read")
	}
	if err := os.Remove(settings); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, settings); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if read() {
		t.Fatal("second read: the settings file now links outside the project and was still read")
	}
	if err := os.Remove(settings); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"model":"inside-again"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !read() {
		t.Fatal("third read: the plain file that replaced the link was not read")
	}
}

// TestInventorySeesALinkChangeBetweenReads is the same pin for Inventory,
// the managed node's configuration report.
func TestInventorySeesALinkChangeBetweenReads(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.write(".claude/settings.json", `{}`)
	settings := filepath.Join(h.project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"model":"inside-model"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(outside, []byte(`{"model":"outside-model"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	projectRows := func() int {
		t.Helper()
		rep := h.svc.Inventory(ctx, map[string][]string{hash: {h.project}})
		n := 0
		for _, r := range rep.Rows {
			if r.ProjectHash == hash && r.Tool == "claude-code" {
				n++
			}
		}
		return n
	}
	if projectRows() == 0 {
		t.Fatal("first inventory: no row for the plain project settings file")
	}
	if err := os.Remove(settings); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, settings); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if n := projectRows(); n != 0 {
		t.Fatalf("second inventory: %d project rows; the settings file now links outside the project", n)
	}
}

// TestEffectiveLayersResolvesEachProjectOnce pins what linkMemo saves: one
// EffectiveLayers read checks every project-scope file of every tool, and
// without the memo each check resolved the project root and walked the
// project directory again. With it, the root is resolved once per project
// and the walk looks up each directory once per read. Not parallel: it
// swaps the package's file-system calls for counting ones.
func TestEffectiveLayersResolvesEachProjectOnce(t *testing.T) {
	h := newHarness(t, nil)
	settings := filepath.Join(h.project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"model":"m"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var rootEvals, projectLstats int
	lstat, eval := linkLstat, linkEvalSymlinks
	t.Cleanup(func() { linkLstat, linkEvalSymlinks = lstat, eval })
	linkLstat = func(p string) (os.FileInfo, error) {
		if p == h.project {
			projectLstats++
		}
		return lstat(p)
	}
	linkEvalSymlinks = func(p string) (string, error) {
		if p == h.project {
			rootEvals++
		}
		return eval(p)
	}
	rep, err := h.svc.EffectiveLayers(context.Background(), LayerOptions{Projects: []string{h.project}})
	if err != nil {
		t.Fatalf("EffectiveLayers: %v", err)
	}
	if _, ok := rep.paths[layerPathKey(h.project, "claude-code/project-settings")]; !ok {
		t.Fatal("the project settings file was not read")
	}
	if rootEvals != 1 {
		t.Errorf("the project root was resolved %d times in one read, want 1", rootEvals)
	}
	if projectLstats != 1 {
		t.Errorf("the project directory was looked up %d times in one read, want 1", projectLstats)
	}
}
