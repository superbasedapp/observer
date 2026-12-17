package agentconfigsvc

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/guidance"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// countingFS counts the listings of one directory.
type countingFS struct {
	guidance.FS
	dir   string
	count *int
}

func (c countingFS) ReadDir(p string) ([]fs.DirEntry, error) {
	if p == c.dir {
		*c.count++
	}
	return c.FS.ReadDir(p)
}

// TestInventoryScansEachScopeOncePerCall pins what inventoryMemo saves: one
// Inventory call scans each installed tool's user scope once (a project
// pass used to scan it again and drop every file it found) and lists each
// project directory once (each tool's pass used to walk the project
// again). Not parallel: it swaps the package's guidance calls for counting
// ones.
func TestInventoryScansEachScopeOncePerCall(t *testing.T) {
	h := newHarness(t, nil)
	h.write(".claude/settings.json", `{"model": "sonnet"}`)
	h.write(".claude/CLAUDE.md", "# user notes\n")
	h.write(".codex/config.toml", "model = \"gpt\"\n")
	h.write(".codex/AGENTS.md", "# codex notes\n")
	roots := map[string][]string{}
	projects := map[string]bool{}
	for i, name := range []string{"a", "b", "c"} {
		p := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(filepath.Join(p, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "AGENTS.md"), []byte("# "+name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		roots[strings.Repeat(string(rune('a'+i)), 64)] = []string{p}
		projects[p] = true
	}

	scan, mkFS := guidanceScan, newProjectFS
	t.Cleanup(func() { guidanceScan, newProjectFS = scan, mkFS })
	userScans := map[string]int{}
	guidanceScan = func(ctx context.Context, root string, fsys guidance.FS, o guidance.Options) (guidance.Result, error) {
		if root == h.home {
			userScans[strings.Join(o.Tools, ",")]++
		}
		return scan(ctx, root, fsys, o)
	}
	listings := map[string]*int{}
	newProjectFS = func(root string) guidance.FS {
		n := listings[root]
		if n == nil {
			n = new(int)
			listings[root] = n
		}
		return countingFS{FS: mkFS(root), dir: root, count: n}
	}

	rep := h.svc.Inventory(context.Background(), roots)
	if len(rep.Rows) == 0 {
		t.Fatal("empty inventory")
	}
	if len(userScans) < 2 {
		t.Fatalf("user scope scanned for %d tools, want both installed tools: %v", len(userScans), userScans)
	}
	for tools, n := range userScans {
		if n != 1 {
			t.Errorf("user scope of %s scanned %d times in one inventory, want 1", tools, n)
		}
	}
	for p := range projects {
		if n := listings[p]; n == nil || *n != 1 {
			got := 0
			if n != nil {
				got = *n
			}
			t.Errorf("project %s listed %d times in one inventory, want 1", filepath.Base(p), got)
		}
	}
}

// TestInventorySeesAGuidanceChangeBetweenCalls pins inventoryMemo's
// lifetime: it ends with the Inventory call, so instruction files added
// to the user scope and to a project between two inventories by the SAME
// Service are in the second report, and removed ones are gone from the
// third.
func TestInventorySeesAGuidanceChangeBetweenCalls(t *testing.T) {
	h := newHarness(t, nil)
	h.write(".claude/settings.json", `{"model": "sonnet"}`)
	hash := strings.Repeat("ab", 32)
	roots := map[string][]string{hash: {h.project}}
	ctx := context.Background()
	has := func(rep orgcontract.AgentConfigInventoryReport, fileID, project string) bool {
		for _, r := range rep.Rows {
			if r.FileID == fileID && r.ProjectHash == project {
				return true
			}
		}
		return false
	}
	const userFile = "claude-code/instructions:~/.claude/CLAUDE.md"
	const projectFile = "claude-code/skill:.claude/skills/review/SKILL.md"

	first := h.svc.Inventory(ctx, roots)
	if has(first, userFile, "") || has(first, projectFile, hash) {
		t.Fatal("first inventory: rows for files that do not exist yet")
	}
	user := h.write(".claude/CLAUDE.md", "# notes\n")
	project := h.write("<project>/.claude/skills/review/SKILL.md", "---\nname: review\n---\nbody\n")
	second := h.svc.Inventory(ctx, roots)
	if !has(second, userFile, "") {
		t.Error("second inventory: the new user CLAUDE.md is missing")
	}
	if !has(second, projectFile, hash) {
		t.Error("second inventory: the new project skill is missing")
	}
	if err := os.Remove(user); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(project); err != nil {
		t.Fatal(err)
	}
	third := h.svc.Inventory(ctx, roots)
	if has(third, userFile, "") || has(third, projectFile, hash) {
		t.Error("third inventory: rows for removed files")
	}
}

// TestInventorySeesAnEditBetweenCalls pins the lifetime of the call's file
// reads: a project file several tools read, edited in place between two
// inventories by the SAME Service, ships its new text in the second report,
// for every tool that reads it.
func TestInventorySeesAnEditBetweenCalls(t *testing.T) {
	h := newHarness(t, nil)
	h.write(".claude/settings.json", `{"model": "sonnet"}`)
	h.write(".codex/config.toml", "model = \"gpt\"\n")
	hash := strings.Repeat("cd", 32)
	roots := map[string][]string{hash: {h.project}}
	h.write("<project>/AGENTS.md", "# first text\n")
	texts := func(rep orgcontract.AgentConfigInventoryReport) []string {
		var out []string
		for _, r := range rep.Rows {
			if r.ProjectHash == hash && strings.HasSuffix(r.FileID, ":AGENTS.md") {
				out = append(out, r.ObservedValue)
			}
		}
		return out
	}
	first := texts(h.svc.Inventory(context.Background(), roots))
	if len(first) == 0 {
		t.Fatal("first inventory: no AGENTS.md row")
	}
	h.write("<project>/AGENTS.md", "# later text\n")
	second := texts(h.svc.Inventory(context.Background(), roots))
	if len(second) != len(first) {
		t.Fatalf("second inventory: %d AGENTS.md rows, want %d", len(second), len(first))
	}
	for _, v := range second {
		if !strings.Contains(v, "later text") {
			t.Errorf("second inventory ships %s, want the edited text", v)
		}
	}
}

// TestDirMemoStatAnswersLikeTheFileSystem pins the call memo's Stat: it may
// answer "does not exist" from the parent's listing, but every answer must be
// the one the file system gives, or an inventory would silently lose an
// instruction file (or report a refused link as absent).
func TestDirMemoStatAnswersLikeTheFileSystem(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("AGENTS.md", "# a\n")
	write("sub/CLAUDE.md", "# c\n")
	write("sub/deeper/.cursor/rules/x.mdc", "x\n")
	if err := os.WriteFile(filepath.Join(outside, "secret.md"), []byte("s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.md"), filepath.Join(root, "sub", "escape.md")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), []byte("f"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := filepath.ToSlash(root)
	paths := []string{
		r + "/AGENTS.md", r + "/agents.md", r + "/CLAUDE.md", r + "/sub", r + "/sub/CLAUDE.md",
		r + "/sub/escape.md", r + "/sub/deeper/.cursor/rules/x.mdc", r + "/sub/deeper/.cursor/rules/y.mdc",
		r + "/nope/CLAUDE.md", r + "/nope/deeper/AGENTS.md", r + "/file/AGENTS.md", r + "/sub/deeper",
	}
	type answer struct {
		ok, notExist, dir bool
		size              int64
	}
	ans := func(fi fs.FileInfo, err error) answer {
		if err != nil {
			return answer{notExist: errors.Is(err, fs.ErrNotExist)}
		}
		return answer{ok: true, dir: fi.IsDir(), size: fi.Size()}
	}
	memo := newDirMemoFS(guidance.OSFSProject(root))
	plain := guidance.OSFSProject(root)
	// Twice through the memo: the second round is answered from it.
	for round := 0; round < 2; round++ {
		for _, p := range paths {
			want := ans(plain.Stat(p))
			got := ans(memo.Stat(p))
			if got.ok != want.ok || got.notExist != want.notExist || got.dir != want.dir || got.size != want.size {
				t.Errorf("round %d Stat(%s) = %+v, the file system says %+v", round, strings.TrimPrefix(p, r), got, want)
			}
		}
	}
}
