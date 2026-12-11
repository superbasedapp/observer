package invariant

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/config/migrate"
	"github.com/marmutapp/superbased-observer/internal/migplan/shipped"
)

// The opt-in aggregate rail ("anonymous monthly totals": `observer
// aggregate`, the You page's consent row, [aggregate_share] and the
// egress lane to the hosted collector) was removed from the node in
// v1.49.1 (decisions log L-476), and the hosted collector was taken down
// on 2026-12-10. What stays pinned, the codegraph decommission's shape:
//
//   - no `observer aggregate` command is registered;
//   - no Go source outside tests and deploy/ names the collector's host;
//   - no file outside the dated history names the removed Worker source;
//   - no config field decodes [aggregate_share], and a config still
//     carrying it loads (config-migrate step 6 strips it on start);
//   - migration 062 stays byte-for-byte as shipped (D-880), and both of its
//     tables stay in the privacy sentinel: a user's own record of what they
//     sent stays in their database and never reaches the org-push wire.
//
// Every needle is assembled from fragments so this file never matches
// itself.
var (
	retiredAggregateHost   = "aggregate" + ".superbased.app"
	retiredAggregateSource = "deploy/" + "aggregate-collector"
	retiredAggregateTable  = "aggregate" + "_share"
	retiredAggregateVerb   = "aggre" + "gate"
)

// migration062 is the shipped step the rail created its tables in, and its
// git blob id as released (tests/invariant/testdata/shipped-migrations.json
// records the same id under the agent lineage).
const (
	migration062     = "internal/db/migrations/062_aggregate_submissions.sql"
	migration062Blob = "76853cf1f95171ff2c9f59c8c2ef99b2446cad62"
)

// historyPaths are the trees and files allowed to keep naming the removed
// collector source: dated history the release lead's ruling keeps as
// written. docs/security.md (the ledger: AGG-* rows and the SR-4 section
// stay as history, marked retired) and PROGRESS.md (dated progress
// entries) are history the same way.
var historyPaths = []string{
	"docs/plans/",
	"docs/handovers/",
	"docs/audits/",
	"docs/decisions/",
	"docs/strategy/",
	"CHANGELOG.md",
	"docs/security.md",
	"PROGRESS.md",
}

// TestNoAggregateCommandRegistered parses cmd/observer's sources and fails
// if any cobra command's Use names the retired verb. cmd/observer's own
// TestRootHasNoAggregateCommand walks the assembled command tree too.
func TestNoAggregateCommandRegistered(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(repoRoot(t), "cmd", "observer")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	uses := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "Use" {
				return true
			}
			lit, ok := kv.Value.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			use, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				return true
			}
			uses++
			if fields := strings.Fields(use); len(fields) > 0 && fields[0] == retiredAggregateVerb {
				t.Errorf("%s registers a command %q: the aggregate rail was retired in v1.49.1 (decisions log L-476)",
					fset.Position(lit.Pos()), use)
			}
			return true
		})
	}
	if uses < 50 {
		t.Fatalf("found only %d cobra Use literals in cmd/observer; the scan no longer matches how commands are declared", uses)
	}
}

// TestNoGoSourceNamesAggregateHost walks every non-test .go file outside
// deploy/ and fails if one names the retired collector's host: nothing in
// the node may reach it again.
func TestNoGoSourceNamesAggregateHost(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(mustRel(t, root, path))
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "testdata":
				return filepath.SkipDir
			}
			if rel == "deploy" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		scanned++
		if bytes.Contains(body, []byte(retiredAggregateHost)) {
			t.Errorf("%s names %q: the aggregate rail was retired in v1.49.1 and its collector taken down on 2026-12-10", rel, retiredAggregateHost)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 1000 {
		t.Fatalf("scanned only %d Go files; the walk no longer covers the tree", scanned)
	}
}

// TestNoFileNamesRetiredAggregateSource walks the tree and fails if a file
// outside the dated history names the removed collector source directory
// (a Makefile target, a release-script path, a gate unit, a doc that still
// describes it as current).
func TestNoFileNamesRetiredAggregateSource(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(retiredAggregateSource))); err == nil {
		t.Errorf("%s exists again: the collector was taken down on 2026-12-10 and its source removed (git history keeps it)", retiredAggregateSource)
	}
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(mustRel(t, root, path))
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return filepath.SkipDir
			}
			if rel != "." && isHistoryPath(rel+"/") {
				return filepath.SkipDir
			}
			return nil
		}
		if isHistoryPath(rel) || !d.Type().IsRegular() {
			return nil
		}
		body, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		scanned++
		if bytes.Contains(body, []byte(retiredAggregateSource)) {
			t.Errorf("%s names %s, the removed aggregate collector source; outside the dated history nothing may refer to it", rel, retiredAggregateSource)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 1000 {
		t.Fatalf("scanned only %d files; the walk no longer covers the tree", scanned)
	}
}

func isHistoryPath(rel string) bool {
	for _, h := range historyPaths {
		if strings.HasSuffix(h, "/") {
			if strings.HasPrefix(rel, h) {
				return true
			}
		} else if rel == h {
			return true
		}
	}
	return false
}

func mustRel(t *testing.T, root, path string) string {
	t.Helper()
	rel, err := filepath.Rel(root, path)
	if err != nil {
		t.Fatalf("rel %s: %v", path, err)
	}
	return rel
}

// TestNoAggregateShareConfigField walks config.Config's TOML tags and fails
// if a field decodes the retired table again. Default() used to seed its
// endpoint, so a full re-marshal wrote the block into every saved file.
func TestNoAggregateShareConfigField(t *testing.T) {
	t.Parallel()
	seen := map[reflect.Type]bool{}
	var walk func(typ reflect.Type, path string)
	walk = func(typ reflect.Type, path string) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := strings.Split(f.Tag.Get("toml"), ",")[0]
			if tag == retiredAggregateTable {
				t.Errorf("config field %s.%s decodes the retired table [%s]: the aggregate rail was removed in v1.49.1", path, f.Name, tag)
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(config.Config{}), "Config")
}

// TestAggregateShareConfigStillLoads pins the low-friction removal: a
// config.toml that still carries the table (with the rail switched on)
// loads without error, and config-migrate retires its keys so `observer
// start` strips the section.
func TestAggregateShareConfigStillLoads(t *testing.T) {
	t.Parallel()
	body := "[" + retiredAggregateTable + "]\n" +
		"  enabled = true\n" +
		"  endpoint = \"https://" + retiredAggregateHost + "/v1/submit\"\n" +
		"  allow_custom_endpoint = false\n" +
		"[guard]\n" +
		"  enabled = true\n"
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := config.Load(config.LoadOptions{GlobalPath: path, Env: func(string) string { return "" }}); err != nil {
		t.Fatalf("a config carrying the retired [%s] table must still load: %v", retiredAggregateTable, err)
	}
	retired := migrate.RetiredKeys()
	for _, key := range []string{"enabled", "endpoint", "allow_custom_endpoint"} {
		if !slices.Contains(retired, retiredAggregateTable+"."+key) {
			t.Errorf("config-migrate does not retire %s.%s, so `observer start` would leave it in the file", retiredAggregateTable, key)
		}
	}
}

// TestMigration062Unchanged pins the released-step rule for the rail's
// migration: it is neither edited nor deleted, and no step drops its
// tables (a user's record of what they sent stays in their database).
func TestMigration062Unchanged(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(migration062)))
	if err != nil {
		t.Fatalf("%s must stay (D-880, the released-step rule): %v", migration062, err)
	}
	if got := shipped.BlobID(body); got != migration062Blob {
		t.Errorf("%s changed (blob %s, shipped %s): a shipped step never changes (D-880)", migration062, got, migration062Blob)
	}
}

// TestAggregateTablesStayInPrivacySentinel pins that both tables 062
// created stay on the node: the org-push seam may never name them.
func TestAggregateTablesStayInPrivacySentinel(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"aggregate" + "_submissions", "aggregate" + "_consent"} {
		if !slices.Contains(forbiddenCacheTables, table) {
			t.Errorf("%s left the privacy sentinel (forbiddenCacheTables): the retired rail's tables stay node-local", table)
		}
	}
}
