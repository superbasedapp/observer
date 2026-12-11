package cost

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/freemodel"
)

// uncachedLookupWithSourceAt is Table.LookupWithSourceAt as it stood before
// v1.49.1 (lane PROJ-PERF round 2): the same ladder, rebuilding the family
// list from the whole table (familyKeys) on every family-ladder lookup. It
// is the reference the cached list is checked against.
func uncachedLookupWithSourceAt(t *Table, model string, at time.Time) (Pricing, PricingSource, bool) {
	if t == nil || t.exact == nil || model == "" {
		return Pricing{}, PricingSourceMiss, false
	}
	if _, ok := t.exact[model]; ok {
		return t.priced(model, at, PricingSourceExact)
	}
	if freemodel.Declared(model) {
		return Pricing{}, PricingSourceExact, true
	}
	stripped := stripDateSuffix(model)
	if stripped != model {
		if _, ok := t.exact[stripped]; ok {
			return t.priced(stripped, at, PricingSourceDateStripped)
		}
	}
	lower := strings.ToLower(model)
	for _, family := range familyKeys(t.exact) {
		if strings.HasPrefix(lower, family) {
			return t.priced(family, at, PricingSourceFamily)
		}
	}
	if norm := normalizeUnpricedModel(model); norm != "" {
		if _, ok := t.exact[norm]; ok {
			return t.priced(norm, at, PricingSourceFamily)
		}
		lnorm := strings.ToLower(norm)
		for _, family := range familyKeys(t.exact) {
			if strings.HasPrefix(lnorm, family) {
				return t.priced(family, at, PricingSourceFamily)
			}
		}
	}
	return Pricing{}, PricingSourceMiss, false
}

// uncachedResolveModelKey is Table.ResolveModelKey as it stood before the
// same change.
func uncachedResolveModelKey(t *Table, model string) (string, bool) {
	if t == nil || t.exact == nil || model == "" {
		return "", false
	}
	if _, ok := t.exact[model]; ok {
		return model, true
	}
	lower := strings.ToLower(model)
	if strings.HasSuffix(lower, ":free") {
		return lower, true
	}
	if stripped := stripDateSuffix(model); stripped != model {
		if _, ok := t.exact[stripped]; ok {
			return stripped, true
		}
	}
	for _, family := range familyKeys(t.exact) {
		if strings.HasPrefix(lower, family) {
			return family, true
		}
	}
	if norm := normalizeUnpricedModel(model); norm != "" {
		if _, ok := t.exact[norm]; ok {
			return norm, true
		}
		lnorm := strings.ToLower(norm)
		for _, family := range familyKeys(t.exact) {
			if strings.HasPrefix(lnorm, family) {
				return family, true
			}
		}
	}
	return "", false
}

// familyCacheAt is a fixed lookup instant, so dated rows resolve the same way
// on every run.
var familyCacheAt = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// assertLadderMatchesUncached fails unless LookupWithSourceAt and
// ResolveModelKey answer model exactly as the uncached reference does.
func assertLadderMatchesUncached(t *testing.T, tb *Table, model string) {
	t.Helper()
	gotP, gotS, gotOK := tb.LookupWithSourceAt(model, familyCacheAt)
	wantP, wantS, wantOK := uncachedLookupWithSourceAt(tb, model, familyCacheAt)
	if !reflect.DeepEqual(gotP, wantP) || gotS != wantS || gotOK != wantOK {
		t.Errorf("LookupWithSourceAt(%q) = (%+v, %q, %v), uncached (%+v, %q, %v)", model, gotP, gotS, gotOK, wantP, wantS, wantOK)
	}
	gotK, gotKOK := tb.ResolveModelKey(model)
	wantK, wantKOK := uncachedResolveModelKey(tb, model)
	if gotK != wantK || gotKOK != wantKOK {
		t.Errorf("ResolveModelKey(%q) = (%q, %v), uncached (%q, %v)", model, gotK, gotKOK, wantK, wantKOK)
	}
}

// TestFamilyLadderUnchanged pins, rung by rung, what the shipped table
// answers for each kind of model string, and that the cached family list
// answers exactly as the list rebuilt per lookup did.
func TestFamilyLadderUnchanged(t *testing.T) {
	tb := NewTable()
	cases := []struct {
		name    string
		model   string
		wantSrc PricingSource
		wantKey string
		wantOK  bool
	}{
		{"exact", "claude-sonnet-4-5", PricingSourceExact, "claude-sonnet-4-5", true},
		{"date-suffixed", "claude-sonnet-4-5-20250929", PricingSourceDateStripped, "claude-sonnet-4-5", true},
		{"date-suffixed, family only", "claude-sonnet-5-preview-20260601", PricingSourceFamily, "claude-sonnet-5", true},
		{"variant", "gpt-5.6-nova", PricingSourceFamily, "gpt-5.6", true},
		{"variant of a short family", "gemini-3-flash-foo-bar", PricingSourceFamily, "gemini-3-flash", true},
		{"provider-prefixed exact", "openrouter/anthropic/claude-sonnet-4-5", PricingSourceFamily, "claude-sonnet-4-5", true},
		{"provider-prefixed variant", "openrouter/qwen/qwen-unknown", PricingSourceFamily, "qwen", true},
		{"router prefix", "capi:claude-sonnet-4-5", PricingSourceFamily, "claude-sonnet-4-5", true},
		{"upper case", "Claude-Sonnet-4-5", PricingSourceFamily, "claude-sonnet-4-5", true},
		{"upper-case variant", "GPT-5.6-NOVA", PricingSourceFamily, "gpt-5.6", true},
		{"free tier", "some-open-model:free", PricingSourceExact, "some-open-model:free", true},
		{"miss", "perf-unpriced-model", PricingSourceMiss, "", false},
		{"provider-prefixed miss", "acme/unknown-model-x", PricingSourceMiss, "", false},
		{"empty", "", PricingSourceMiss, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, src, ok := tb.LookupWithSourceAt(tc.model, familyCacheAt)
			if src != tc.wantSrc || ok != tc.wantOK {
				t.Errorf("LookupWithSourceAt(%q) source=%q ok=%v, want %q %v", tc.model, src, ok, tc.wantSrc, tc.wantOK)
			}
			key, _ := tb.ResolveModelKey(tc.model)
			if key != tc.wantKey {
				t.Errorf("ResolveModelKey(%q) = %q, want %q", tc.model, key, tc.wantKey)
			}
			assertLadderMatchesUncached(t, tb, tc.model)
		})
	}
}

// TestFamilyLadderMatchesUncachedAcrossTable checks the cached list against
// the uncached ladder for every key of the shipped table and the variants a
// capture path produces from it: dated, upper-cased, provider- and
// router-prefixed, suffixed, and cut short.
func TestFamilyLadderMatchesUncachedAcrossTable(t *testing.T) {
	tb := NewTable()
	for _, k := range tb.Known() {
		for _, m := range []string{
			k,
			k + "-20260101",
			strings.ToUpper(k),
			"openrouter/vendor/" + k,
			"capi:" + k,
			k + "-preview-x",
			k[:len(k)/2],
		} {
			assertLadderMatchesUncached(t, tb, m)
		}
	}
}

// TestFamilyListFollowsTableChanges pins that the cached family list never
// outlives the key set it was built from: a key added after a lookup (Merge,
// MergeDated, or a direct write during construction) is a family on the next
// lookup, and a table built with different keys answers from its own.
func TestFamilyListFollowsTableChanges(t *testing.T) {
	rate := Pricing{Input: 1, Output: 2}

	tb := &Table{exact: map[string]Pricing{"base-model": rate}}
	if _, src, _ := tb.LookupWithSourceAt("acme-widget-9", familyCacheAt); src != PricingSourceMiss {
		t.Fatalf("before Merge: source %q, want miss", src)
	}
	tb.Merge(map[string]Pricing{"acme-widget": rate})
	if _, src, _ := tb.LookupWithSourceAt("acme-widget-9", familyCacheAt); src != PricingSourceFamily {
		t.Errorf("after Merge: source %q, want family (the list was not rebuilt)", src)
	}
	if k, _ := tb.ResolveModelKey("acme-widget-9"); k != "acme-widget" {
		t.Errorf("after Merge: key %q, want acme-widget", k)
	}

	tb.MergeDated(map[string][]DatedPricing{"zeta-model": {{EffectiveFrom: familyCacheAt.AddDate(-1, 0, 0), Pricing: rate}}})
	if _, src, _ := tb.LookupWithSourceAt("zeta-model-large", familyCacheAt); src != PricingSourceFamily {
		t.Errorf("after MergeDated: source %q, want family", src)
	}

	// A write that bypasses Merge (the snapshot and dated builders write the
	// map directly while composing a table) is still seen.
	tb.exact["omega-chat"] = rate
	if _, src, _ := tb.LookupWithSourceAt("omega-chat-mini", familyCacheAt); src != PricingSourceFamily {
		t.Errorf("after a direct write: source %q, want family", src)
	}
	assertLadderMatchesUncached(t, tb, "omega-chat-mini")

	// Two tables built with different keys never share a list.
	one := &Table{exact: map[string]Pricing{"alpha-one": rate}}
	two := &Table{exact: map[string]Pricing{"beta-two": rate}}
	if k, _ := one.ResolveModelKey("alpha-one-x"); k != "alpha-one" {
		t.Errorf("table one: key %q, want alpha-one", k)
	}
	if k, ok := two.ResolveModelKey("alpha-one-x"); ok {
		t.Errorf("table two answered %q from table one's keys", k)
	}
	if k, _ := two.ResolveModelKey("beta-two-x"); k != "beta-two" {
		t.Errorf("table two: key %q, want beta-two", k)
	}

	// The engine publishes a fresh table on every reload: a family a config
	// save adds is a family at once, and one it drops is gone.
	cfg := config.IntelligenceConfig{}
	cfg.Pricing.Models = map[string]config.ModelPricing{"house-model": {Input: 1, Output: 2}}
	// (A local key reports its provenance, "local", as the source, so the
	// resolved key is what is checked.)
	e := NewEngine(config.IntelligenceConfig{})
	if k, ok := e.Table().ResolveModelKey("house-model-v2"); ok {
		t.Fatalf("before reload: resolved to %q, want a miss", k)
	}
	e.Reload(cfg)
	if k, _ := e.Table().ResolveModelKey("house-model-v2"); k != "house-model" {
		t.Errorf("after reload adding house-model: key %q, want house-model", k)
	}
	if _, _, ok := e.LookupWithSourceAt("house-model-v2", familyCacheAt); !ok {
		t.Error("after reload adding house-model: lookup missed")
	}
	e.Reload(config.IntelligenceConfig{})
	if k, ok := e.Table().ResolveModelKey("house-model-v2"); ok {
		t.Errorf("after reload dropping house-model: resolved to %q, want a miss", k)
	}
}

// TestTableExactKeysOnlyGrow pins the premise Table.families rests on: keys
// are only ever added to a Table's exact map, so its key set has changed
// exactly when len(exact) has. It walks the syntax of every non-test file of
// the package and allows a use of a `.exact` selector only in the forms that
// cannot remove a key or let another name hold the map:
//
//   - a key read or write, x.exact[k] (an index write only adds or sets);
//   - len(x.exact), and familyKeys(x.exact) (whose own map parameter is
//     checked under these same rules);
//   - range x.exact;
//   - a comparison with nil;
//   - the nil-map initialisation, x.exact = map[string]Pricing{} as the
//     body of `if x.exact == nil`, and exact: map[string]Pricing{} in a
//     Table literal.
//
// Anything else fails: delete, clear, maps.*, any other call or conversion,
// any other assignment (multi-assign included) to or from x.exact, taking
// its address, returning it, or a Table literal that sets exact to anything
// but an empty map. The match is on the field name, syntactically, so it is
// strict: a new use in a new form must be added here with its reason.
func TestTableExactKeysOnlyGrow(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked, familyKeysSeen := 0, false
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(src), "\n")
		report := func(n ast.Node, why string) {
			pos := fset.Position(n.Pos())
			t.Errorf("%s:%d: %s: %s", filepath.ToSlash(f), pos.Line, why, strings.TrimSpace(lines[pos.Line-1]))
		}
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if n.Sel.Name == "exact" {
					checked++
					if why := exactUse(stack, true); why != "" {
						report(n, "exact is "+why)
					}
				}
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "Table" {
					for _, el := range n.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							report(el, "a positional Table literal cannot be checked")
							continue
						}
						if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "exact" {
							checked++
							if !isEmptyPricingMap(kv.Value) {
								report(kv, "a Table literal sets exact to something other than an empty map")
							}
						}
					}
				}
			case *ast.FuncDecl:
				// familyKeys is an allowed callee, so its map parameter
				// must obey the same rules inside its body.
				if n.Name.Name == "familyKeys" && n.Recv == nil {
					familyKeysSeen = true
					for _, field := range n.Type.Params.List {
						for _, name := range field.Names {
							ast.Inspect(n.Body, paramUses(name.Name, &checked, report))
						}
					}
				}
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no use of exact found: the scan is not looking at the package")
	}
	if !familyKeysSeen {
		t.Fatal("familyKeys not found: update the allowed callees in exactUse")
	}
}

// paramUses returns an ast.Inspect visitor that checks every use of the
// identifier name (a function's map parameter) under exactUse's rules,
// without the nil-map initialisation.
func paramUses(name string, checked *int, report func(ast.Node, string)) func(ast.Node) bool {
	var stack []ast.Node
	return func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			*checked++
			if why := exactUse(stack, false); why != "" {
				report(id, "familyKeys' parameter "+name+" is "+why)
			}
		}
		return true
	}
}

// exactUse classifies the use of the map expression at the top of stack
// (its ancestors below it). It returns "" for a use that cannot remove a key
// or let another name hold the map, and otherwise what the use is.
func exactUse(stack []ast.Node, allowNilInit bool) string {
	i := len(stack) - 1
	child := stack[i]
	for i--; i >= 0; i-- {
		if _, ok := stack[i].(*ast.ParenExpr); !ok {
			break
		}
		child = stack[i]
	}
	if i < 0 {
		return "outside any expression"
	}
	switch p := stack[i].(type) {
	case *ast.IndexExpr:
		if p.X == child {
			return ""
		}
	case *ast.CallExpr:
		if fn, ok := p.Fun.(*ast.Ident); ok && (fn.Name == "len" || fn.Name == "familyKeys") {
			return ""
		}
		return "passed to " + types.ExprString(p.Fun)
	case *ast.RangeStmt:
		if p.X == child {
			return ""
		}
	case *ast.BinaryExpr:
		if (p.Op == token.EQL || p.Op == token.NEQ) && (isNilIdent(p.X) || isNilIdent(p.Y)) {
			return ""
		}
	case *ast.AssignStmt:
		if !allowNilInit {
			return "assigned, or assigned from"
		}
		if isNilMapInit(p, child, stack[:i]) {
			return ""
		}
		return "assigned, or assigned from (only `if x.exact == nil { x.exact = map[string]Pricing{} }` may set it)"
	}
	return fmt.Sprintf("used in a %T", stack[i])
}

// isNilMapInit reports whether as is `x.exact = map[string]Pricing{}`, alone
// on both sides, as a statement of the body of `if x.exact == nil` (no init
// statement) for the same x. ancestors are as's ancestors, innermost last.
func isNilMapInit(as *ast.AssignStmt, child ast.Node, ancestors []ast.Node) bool {
	if as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 || as.Lhs[0] != child || !isEmptyPricingMap(as.Rhs[0]) {
		return false
	}
	if len(ancestors) < 2 {
		return false
	}
	block, ok := ancestors[len(ancestors)-1].(*ast.BlockStmt)
	if !ok {
		return false
	}
	ifs, ok := ancestors[len(ancestors)-2].(*ast.IfStmt)
	if !ok || ifs.Body != block || ifs.Init != nil {
		return false
	}
	cond, ok := ifs.Cond.(*ast.BinaryExpr)
	return ok && cond.Op == token.EQL && isNilIdent(cond.Y) &&
		types.ExprString(cond.X) == types.ExprString(as.Lhs[0])
}

// isEmptyPricingMap reports whether e is the literal map[string]Pricing{}.
func isEmptyPricingMap(e ast.Expr) bool {
	lit, ok := e.(*ast.CompositeLit)
	if !ok || len(lit.Elts) != 0 {
		return false
	}
	mt, ok := lit.Type.(*ast.MapType)
	if !ok {
		return false
	}
	k, kok := mt.Key.(*ast.Ident)
	v, vok := mt.Value.(*ast.Ident)
	return kok && vok && k.Name == "string" && v.Name == "Pricing"
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// TestFamilyListConcurrentFirstUse: a published table's first family lookups
// may race to build the list; every goroutine gets the same answers (run
// under -race).
func TestFamilyListConcurrentFirstUse(t *testing.T) {
	tb := NewTable()
	models := []string{"gpt-5.6-nova", "Claude-Sonnet-4-5", "openrouter/qwen/qwen-unknown", "perf-unpriced-model"}
	want := make([]string, len(models))
	for i, m := range models {
		want[i], _ = uncachedResolveModelKey(tb, m)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i, m := range models {
				if k, _ := tb.ResolveModelKey(m); k != want[i] {
					errs <- fmt.Sprintf("%q -> %q, want %q", m, k, want[i])
				}
				_, _, _ = tb.LookupWithSourceAt(m, familyCacheAt)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// Benchmarks: one lookup per rung on the shipped table. The Uncached pair is
// the pre-v1.49.1 ladder (the family list rebuilt per lookup), kept so every
// run shows the before and after side by side.
func benchmarkLookup(b *testing.B, model string, lookup func(*Table, string, time.Time) (Pricing, PricingSource, bool)) {
	tb := NewTable()
	_, _, _ = lookup(tb, model, familyCacheAt)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = lookup(tb, model, familyCacheAt)
	}
}

func cachedLookup(t *Table, m string, at time.Time) (Pricing, PricingSource, bool) {
	return t.LookupWithSourceAt(m, at)
}

func BenchmarkLookupExact(b *testing.B) { benchmarkLookup(b, "claude-sonnet-4-5", cachedLookup) }
func BenchmarkLookupDateStripped(b *testing.B) {
	benchmarkLookup(b, "claude-sonnet-4-5-20250929", cachedLookup)
}
func BenchmarkLookupFamily(b *testing.B) { benchmarkLookup(b, "gpt-5.6-nova", cachedLookup) }
func BenchmarkLookupMiss(b *testing.B)   { benchmarkLookup(b, "perf-unpriced-model", cachedLookup) }
func BenchmarkLookupFamilyUncached(b *testing.B) {
	benchmarkLookup(b, "gpt-5.6-nova", uncachedLookupWithSourceAt)
}

func BenchmarkLookupMissUncached(b *testing.B) {
	benchmarkLookup(b, "perf-unpriced-model", uncachedLookupWithSourceAt)
}
