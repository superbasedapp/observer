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
// the package (scanExactUses) and allows a use of a `.exact` selector only in
// the forms that cannot remove a key or let another name hold the map:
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
// its address, returning it, or a composite literal that sets exact to
// anything but an empty map. The match is on the field name, syntactically,
// so it is strict: a new use in a new form must be added here with its
// reason.
//
// Literals (v1.49.2 lane WATCHPROJ D2-6): until v1.49.2 only a literal
// spelled Table{...} was checked, so a Table literal with an elided type
// ([]Table{{exact: m}}, map[k]*Table{"a": {exact: m}}) or written through an
// alias or a defined type (type T = Table; T{exact: m}) set exact unseen.
// Every composite literal's keyed `exact:` element is now checked whatever
// its type (except a map literal's key, which is an expression), and a
// literal whose type resolves to Table (through aliases, defined types,
// generic named types with their type arguments, the element type of an
// enclosing slice, array or map literal, and pointer elision) must be keyed. TestTableExactKeysOnlyGrowSeesEveryLiteralForm
// feeds the walk each form.
func TestTableExactKeysOnlyGrow(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	lines := map[string][]string{}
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
		parsed = append(parsed, file)
		lines[f] = strings.Split(string(src), "\n")
	}
	checked, familyKeysSeen := scanExactUses(parsed, func(n ast.Node, why string) {
		pos := fset.Position(n.Pos())
		t.Errorf("%s:%d: %s: %s", filepath.ToSlash(pos.Filename), pos.Line, why, strings.TrimSpace(lines[pos.Filename][pos.Line-1]))
	})
	if checked == 0 {
		t.Fatal("no use of exact found: the scan is not looking at the package")
	}
	if !familyKeysSeen {
		t.Fatal("familyKeys not found: update the allowed callees in exactUse")
	}
}

// TestTableExactKeysOnlyGrowSeesEveryLiteralForm feeds scanExactUses one
// small file per way of writing a Table literal (v1.49.2 D2-6) and checks
// that each form that sets exact to anything but an empty map, or that is
// positional, is reported, and that the allowed forms are not.
func TestTableExactKeysOnlyGrowSeesEveryLiteralForm(t *testing.T) {
	cases := []struct {
		name, src string
		reported  bool
	}{
		{"named type", `var _ = &Table{exact: m}`, true},
		{"named type, empty map", `var _ = &Table{exact: map[string]Pricing{}}`, false},
		{"elided slice element", `var _ = []Table{{exact: m}}`, true},
		{"elided array element", `var _ = [2]Table{{}, {exact: m}}`, true},
		{"elided indexed array element", `var _ = [...]Table{3: {exact: m}}`, true},
		{"elided pointer element", `var _ = []*Table{{exact: m}}`, true},
		{"elided map value", `var _ = map[string]Table{"a": {exact: m}}`, true},
		{"elided pointer map value", `var _ = map[string]*Table{"a": {exact: m}}`, true},
		{"nested elision", `var _ = [][]Table{{{exact: m}}}`, true},
		{"map of slices", `var _ = map[string][]*Table{"a": {{exact: m}}}`, true},
		{"elided, empty map", `var _ = []Table{{exact: map[string]Pricing{}}}`, false},
		{"alias", "type tableAlias = Table\nvar _ = tableAlias{exact: m}", true},
		{"alias of an alias", "type a1 = Table\ntype a2 = a1\nvar _ = &a2{exact: m}", true},
		{"defined type", "type tableCopy Table\nvar _ = tableCopy{exact: m}", true},
		{"parenthesised alias", "type tableParen = (Table)\nvar _ = tableParen{exact: m}", true},
		{"alias declared in a function", "func f() { type local = Table; _ = local{exact: m} }", true},
		{"slice of an alias", "type tableAlias = Table\nvar _ = []tableAlias{{exact: m}}", true},
		{"named slice type", "type tables []Table\nvar _ = tables{{exact: m}}", true},
		{"named map type", "type byName map[string]*Table\nvar _ = byName{\"a\": {exact: m}}", true},
		{"any struct with an exact field", `var _ = struct{ exact map[string]Pricing }{exact: m}`, true},
		{"positional", `var _ = Table{m}`, true},
		{"positional, elided", `var _ = []Table{{m}}`, true},
		{"positional, alias", "type tableAlias = Table\nvar _ = tableAlias{m}", true},
		{"positional, named slice type", "type tables []Table\nvar _ = tables{{m}}", true},
		{"positional, generic named slice of Table", "type tl[T any] []Table\nvar _ = tl[int]{{m}}", true},
		{"positional, generic slice of a type parameter", "type ts[T any] []T\nvar _ = ts[Table]{{m}}", true},
		{"positional, generic map of two type parameters", "type tm[K comparable, V any] map[K]*V\nvar _ = tm[string, Table]{\"a\": {m}}", true},
		{"positional, nested generic types", "type inner[T any] []T\ntype outer[T any] []inner[T]\nvar _ = outer[Table]{{{m}}}", true},
		{"positional, generic alias", "type ga[T any] = []T\nvar _ = ga[Table]{{m}}", true},
		{"keyed, generic slice of a type parameter", "type ts[T any] []T\nvar _ = ts[Table]{{exact: m}}", true},
		{"a generic slice of another type", "type ts[T any] []T\nvar _ = ts[int]{1, 2}", false},
		{"a map literal keyed by a variable named exact", `var _ = map[string]int{exact: 1}`, false},
		{"elided map literal keyed by a variable named exact", `var _ = []map[string]int{{exact: 1}}`, false},
		{"a positional literal of another type", `var _ = []int{1, 2}`, false},
	}
	for _, tc := range cases {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "probe.go", "package cost\n\n"+tc.src+"\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		var why []string
		scanExactUses([]*ast.File{file}, func(_ ast.Node, w string) { why = append(why, w) })
		if got := len(why) > 0; got != tc.reported {
			t.Errorf("%s: reported = %v (%v), want %v", tc.name, got, why, tc.reported)
		}
	}
}

// scanExactUses is TestTableExactKeysOnlyGrow's walk over parsed files: it
// reports every use of a field named exact, and every composite literal,
// that the rules above do not allow. It returns how many uses it checked and
// whether it found familyKeys.
func scanExactUses(files []*ast.File, report func(ast.Node, string)) (checked int, familyKeysSeen bool) {
	decls := collectTypeDecls(files)
	for _, file := range files {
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
				typ := decls.resolve(decls.literalType(stack))
				if _, isMap := typ.(*ast.MapType); isMap {
					// The keys of a map literal are expressions, not fields.
					break
				}
				isTable := decls.isTable(typ)
				for _, el := range n.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						if isTable {
							report(el, "a positional Table literal cannot be checked")
						}
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "exact" {
						checked++
						if !isEmptyPricingMap(kv.Value) {
							report(kv, "a composite literal sets exact to something other than an empty map")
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
	return checked, familyKeysSeen
}

// typeDecls maps each type name the files declare (at any scope: the walk
// is syntactic, so a name declared twice keeps every declaration) to the
// declarations it has, alias or defined type, generic or not.
type typeDecls map[string][]typeDecl

// typeDecl is one declaration of a type name: its type parameters, in
// order (none for a type that is not generic), and the type it is declared
// as.
type typeDecl struct {
	params []string
	typ    ast.Expr
}

func collectTypeDecls(files []*ast.File) typeDecls {
	d := typeDecls{}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if ts, ok := n.(*ast.TypeSpec); ok {
				var params []string
				if ts.TypeParams != nil {
					for _, field := range ts.TypeParams.List {
						for _, name := range field.Names {
							params = append(params, name.Name)
						}
					}
				}
				d[ts.Name.Name] = append(d[ts.Name.Name], typeDecl{params: params, typ: ts.Type})
			}
			return true
		})
	}
	return d
}

// resolve follows a type name through the files' declarations to the first
// declaration that is not itself a declared name (a slice, array, map,
// struct or pointer type), and returns e unchanged when it names nothing
// declared (Table itself is a struct and resolves to its struct type). An
// instantiated generic type (tl[Table], tm[string, Table]) resolves to its
// declaration with the type arguments put in place of the type parameters.
// Parentheses are dropped on the way.
func (d typeDecls) resolve(e ast.Expr) ast.Expr {
	for range 64 { // a declaration cycle cannot type-check; bound it anyway
		e = unparen(e)
		name, args := typeName(e)
		if name == "" {
			return e
		}
		next := ast.Expr(nil)
		for _, decl := range d[name] {
			r := unparen(decl.typ)
			if r == nil {
				continue
			}
			if len(decl.params) > 0 && len(decl.params) == len(args) {
				m := make(map[string]ast.Expr, len(args))
				for i, p := range decl.params {
					m[p] = args[i]
				}
				r = substTypeParams(r, m)
			}
			next = r
			if n, _ := typeName(r); n == "" {
				break
			}
		}
		if next == nil {
			return e
		}
		e = next
	}
	return e
}

// typeName returns the name e spells and its type arguments: a plain name
// (Table) has none, an instantiated generic type (tl[int], tm[K, V]) has
// its arguments. It returns "" when e is not a name.
func typeName(e ast.Expr) (string, []ast.Expr) {
	switch t := unparen(e).(type) {
	case *ast.Ident:
		return t.Name, nil
	case *ast.IndexExpr:
		if id, ok := unparen(t.X).(*ast.Ident); ok {
			return id.Name, []ast.Expr{t.Index}
		}
	case *ast.IndexListExpr:
		if id, ok := unparen(t.X).(*ast.Ident); ok {
			return id.Name, t.Indices
		}
	}
	return "", nil
}

// substTypeParams returns e with each type parameter named in m replaced by
// its argument, through the type forms an element type can take on the way
// to a literal (parentheses, pointers, slices, arrays, maps and nested
// instantiations). Other forms are returned as they are.
func substTypeParams(e ast.Expr, m map[string]ast.Expr) ast.Expr {
	switch t := e.(type) {
	case *ast.Ident:
		if r, ok := m[t.Name]; ok {
			return r
		}
	case *ast.ParenExpr:
		return &ast.ParenExpr{X: substTypeParams(t.X, m)}
	case *ast.StarExpr:
		return &ast.StarExpr{X: substTypeParams(t.X, m)}
	case *ast.ArrayType:
		return &ast.ArrayType{Len: t.Len, Elt: substTypeParams(t.Elt, m)}
	case *ast.MapType:
		return &ast.MapType{Key: substTypeParams(t.Key, m), Value: substTypeParams(t.Value, m)}
	case *ast.IndexExpr:
		return &ast.IndexExpr{X: t.X, Index: substTypeParams(t.Index, m)}
	case *ast.IndexListExpr:
		idx := make([]ast.Expr, len(t.Indices))
		for i, x := range t.Indices {
			idx[i] = substTypeParams(x, m)
		}
		return &ast.IndexListExpr{X: t.X, Indices: idx}
	}
	return e
}

// isTable reports whether the type expression e (already resolved) is
// Table: the name Table itself, or any name whose declarations lead to it.
func (d typeDecls) isTable(e ast.Expr) bool {
	if id, ok := unparen(e).(*ast.Ident); ok && id.Name == "Table" {
		return true
	}
	for _, decl := range d["Table"] {
		if e == unparen(decl.typ) {
			return true
		}
	}
	return false
}

// literalType returns the type expression of the composite literal at the
// top of stack: its own type, or for a literal with an elided type the
// element (or, as a map key, the key) type of the enclosing literal, found
// through d's declarations, with the pointer of an elided &T dropped. nil
// when it cannot be derived.
func (d typeDecls) literalType(stack []ast.Node) ast.Expr {
	lit, ok := stack[len(stack)-1].(*ast.CompositeLit)
	if !ok {
		return nil
	}
	if lit.Type != nil {
		return lit.Type
	}
	i := len(stack) - 2
	asKey := false
	if i >= 0 {
		if kv, ok := stack[i].(*ast.KeyValueExpr); ok {
			asKey = kv.Key == lit
			i--
		}
	}
	if i < 0 {
		return nil
	}
	if _, ok := stack[i].(*ast.CompositeLit); !ok {
		return nil
	}
	var elem ast.Expr
	switch t := d.resolve(d.literalType(stack[:i+1])).(type) {
	case *ast.ArrayType:
		elem = t.Elt
	case *ast.MapType:
		elem = t.Value
		if asKey {
			elem = t.Key
		}
	default:
		return nil
	}
	elem = unparen(elem)
	if star, ok := elem.(*ast.StarExpr); ok {
		elem = star.X
	}
	return elem
}

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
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
