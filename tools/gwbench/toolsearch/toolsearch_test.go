package toolsearch

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the committed fixture, token total, trace and offline golden")

// writeOrCompare rewrites a testdata file under -update, else compares.
func writeOrCompare(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (go test ./tools/gwbench/toolsearch -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("testdata/%s differs from what the code produces (rerun with -update if intended; the gateway's cross-check tests read it)", name)
	}
}

// TestToolSearchGeneratorDeterministic: the committed fixture is exactly what
// the seeded generator writes, every time; it is synthetic (unique
// <domain>_<verb>_<noun> names, no URL, no character JSON escapes).
func TestToolSearchGeneratorDeterministic(t *testing.T) {
	a, err := Generate(GeneratorSeed, GeneratorTools)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Generate(GeneratorSeed, GeneratorTools)
	if !bytes.Equal(a, b) {
		t.Fatal("two runs with one seed differ")
	}
	writeOrCompare(t, FixtureName, a)
	if !bytes.Equal(Catalog508(), a) && !*update {
		t.Fatal("the embedded fixture is stale")
	}
	if c, _ := Generate(GeneratorSeed+1, GeneratorTools); bytes.Equal(a, c) {
		t.Fatal("a different seed gave the same catalogue")
	}
	ds, err := ParseDescriptors(a)
	if err != nil || len(ds) != GeneratorTools {
		t.Fatalf("%d descriptors, %v", len(ds), err)
	}
	seen := map[string]bool{}
	for _, d := range ds {
		if seen[d.Name] {
			t.Fatalf("duplicate name %s", d.Name)
		}
		seen[d.Name] = true
		if parts := strings.Split(d.Name, "_"); len(parts) != 3 {
			t.Fatalf("name %q is not <domain>_<verb>_<noun>", d.Name)
		}
		if d.Description == "" || len(d.InputSchema) == 0 {
			t.Fatalf("%s lacks a description or schema", d.Name)
		}
	}
	low := strings.ToLower(string(a))
	for _, banned := range []string{"http:", "https:", "www.", ".com", ".io", "<", ">", "&"} {
		if strings.Contains(low, banned) {
			t.Fatalf("the fixture holds %q", banned)
		}
	}
}

// TestToolSearchSizeSpread: the fixture has a realistic size spread (short
// to long descriptions, 0 to 20 properties, nested objects, enums).
func TestToolSearchSizeSpread(t *testing.T) {
	ds, err := ParseDescriptors(Catalog508())
	if err != nil {
		t.Fatal(err)
	}
	minT, maxT := int64(1<<62), int64(0)
	minP, maxP, nested, enums := 100, 0, 0, 0
	for _, d := range ds {
		n, _ := DescriptorTokens(d)
		minT, maxT = min(minT, n), max(maxT, n)
		p := len(propertyKeys(d.InputSchema))
		minP, maxP = min(minP, p), max(maxP, p)
		s := string(d.InputSchema)
		if strings.Contains(s, `"properties":{"`) && strings.Count(s, `"properties"`) > 1 {
			nested++
		}
		if strings.Contains(s, `"enum"`) {
			enums++
		}
	}
	if minT > 60 || maxT < 1500 || minP != 0 || maxP < 18 || nested < 50 || enums < 100 {
		t.Fatalf("spread: tokens %d..%d, properties %d..%d, nested %d, enums %d", minT, maxT, minP, maxP, nested, enums)
	}
}

// TestToolSearchCatalogTokensGolden: the 508-tool total, written by this
// code to catalog508.tokens (the gateway's cost.CatalogFromToolsJSON must
// give the same number: TestToolSearchFixtureTokensMatchCost).
func TestToolSearchCatalogTokensGolden(t *testing.T) {
	total, err := CatalogTokensJSON(Catalog508())
	if err != nil {
		t.Fatal(err)
	}
	writeOrCompare(t, "catalog508.tokens", []byte(strconv.FormatInt(total, 10)+"\n"))
	for _, tc := range []struct {
		name string
		in   string
		want int64
	}{
		{"empty", "", 0},
		{"one", `[{"name":"a"}]`, 3}, // {"name":"a"} = 12 bytes
		{"description_and_compacted_schema", `[{"name":"a","description":"bc","title":"ignored","inputSchema":{ "type" : "object" }}]`, 16}, // 63 bytes
		{"nameless_skipped", `[{"description":"x"}]`, 0},
		{"repeated_name_once", `[{"name":"a"},{"name":"a","description":"longer one"}]`, 10}, // the last, 39 bytes
		{"null_schema_counted_as_given", `[{"name":"a","inputSchema":null}]`, 8},             // {"name":"a","inputSchema":null} = 31 bytes
	} {
		got, err := CatalogTokensJSON([]byte(tc.in))
		if err != nil || got != tc.want {
			t.Errorf("%s: %d %v, want %d", tc.name, got, err, tc.want)
		}
	}
}

// TestToolSearchOfflineGolden: the offline result and the trace at 10, 100,
// 500 and 508 tools (the gateway's TestToolSearchTraceMatchesGwbench reads
// trace.json).
func TestToolSearchOfflineGolden(t *testing.T) {
	res, tr, err := Offline(Catalog508(), FixtureName, DefaultSizes)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := MarshalIndent(res)
	tb, _ := MarshalIndent(tr)
	writeOrCompare(t, "offline.golden.json", rb)
	writeOrCompare(t, "trace.json", tb)

	if len(res.Sizes) != 4 {
		t.Fatalf("sizes %+v", res.Sizes)
	}
	for i, want := range DefaultSizes {
		s := res.Sizes[i]
		if s.Tools != want || s.Tasks != TasksPerSize {
			t.Fatalf("row %d: %+v", i, s)
		}
		if s.SearchTokensPerTurn != res.Virtual.SearchTools+res.Virtual.CallTool+s.SearchAnswerTokens ||
			s.CodeTokensPerTurn != res.Virtual.SearchTools+res.Virtual.ExecuteCode+s.SearchAnswerTokens {
			t.Fatalf("row %d: per-turn sums %+v", i, s)
		}
		if i > 0 && (s.FullTokensPerTurn <= res.Sizes[i-1].FullTokensPerTurn || s.SearchReductionPct < res.Sizes[i-1].SearchReductionPct-1) {
			t.Fatalf("row %d does not grow with the catalogue: %+v", i, s)
		}
	}
	last := res.Sizes[3]
	if last.FullTokensPerTurn != mustTotal(t) {
		t.Fatalf("508 full %d != the catalogue total", last.FullTokensPerTurn)
	}
	if res.Label != "first to publish on our own suite (not a beat)" || strings.Contains(strings.ToLower(string(rb)), "better than") {
		t.Fatalf("label %q", res.Label)
	}
	if !strings.Contains(res.Success, "D-22") {
		t.Fatalf("success note %q", res.Success)
	}
	// A size past the fixture is skipped; no size at all is an error.
	if r, _, err := Offline(Catalog508(), FixtureName, []int{10, 9999}); err != nil || len(r.Sizes) != 1 {
		t.Fatalf("oversize: %v %+v", err, r.Sizes)
	}
	if _, _, err := Offline(Catalog508(), FixtureName, []int{9999}); err == nil {
		t.Fatal("no fitting size must fail")
	}
}

func mustTotal(t *testing.T) int64 {
	t.Helper()
	n, err := CatalogTokensJSON(Catalog508())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestToolSearchVirtualDescriptors: the committed copy of the gateway's
// virtual descriptors parses into the three tools; the gateway's
// TestDescriptorsMatchGwbench compares its bytes to the gateway's own.
func TestToolSearchVirtualDescriptors(t *testing.T) {
	vd, err := VirtualDescriptors()
	if err != nil {
		t.Fatal(err)
	}
	if len(vd) != 3 {
		t.Fatalf("%d virtual descriptors", len(vd))
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(virtualToolsJSON, &elems); err != nil || len(elems) != 3 {
		t.Fatalf("virtual_tools.json: %d %v", len(elems), err)
	}
	for _, mode := range []string{ModeSearch, ModeCode} {
		for _, n := range modeVirtual[mode] {
			if tok, _ := DescriptorTokens(vd[n]); tok <= 0 || tok > 400 {
				t.Fatalf("%s: %d tokens", n, tok)
			}
		}
	}
}

// TestToolSearchSearchRules: the reimplemented index answers the gateway
// test's ranking rows the same way (the full cross-check is the gateway's
// TestToolSearchTraceMatchesGwbench).
func TestToolSearchSearchRules(t *testing.T) {
	ix := NewIndex([]Descriptor{
		{Name: "billing_create_invoice", Description: "Create a new invoice for a customer.", InputSchema: json.RawMessage(`{"type":"object","properties":{"customer_id":{"type":"string"},"amount":{"type":"number"}}}`)},
		{Name: "billing_list_invoices", Description: "List invoices."},
		{Name: "crm_createContact", Title: "Create contact", Description: "Adds a contact."},
		{Name: "files.read", Description: "Read a file from the workspace; invoice attachments included."},
		{Name: "invoicer"},
		{Name: "getHTTPServerStatus", Description: "Health of the web listener."},
	})
	vis := map[string]bool{}
	for _, e := range ix.entries {
		vis[e.d.Name] = true
	}
	names := func(hs []Hit) []string {
		out := []string{}
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return out
	}
	for q, want := range map[string][]string{
		"invoice":        {"billing_create_invoice", "billing_list_invoices", "invoicer", "files.read"},
		"Create Contact": {"crm_createContact", "billing_create_invoice"},
		"customer":       {"billing_create_invoice"},
		"ate":            {"billing_create_invoice", "crm_createContact"},
		"server":         {"getHTTPServerStatus"},
		"zebra":          {},
	} {
		if got := names(ix.Search(q, 0, vis)); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
	if got := names(ix.Search("invoice", 0, map[string]bool{"invoicer": true})); !reflect.DeepEqual(got, []string{"invoicer"}) {
		t.Errorf("visible only: %v", got)
	}
	big := NewIndex([]Descriptor{{Name: "big", Description: strings.Repeat("é word ", 3000)}})
	h := big.Search("", 0, map[string]bool{"big": true})[0]
	if b, _ := json.Marshal(h); len(b) > MaxResultBytes || !h.Truncated {
		t.Errorf("byte cap: %d bytes, truncated %v", len(b), h.Truncated)
	}
	if string(ResultJSON(nil, "")) != `{"tools":[]}` {
		t.Error("empty answer")
	}
}
