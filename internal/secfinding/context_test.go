package secfinding

import (
	"strings"
	"testing"
)

func ctxLines(s string) []string { return strings.Split(s, "\n") }

const ctxFile = `def route_notes(h):
    q = validate_query(h.query("q"))
    sql = f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'"
    h.json(200, db_all(sql))


def route_other(h):
    return 1
`

// TestContextKey: the key follows the code around the flagged line, not its
// number, and says nothing (empty) when the code around it is too thin to tell
// one place from another.
func TestContextKey(t *testing.T) {
	base := ContextKey(ctxLines(ctxFile), 3, 3)
	if base == "" || len(base) != 32 {
		t.Fatalf("base key %q", base)
	}
	t.Run("code inserted above keeps the key", func(t *testing.T) {
		moved := "import os\n\n\ndef helper():\n    return 1\n\n\n" + ctxFile
		if got := ContextKey(ctxLines(moved), 3+7, 3+7); got != base {
			t.Fatalf("moved key %q != %q", got, base)
		}
	})
	t.Run("reindenting and blank lines keep the key", func(t *testing.T) {
		spaced := strings.ReplaceAll(strings.Replace(ctxFile, "    sql =", "\n\tsql =", 1), "    ", "\t")
		lines := ctxLines(spaced)
		var at int
		for i, l := range lines {
			if strings.Contains(l, "sql =") {
				at = i + 1
			}
		}
		if got := ContextKey(lines, at, at); got != base {
			t.Fatalf("reindented key %q != %q", got, base)
		}
	})
	t.Run("a changed flagged line changes the key", func(t *testing.T) {
		fixed := strings.Replace(ctxFile, "LIKE '%{q}%'\"", "LIKE ?\"", 1)
		if got := ContextKey(ctxLines(fixed), 3, 3); got == base {
			t.Fatal("the fixed line has the flawed line's key")
		}
	})
	t.Run("a different place has a different key", func(t *testing.T) {
		if got := ContextKey(ctxLines(ctxFile), 4, 4); got == base {
			t.Fatal("two places share a key")
		}
	})
	t.Run("too little text has no key", func(t *testing.T) {
		for name, lines := range map[string][]string{
			"bare brace":  {"x := 1", "y := 2", "}", "z := 3", "w := 4"},
			"short file":  {"a", "b"},
			"empty":       nil,
			"short flag":  {"if err != nil {", "return err", "}", "next := 1"},
			"all blank":   {"", "", "", "", ""},
			"thin window": {"", "", "aaaaaaaaaaaaaaaa", "", ""},
		} {
			if got := ContextKey(lines, 3, 3); got != "" {
				t.Errorf("%s: key %q, want none", name, got)
			}
		}
		if got := ContextKey(ctxLines(ctxFile), 0, 0); got != "" {
			t.Errorf("line 0: %q", got)
		}
		if got := ContextKey(ctxLines(ctxFile), 99, 99); got != "" {
			t.Errorf("a line past the end: %q", got)
		}
	})
	t.Run("a long span keys on its first lines", func(t *testing.T) {
		var b []string
		for i := 0; i < 40; i++ {
			b = append(b, "statement number "+strings.Repeat("x", i%7+3))
		}
		short := ContextKey(b, 5, 5+ContextMaxSpan-1)
		long := ContextKey(b, 5, 30)
		if short == "" || short != long {
			t.Fatalf("span cap: %q vs %q", short, long)
		}
	})
}
