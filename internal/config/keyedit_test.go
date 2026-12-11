package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cfgfmt"
)

// keyEditPaths are the keys and tables Use SandHold changes, the caller this
// was built for.
var (
	keyEditKeys = [][]string{
		{"terminal", "sandbox", "enabled"},
		{"terminal", "sandbox", "backends"},
		{"terminal", "sandbox", "default_on"},
		{"components", "add"},
	}
	keyEditTables = [][]string{{"terminal"}, {"terminal", "sandbox"}, {"components"}}
)

// keyEditUndo is the plan that puts each key back as st (what
// ReadFileState read before the change) holds it.
func keyEditUndo(st FileState) KeyEditPlan {
	var (
		edits []KeyEdit
		drop  [][]string
	)
	for i, k := range keyEditKeys {
		b := st.Keys[i]
		edits = append(edits, KeyEdit{Path: k, Present: b.Present, Value: b.Value, Raw: b.Raw})
	}
	for i := len(keyEditTables) - 1; i >= 0; i-- {
		if !st.Headers[i] {
			drop = append(drop, keyEditTables[i])
		}
	}
	return KeyEditPlan{Edits: edits, DropHeaders: drop, RemoveIfEmpty: !st.Exists, NoFinalNewline: st.NoFinalNewline}
}

// TestKeyEditsRoundTrip: setting the keys and then putting each back gives
// the same bytes, for files that spell the keys their own way.
func TestKeyEditsRoundTrip(t *testing.T) {
	cases := []struct{ name, text string }{
		{"no file", ""},
		{"only a backends list, no spaces", "[terminal.sandbox]\nbackends = [\"bwrap\",\"oci\"]\n"},
		{"the legacy backend key", "[terminal.sandbox]\nbackend = \"bwrap\"\n"},
		{"single quotes and a comment", "# mine\n[observer]\nlog_level = \"warn\"\n\n[terminal.sandbox]\n# my order\nbackends = ['bwrap', 'oci'] # keep\nenabled = false\n"},
		{"a multi-line list", "[terminal.sandbox]\nbackends = [\n  \"bwrap\",\n  \"oci\",\n]\n"},
		{"an unsorted add list, no final newline", "[components]\nadd = [\"terminals.sandbox.oci\", \"apps.sandbox\"]"},
		{"an explicit [terminal] table", "[terminal]\nenabled = true\n\n[observer]\nlog_level = \"info\"\n"},
		{"CRLF line endings", "[terminal.sandbox]\r\nbackends = [\"bwrap\"]\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exists := tc.name != "no file"
			st, err := FileStateOf([]byte(tc.text), exists, keyEditKeys, keyEditTables)
			if err != nil {
				t.Fatal(err)
			}
			fwd := []KeyEdit{
				{Path: keyEditKeys[3], Present: true, Value: []any{"apps.sandbox", "terminals.sandbox.oci", "terminals.sandbox.sandhold"}},
				{Path: keyEditKeys[0], Present: true, Value: true},
				{Path: keyEditKeys[1], Present: true, Value: []any{"sandhold", "bwrap", "oci"}},
				{Path: keyEditKeys[2], Present: true, Value: true},
			}
			mid, _, err := RenderKeyEdits([]byte(tc.text), exists, KeyEditPlan{Edits: fwd})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(mid), "sandhold") {
				t.Fatalf("the change did not land:\n%s", mid)
			}
			back, remove, err := RenderKeyEdits(mid, true, keyEditUndo(st))
			if err != nil {
				t.Fatal(err)
			}
			if !exists {
				if !remove || strings.TrimSpace(string(back)) != "" {
					t.Fatalf("a created file is not removed: remove %v\n%q", remove, back)
				}
				return
			}
			if remove || string(back) != tc.text {
				t.Fatalf("not byte for byte (remove %v):\nwant %q\ngot  %q\nmid:\n%s", remove, tc.text, back, mid)
			}
		})
	}
}

// TestKeyEditsKeepOtherEdits: a key edited elsewhere in between is kept;
// only the named keys go back.
func TestKeyEditsKeepOtherEdits(t *testing.T) {
	orig := "[observer]\nlog_level = \"warn\"\n\n[terminal.sandbox]\nbackends = [\"bwrap\",\"oci\"]\n"
	st, err := FileStateOf([]byte(orig), true, keyEditKeys, keyEditTables)
	if err != nil {
		t.Fatal(err)
	}
	mid, _, err := RenderKeyEdits([]byte(orig), true, KeyEditPlan{Edits: []KeyEdit{
		{Path: keyEditKeys[0], Present: true, Value: true},
		{Path: keyEditKeys[1], Present: true, Value: []any{"sandhold", "bwrap", "oci"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(mid), `log_level = "warn"`, `log_level = "debug"`, 1)
	back, _, err := RenderKeyEdits([]byte(edited), true, keyEditUndo(st))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(orig, `log_level = "warn"`, `log_level = "debug"`, 1)
	if string(back) != want {
		t.Fatalf("want %q\ngot  %q", want, back)
	}
}

// TestWriteKeyEditsRemovesACreatedFile: a file the edits leave empty is
// removed (its bytes kept in .bak), and an edit that changes nothing writes
// nothing.
func TestWriteKeyEditsRemovesACreatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[terminal.sandbox]\nenabled = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := WriteKeyEdits(path, KeyEditPlan{Edits: []KeyEdit{{Path: keyEditKeys[0]}}, DropHeaders: [][]string{{"terminal", "sandbox"}, {"terminal"}}, RemoveIfEmpty: true})
	if err != nil || !res.Removed {
		t.Fatalf("remove: %+v %v", res, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file still there: %v", err)
	}
	if b, _ := os.ReadFile(path + ".bak"); !strings.Contains(string(b), "enabled = true") {
		t.Fatalf(".bak = %q", b)
	}
	// Absent and asked absent: nothing to do.
	if res, err := WriteKeyEdits(path, KeyEditPlan{Edits: []KeyEdit{{Path: keyEditKeys[0]}}, RemoveIfEmpty: true}); err != nil || res.Wrote || res.Removed {
		t.Fatalf("no file: %+v %v", res, err)
	}
	const keep = "[terminal.sandbox]\nenabled = false\n"
	if err := os.WriteFile(path, []byte(keep), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := WriteKeyEdits(path, KeyEditPlan{Edits: []KeyEdit{{Path: keyEditKeys[0], Present: true, Value: false}}}); err != nil || res.Wrote {
		t.Fatalf("no-op: %+v %v", res, err)
	}
}

// TestRenderKeyEditsKeepsAWrongRaw: raw text that does not decode to the
// value is not used; the engine's own spelling is.
func TestRenderKeyEditsKeepsAWrongRaw(t *testing.T) {
	orig := "[terminal.sandbox]\nenabled = true\n"
	out, _, err := RenderKeyEdits([]byte(orig), true, KeyEditPlan{Edits: []KeyEdit{{Path: keyEditKeys[0], Present: true, Value: false, Raw: "enabled = true\n"}}})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "[terminal.sandbox]\nenabled = false\n" {
		t.Fatalf("got %q", out)
	}
}

// TestKeyEditsHeadersAndDottedTables (round 3, A): a [header] the change
// adds goes again on the undo even when a sub-table stays under it, and a
// table dotted keys define gets dotted keys, never a second [header].
func TestKeyEditsHeadersAndDottedTables(t *testing.T) {
	cases := []struct{ name, text string }{
		{"only a sub-table of terminal.sandbox", "[terminal.sandbox.oci]\nallow_rootful = false\n"},
		{"a dotted top-level key", "terminal.sandbox.enabled = true\n"},
		{"dotted keys under [terminal]", "[terminal]\nsandbox.enabled = false\n\n[observer]\nlog_level = \"info\"\n"},
		{"a sub-table before and after", "[terminal.sandbox.oci]\nallow_rootful = false\n\n[observer]\nlog_level = \"info\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := FileStateOf([]byte(tc.text), true, keyEditKeys, keyEditTables)
			if err != nil {
				t.Fatal(err)
			}
			mid, _, err := RenderKeyEdits([]byte(tc.text), true, KeyEditPlan{Edits: []KeyEdit{
				{Path: keyEditKeys[0], Present: true, Value: true},
				{Path: keyEditKeys[1], Present: true, Value: []any{"sandhold", "bwrap"}},
				{Path: keyEditKeys[2], Present: true, Value: true},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if twice, err := cfgfmt.TOMLDefinedTwice(mid); err != nil || len(twice) > 0 {
				t.Fatalf("the change defines %v twice (%v):\n%s", twice, err, mid)
			}
			back, _, err := RenderKeyEdits(mid, true, keyEditUndo(st))
			if err != nil {
				t.Fatal(err)
			}
			if string(back) != tc.text {
				t.Fatalf("not byte for byte:\nwant %q\ngot  %q\nmid:\n%s", tc.text, back, mid)
			}
		})
	}
}

// TestKeyEditsKeepACommentAboveADeletedKey (round 3, E): deleting a key the
// change added keeps the comment lines the person wrote above it since, and
// with them the [header] the change added.
func TestKeyEditsKeepACommentAboveADeletedKey(t *testing.T) {
	const orig = "[observer]\nlog_level = \"warn\"\n"
	st, err := FileStateOf([]byte(orig), true, keyEditKeys, keyEditTables)
	if err != nil {
		t.Fatal(err)
	}
	mid, _, err := RenderKeyEdits([]byte(orig), true, KeyEditPlan{Edits: []KeyEdit{
		{Path: keyEditKeys[0], Present: true, Value: true},
		{Path: keyEditKeys[2], Present: true, Value: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(mid), "default_on = true", "# I want this on\ndefault_on = true", 1)
	back, _, err := RenderKeyEdits([]byte(edited), true, keyEditUndo(st))
	if err != nil {
		t.Fatal(err)
	}
	if want := orig + "\n[terminal.sandbox]\n# I want this on\n"; string(back) != want {
		t.Fatalf("want %q\ngot  %q", want, back)
	}
}

// TestRenderKeyEditsRefusesAnInlineTable (round 3, B and C): a key inside
// an inline table cannot be edited in place; the error names it and
// nothing is rendered.
func TestRenderKeyEditsRefusesAnInlineTable(t *testing.T) {
	cases := []struct {
		name, text, within string
		edit               KeyEdit
	}{
		{"an inline sandbox table", "[terminal]\nsandbox = { enabled = false }\n", "terminal.sandbox", KeyEdit{Path: keyEditKeys[0], Present: true, Value: true}},
		{"an inline components table", "components = { add = [\"terminals.sandbox\"] }\n# keep me\n[observer]\nlog_level = \"warn\" # warn\n", "components", KeyEdit{Path: keyEditKeys[3], Present: true, Value: []any{"terminals.sandbox", "terminals.sandbox.sandhold"}}},
		{"an inline terminal table", "terminal = { sandbox = { enabled = false } }\n", "terminal", KeyEdit{Path: keyEditKeys[2], Present: true, Value: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := RenderKeyEdits([]byte(tc.text), true, KeyEditPlan{Edits: []KeyEdit{tc.edit}})
			var ke *KeyEditError
			if !errors.As(err, &ke) || !errors.Is(err, cfgfmt.ErrNeedsReserialize) || out != nil {
				t.Fatalf("want a KeyEditError: %v (%q)", err, out)
			}
			if strings.Join(ke.Path, ".") != strings.Join(tc.edit.Path, ".") || strings.Join(ke.Within, ".") != tc.within || ke.Form != KeyEditWithinInline {
				t.Fatalf("names %v within %v (%s)", ke.Path, ke.Within, ke.Form)
			}
		})
	}
}

// TestNewlyDefinedTwice (round 3, A): the proof refuses a file that defines
// a table twice where the current file did not, and does not refuse a file
// for what it already did.
func TestNewlyDefinedTwice(t *testing.T) {
	cases := []struct{ name, prev, next, want string }{
		{"a header after a dotted key", "terminal.sandbox.enabled = true\n", "terminal.sandbox.enabled = true\n[terminal.sandbox]\nbackends = []\n", "terminal.sandbox"},
		{"a dotted key into a header's table", "[a.b]\nx = 1\n", "[a.b]\nx = 1\n[a]\nb.y = 2\n", "a.b"},
		{"already twice", "a.b = 1\n[a]\nc = 2\n", "a.b = 1\n[a]\nc = 3\n", ""},
		{"a dotted key", "", "terminal.sandbox.enabled = true\nterminal.sandbox.backends = []\n", ""},
		{"a sub-table header under a dotted table", "a.b = 1\n", "a.b = 1\n[a.c]\nd = 2\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := newlyDefinedTwice([]byte(tc.prev), []byte(tc.next)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestWriteRenderedKeyEditsRefusesAChangedFile: a rendered edit is written
// only while the file still holds what it was rendered from.
func TestWriteRenderedKeyEditsRefusesAChangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	const orig = "[terminal.sandbox]\nenabled = false\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	text, remove, err := RenderKeyEdits([]byte(orig), true, KeyEditPlan{Edits: []KeyEdit{{Path: keyEditKeys[0], Present: true, Value: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(orig+"# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteRenderedKeyEdits(path, []byte(orig), true, text, remove); !errors.Is(err, ErrKeyEditFileChanged) {
		t.Fatalf("want ErrKeyEditFileChanged, got %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != orig+"# edited\n" {
		t.Fatalf("written: %q", b)
	}
	if _, err := WriteRenderedKeyEdits(path, nil, false, text, remove); !errors.Is(err, ErrKeyEditFileChanged) {
		t.Fatalf("absent-then-present: %v", err)
	}
}

// TestFileStateHeaderLines: a table's own [header] line is read from the
// text, so an array of tables below it does not hide it (round 4), and
// its text is kept for the undo to compare.
func TestFileStateHeaderLines(t *testing.T) {
	pins := "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"claude-code\"\nversion = \"1.0.0\"\nsha256 = \"" + strings.Repeat("a", 64) + "\"\n"
	tables := [][]string{{"terminal", "sandbox"}}
	cases := []struct{ name, text, line string }{
		{"only an array of tables below", pins, ""},
		{"its header after an array of tables", pins + "\n[terminal.sandbox]\nenabled = true\n", "[terminal.sandbox]"},
		{"its header before an array of tables", "[terminal.sandbox] # mine\nenabled = true\n\n" + pins, "[terminal.sandbox] # mine"},
		{"dotted keys", "terminal.sandbox.enabled = true\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := FileStateOf([]byte(tc.text), true, nil, tables)
			if err != nil {
				t.Fatal(err)
			}
			if st.Headers[0] != (tc.line != "") || st.HeaderLines[0] != tc.line {
				t.Fatalf("header %v %q, want %q", st.Headers[0], st.HeaderLines[0], tc.line)
			}
		})
	}
}
