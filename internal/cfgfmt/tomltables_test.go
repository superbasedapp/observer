package cfgfmt

import (
	"strings"
	"testing"
)

// TestTOMLTableOf: one row per way a document spells a table.
func TestTOMLTableOf(t *testing.T) {
	table := Path{"terminal", "sandbox"}
	cases := []struct {
		name, text string
		want       TOMLTableForm
	}{
		{"absent", "[observer]\nx = 1\n", TOMLTableAbsent},
		{"its own header", "[terminal.sandbox]\nenabled = true\n", TOMLTableHeader},
		{"an empty header", "[terminal.sandbox]\n", TOMLTableHeader},
		{"only a deeper header", "[terminal.sandbox.oci]\nallow_rootful = false\n", TOMLTableImplicit},
		{"a header and a deeper one", "[terminal.sandbox.oci]\na = 1\n[terminal.sandbox]\nb = 2\n", TOMLTableHeader},
		{"a dotted root key", "terminal.sandbox.enabled = true\n", TOMLTableDotted},
		{"dotted keys under [terminal]", "[terminal]\nsandbox.enabled = true\n", TOMLTableDotted},
		{"a key under the header is not dotted", "[terminal.sandbox]\noci.allow_rootful = true\n", TOMLTableHeader},
		{"an inline table", "[terminal]\nsandbox = { enabled = false }\n", TOMLTableInline},
		{"inside an inline table", "terminal = { sandbox = { enabled = false } }\n", TOMLTableInline},
		{"an array of tables", "[[terminal.sandbox]]\nx = 1\n", TOMLTableArray},
		{"inside an array of tables", "[[terminal]]\n[terminal.sandbox]\nx = 1\n", TOMLTableArray},
		{"inside an array element by a dotted key", "[[terminal]]\nsandbox.x = 1\n", TOMLTableArray},
		{"a nested array of tables", "[[terminal.sandbox]]\n[[terminal.sandbox.pins]]\nx = 1\n", TOMLTableArray},
		// The parent of an array of tables is not one.
		{"parent of an array of tables", "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"x\"\n", TOMLTableImplicit},
		{"parent of an array under a deeper header", "[terminal.sandbox.oci]\na = 1\n[[terminal.sandbox.oci.install_script_pins]]\ntool = \"x\"\n", TOMLTableImplicit},
		{"its own header above an array of tables", "[terminal.sandbox]\nenabled = true\n[[terminal.sandbox.oci.install_script_pins]]\ntool = \"x\"\n", TOMLTableHeader},
		{"its own header below an array of tables", "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"x\"\n[terminal.sandbox.oci.install_script_pins.sub]\ny = 1\n[terminal.sandbox]\nenabled = true\n", TOMLTableHeader},
		{"an unrelated array of tables", "[[terminal.ssh.profiles]]\nname = \"a\"\n", TOMLTableAbsent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TOMLTableOf([]byte(tc.text), table)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// TestTOMLDefinedTwice: a [header] for a table dotted keys define is the
// redefinition the decoder reads and TOML 1.0 forbids.
func TestTOMLDefinedTwice(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"a header after a dotted root key", "terminal.sandbox.enabled = true\n[terminal.sandbox]\nbackends = []\n", "terminal.sandbox"},
		{"a header after a dotted key under its parent", "[terminal]\nsandbox.enabled = true\n[terminal.sandbox]\nx = 1\n", "terminal.sandbox"},
		{"a dotted key into a header's table", "[a.b]\nx = 1\n[a]\nb.y = 2\n", "a.b"},
		{"a parent header after a dotted root key", "a.b = 1\n[a]\nc = 2\n", "a"},
		{"a sub-table of a dotted table", "a.b = 1\n[a.c]\nd = 2\n", ""},
		{"a deeper header first", "[terminal.sandbox.oci]\nx = 1\n[terminal.sandbox]\ny = 2\n", ""},
		{"plain headers", "[a]\nx = 1\n[a.b]\ny = 2\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := TOMLDefinedTwice([]byte(tc.text))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range ps {
				got = append(got, p.String())
			}
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("got %v, want %q", got, tc.want)
			}
		})
	}
}

// TestStrictTablesWritesADottedKey: with StrictTables a key for a table
// dotted keys define is written dotted, not under a second [header]; the
// default keeps the engine's first spelling.
func TestStrictTablesWritesADottedKey(t *testing.T) {
	const text = "terminal.sandbox.enabled = true\n"
	set := func(opts Options) string {
		d, err := ParseWith(FormatTOML, []byte(text), opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Set(Path{"terminal", "sandbox", "default_on"}, true); err != nil {
			t.Fatal(err)
		}
		return string(d.Bytes())
	}
	if got, want := set(Options{StrictTables: true}), text+"terminal.sandbox.default_on = true\n"; got != want {
		t.Fatalf("strict: got %q, want %q", got, want)
	}
	if got := set(Options{}); !strings.Contains(got, "[terminal.sandbox]") {
		t.Fatalf("default changed: %q", got)
	}
}

// TestKeepCommentsAboveDeletedKeys: the option keeps the comment lines
// directly above a deleted key; the default drops them with it.
func TestKeepCommentsAboveDeletedKeys(t *testing.T) {
	const text = "[a]\nx = 1\n# about y\ny = 2\n"
	del := func(opts Options) string {
		d, err := ParseWith(FormatTOML, []byte(text), opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Delete(Path{"a", "y"}); err != nil {
			t.Fatal(err)
		}
		return string(d.Bytes())
	}
	if got := del(Options{KeepCommentsAboveDeletedKeys: true}); got != "[a]\nx = 1\n# about y\n" {
		t.Fatalf("keep: %q", got)
	}
	if got := del(Options{}); got != "[a]\nx = 1\n" {
		t.Fatalf("default: %q", got)
	}
}

// TestTOMLDropEmptyHeader: a [header] whose section holds only blank lines
// goes, sub-tables stay, and anything else in the section keeps it.
func TestTOMLDropEmptyHeader(t *testing.T) {
	table := Path{"terminal", "sandbox"}
	cases := []struct {
		name, text, want string
		dropped          bool
	}{
		{"at the end, after a sub-table", "[terminal.sandbox.oci]\nallow_rootful = false\n\n[terminal.sandbox]\n", "[terminal.sandbox.oci]\nallow_rootful = false\n", true},
		{"before a sub-table", "[observer]\nx = 1\n\n[terminal.sandbox]\n\n[terminal.sandbox.oci]\na = 1\n", "[observer]\nx = 1\n\n[terminal.sandbox.oci]\na = 1\n", true},
		{"alone", "[observer]\nx = 1\n\n[terminal.sandbox]\n", "[observer]\nx = 1\n", true},
		{"CRLF, no final newline", "[observer]\r\nx = 1\r\n\r\n[terminal.sandbox]", "[observer]\r\nx = 1", true},
		{"a key under it", "[terminal.sandbox]\nenabled = true\n", "", false},
		{"a comment under it", "[terminal.sandbox]\n# mine\n", "", false},
		{"no header of its own", "[terminal.sandbox.oci]\na = 1\n", "", false},
		{"dotted", "terminal.sandbox.enabled = true\n", "", false},
		{"before an array of tables", "[observer]\nx = 1\n\n[terminal.sandbox]\n\n[[terminal.sandbox.oci.install_script_pins]]\ntool = \"t\"\n", "[observer]\nx = 1\n\n[[terminal.sandbox.oci.install_script_pins]]\ntool = \"t\"\n", true},
		{"after an array of tables", "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"t\"\n\n[terminal.sandbox]\n", "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"t\"\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, dropped, err := TOMLDropEmptyHeader([]byte(tc.text), table)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.want
			if !tc.dropped {
				want = tc.text
			}
			if dropped != tc.dropped || string(got) != want {
				t.Fatalf("dropped %v, got %q; want %v, %q", dropped, got, tc.dropped, want)
			}
		})
	}
}

// TestTOMLHeaderLine: the text of a table's own [header] line, "" when it
// has none of its own.
func TestTOMLHeaderLine(t *testing.T) {
	table := Path{"terminal", "sandbox"}
	cases := []struct{ name, text, want string }{
		{"its own header", "[terminal.sandbox]\nenabled = true\n", "[terminal.sandbox]"},
		{"a comment on the header line", "[observer]\n[terminal.sandbox] # I keep this\r\nx = 1\r\n", "[terminal.sandbox] # I keep this"},
		{"spaced", "[ terminal . sandbox ]\n", "[ terminal . sandbox ]"},
		{"only a deeper header", "[terminal.sandbox.oci]\nx = 1\n", ""},
		{"dotted keys", "terminal.sandbox.enabled = true\n", ""},
		{"inside an array of tables", "[[terminal]]\n[terminal.sandbox]\nx = 1\n", ""},
		{"above an array of tables", "[terminal.sandbox]\n[[terminal.sandbox.oci.install_script_pins]]\ntool = \"x\"\n", "[terminal.sandbox]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TOMLHeaderLine([]byte(tc.text), table)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
