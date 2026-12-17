package settingsnap

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/configschema"
)

// TestEveryKeyIsPlainBoolOrEnum is the gate for the allow-list (headless plan
// O2, ruling L-490): every row must name a leaf of the settings inventory
// that is plain tier, not secret, not deprecated, and whose kind is a bool or
// a string with a closed enum. The row's kind, enum and section must match
// the inventory exactly, so the table cannot drift from what the node reads.
// A key that fails here must leave the list; it never ships.
func TestEveryKeyIsPlainBoolOrEnum(t *testing.T) {
	t.Parallel()
	if len(Keys) == 0 {
		t.Fatal("the allow-list is empty")
	}
	for _, k := range Keys {
		leaf, ok := configschema.Lookup(k.Path)
		if !ok {
			t.Errorf("%s: not a key of the settings inventory", k.Path)
			continue
		}
		if leaf.Tier != configschema.TierPlain {
			t.Errorf("%s: tier %q, only plain keys may be reported", k.Path, leaf.Tier)
		}
		if leaf.Secret {
			t.Errorf("%s: a secret leaf may never be reported", k.Path)
		}
		if leaf.Deprecated != "" {
			t.Errorf("%s: deprecated (%s)", k.Path, leaf.Deprecated)
		}
		if k.Section != leaf.Section {
			t.Errorf("%s: section %q, inventory says %q", k.Path, k.Section, leaf.Section)
		}
		switch k.Kind {
		case KindBool:
			if leaf.Kind != configschema.KindBool {
				t.Errorf("%s: row says bool, inventory kind is %s", k.Path, leaf.Kind)
			}
			if len(k.Enum) != 0 {
				t.Errorf("%s: a bool row carries an enum", k.Path)
			}
		case KindEnum:
			if leaf.Kind != configschema.KindString || len(leaf.Enum) == 0 {
				t.Errorf("%s: row says enum, inventory kind is %s with %d enum values", k.Path, leaf.Kind, len(leaf.Enum))
			}
			if !reflect.DeepEqual(k.Enum, leaf.Enum) {
				t.Errorf("%s: enum %q, inventory says %q", k.Path, k.Enum, leaf.Enum)
			}
			for _, e := range k.Enum {
				if e == ValueOther {
					t.Errorf("%s: enum value %q collides with ValueOther", k.Path, e)
				}
			}
		default:
			t.Errorf("%s: kind %q is neither bool nor enum", k.Path, k.Kind)
		}
	}
}

// TestKeysSortedUniqueAndBounded keeps the table readable and inside the
// wire bound.
func TestKeysSortedUniqueAndBounded(t *testing.T) {
	t.Parallel()
	paths := make([]string, 0, len(Keys))
	seen := map[string]bool{}
	for _, k := range Keys {
		if seen[k.Path] {
			t.Errorf("%s: listed twice", k.Path)
		}
		seen[k.Path] = true
		paths = append(paths, k.Path)
	}
	if !sort.StringsAreSorted(paths) {
		t.Error("Keys is not sorted by path")
	}
	if len(Keys) > MaxEntries {
		t.Errorf("%d keys exceed MaxEntries %d", len(Keys), MaxEntries)
	}
}

// TestNoKeyNamesAnIdentifyingShape is a second, name-level fence: even a
// bool or enum key whose NAME says it holds a path, host, URL, address,
// token or secret is refused, so a future inventory change that retypes such
// a key cannot slip into the list unreviewed.
func TestNoKeyNamesAnIdentifyingShape(t *testing.T) {
	t.Parallel()
	bad := []string{"path", "dir", "file", "host", "url", "addr", "address", "email", "user", "token", "secret", "password", "key_", "_key", "api_key"}
	for _, k := range Keys {
		last := k.Path[strings.LastIndex(k.Path, ".")+1:]
		if _, ok := reviewedNames[k.Path]; ok {
			continue
		}
		for _, b := range bad {
			if strings.Contains(last, b) {
				t.Errorf("%s: the key's name (%q) suggests a %q value; review it and add it to reviewedNames, or leave it out", k.Path, last, b)
			}
		}
	}
	for p := range reviewedNames {
		if _, ok := Lookup(p); !ok {
			t.Errorf("reviewedNames lists %s, which is not in Keys", p)
		}
	}
}

// reviewedNames are bool keys whose name contains one of the words above but
// which hold only a switch. Each was reviewed when it was listed.
var reviewedNames = map[string]string{
	"guidance.include_user_scope":                  "whether the user-scope guidance files are included",
	"observability.admission.read_files":           "whether admission reads attached files",
	"observer.freshness.fast_path_stat_only":       "whether the freshness fast path only stats a file",
	"observer.process.env.store_path_hash":         "whether the PATH variable's hash is stored",
	"observer.process.network.capture_remote_host": "whether remote hosts are recorded",
	"security.assessments.box_extra_hosts":         "whether the assessment box may add extra host entries",
}

func TestSpellAndValueAllowed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path   string
		in     any
		want   string
		wantOK bool
	}{
		{"compression.conversation.enabled", true, "true", true},
		{"compression.conversation.enabled", false, "false", true},
		{"compression.conversation.enabled", "true", "", false},
		{"compression.conversation.mode", "cache", "cache", true},
		{"compression.conversation.mode", "/home/dev/secret", ValueOther, true},
		{"compression.conversation.mode", 3, "", false},
		{"update.channel", "", "", true},
		{"not.a.key", true, "", false},
	}
	for _, tc := range cases {
		got, ok := Spell(tc.path, tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("Spell(%s, %v) = (%q, %v), want (%q, %v)", tc.path, tc.in, got, ok, tc.want, tc.wantOK)
		}
		if ok && !ValueAllowed(tc.path, got) {
			t.Errorf("ValueAllowed(%s, %q) = false for a value Spell produced", tc.path, got)
		}
	}
	for _, refused := range [][2]string{
		{"compression.conversation.enabled", "yes"},
		{"compression.conversation.mode", "/home/dev"},
		{"not.a.key", "true"},
		{"update.channel", "nightly"},
	} {
		if ValueAllowed(refused[0], refused[1]) {
			t.Errorf("ValueAllowed(%s, %q) = true", refused[0], refused[1])
		}
	}
}

func TestCompose(t *testing.T) {
	t.Parallel()
	if Compose(nil) != nil {
		t.Fatal("Compose(nil) is not nil")
	}
	if got := Compose(func(string) (any, bool) { return nil, false }); got != nil {
		t.Fatalf("Compose of an unreadable config = %v, want nil", got)
	}
	got := Compose(func(p string) (any, bool) {
		switch p {
		case "compression.conversation.enabled":
			return true, true
		case "compression.conversation.mode":
			return "weird", true
		case "cloud.auto_sync":
			return "not a bool", true
		}
		return nil, false
	})
	want := map[string]string{"compression.conversation.enabled": "true", "compression.conversation.mode": ValueOther}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Compose = %v, want %v", got, want)
	}
}
