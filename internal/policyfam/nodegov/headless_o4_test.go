package nodegov

import (
	"strings"
	"testing"
)

// headlessO4Rows are the plain on/off rows headless plan O4 added (L-490,
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md section
// 4.3): the free switches of local, passive features, and the process
// observer's capture switches, which only turn off.
var headlessO4Rows = []struct {
	key  string
	dir  Direction
	safe any
}{
	{"compression.shell.enabled", DirFree, nil},
	{"compression.indexing.enabled", DirFree, nil},
	{"cachewarm.enabled", DirFree, nil},
	{"advisor.enabled", DirFree, nil},
	{"observer.process.env.enabled", DirRestrictiveOnly, false},
	{"observer.process.network.enabled", DirRestrictiveOnly, false},
	{"observer.process.filesystem.enabled", DirRestrictiveOnly, false},
}

// TestHeadlessO4RowsArePinnable: each O4 row is in the table with its
// direction, is a bool, joins at the current key generation (so a released
// build is never served it), and reaches the admin console's vocabulary, so
// the web2 pin panel offers it with no web2 change.
func TestHeadlessO4RowsArePinnable(t *testing.T) {
	vocab := map[string]VocabPinnableKey{}
	for _, k := range Vocabulary().PinnableKeys {
		vocab[k.Key] = k
	}
	for _, r := range headlessO4Rows {
		row, ok := pinnableByKey[r.key]
		if !ok {
			t.Errorf("%s is not a pinnable key", r.key)
			continue
		}
		if row.Kind != "bool" || row.Direction != r.dir || row.Safe != r.safe {
			t.Errorf("%s: kind %q direction %q safe %v, want bool %q %v", r.key, row.Kind, row.Direction, row.Safe, r.dir, r.safe)
		}
		if row.Label == "" {
			t.Errorf("%s has no label for the admin console", r.key)
		}
		if row.Hot {
			t.Errorf("%s is marked hot; the daemon reads it at start, so a change is pending a restart", r.key)
		}
		if got := PinnedKeySince(r.key); got != CurrentKeyGen {
			t.Errorf("%s joins at generation %d, want %d", r.key, got, CurrentKeyGen)
		}
		v, served := vocab[r.key]
		if !served {
			t.Errorf("%s is not served in the vocabulary", r.key)
			continue
		}
		if v.Direction != string(r.dir) || v.Label != row.Label {
			t.Errorf("%s served as %+v", r.key, v)
		}
	}
}

// TestHeadlessO4RowsCompile: a body may set a free O4 row either way, and a
// process capture switch only off. The same check runs at publish and at
// accept (compilePinned), so an organization cannot publish a body that
// turns capture on.
func TestHeadlessO4RowsCompile(t *testing.T) {
	for _, r := range headlessO4Rows {
		for _, val := range []bool{true, false} {
			body := `{"schema":2,"pinned":{"` + r.key + `":` + map[bool]string{true: "true", false: "false"}[val] + `}}`
			spec, _, err := CompileBody([]byte(body), schema2Max)
			wantRefused := r.dir == DirRestrictiveOnly && val != r.safe
			switch {
			case wantRefused && err == nil:
				t.Errorf("%s=%v compiled; an organization may only turn it off", r.key, val)
			case wantRefused && !strings.Contains(err.Error(), r.key):
				t.Errorf("%s=%v: refusal %v does not name the key", r.key, val, err)
			case !wantRefused && err != nil:
				t.Errorf("%s=%v: %v", r.key, val, err)
			case !wantRefused && spec.Pinned[r.key] != val:
				t.Errorf("%s=%v compiled to %v", r.key, val, spec.Pinned[r.key])
			}
		}
	}
}

// TestHeadlessO4RowsNotServedToReleasedBuilds: a node that advertises the
// released key generation (v1.41.0 to v1.49.2) is served the body without
// the O4 pins, because such a build refuses a whole body naming a key it
// does not know.
func TestHeadlessO4RowsNotServedToReleasedBuilds(t *testing.T) {
	full := Body{Schema: MaxSchema, Pinned: map[string]any{"guard.enabled": true}}
	for _, r := range headlessO4Rows {
		full.Pinned[r.key] = false
	}
	released := CurrentTarget()
	released.KeyGen = CurrentKeyGen - 1
	out, _, err := ProjectToTarget(full, released)
	if err != nil {
		t.Fatalf("ProjectToTarget: %v", err)
	}
	if out.Pinned["guard.enabled"] != true {
		t.Fatalf("the released key was projected away: %+v", out.Pinned)
	}
	for _, r := range headlessO4Rows {
		if _, kept := out.Pinned[r.key]; kept {
			t.Errorf("%s was served to a generation-%d build", r.key, released.KeyGen)
		}
	}
	whole, _, err := ProjectToTarget(full, CurrentTarget())
	if err != nil {
		t.Fatalf("ProjectToTarget current: %v", err)
	}
	for _, r := range headlessO4Rows {
		if _, kept := whole.Pinned[r.key]; !kept {
			t.Errorf("%s was projected away from a current build", r.key)
		}
	}
}
