package invariant

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/configschema"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/settingsnap"
)

// TestSettingsSnapshotRowWireShapeIsClosed pins the per-machine settings
// snapshot (headless plan O2, ruling L-490) by exact field set: one map of
// allow-listed key to closed spelling. A new field is a deliberate edit here.
func TestSettingsSnapshotRowWireShapeIsClosed(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeOf(orgcontract.SettingsSnapshotRow{})
	if typ.NumField() != 1 {
		t.Fatalf("SettingsSnapshotRow has %d fields, the pinned set has 1", typ.NumField())
	}
	f := typ.Field(0)
	if f.Name != "Values" || f.Type != reflect.TypeOf(map[string]string{}) {
		t.Fatalf("SettingsSnapshotRow.%s %s, want Values map[string]string", f.Name, f.Type)
	}
	env, ok := reflect.TypeOf(orgcontract.PushEnvelope{}).FieldByName("SettingsSnapshot")
	if !ok || env.Type != reflect.TypeOf(&orgcontract.SettingsSnapshotRow{}) || !strings.Contains(env.Tag.Get("json"), "omitempty") {
		t.Fatalf("PushEnvelope.SettingsSnapshot must be an omitempty *SettingsSnapshotRow (an older node sends nothing)")
	}
}

// TestSettingsSnapshotAllowListIsPlainBoolOrEnum re-checks, from the
// invariant suite, that every allow-listed key is a plain-tier bool or
// closed-enum string of the settings inventory: never a path, host, URL, free
// text, number, list, map or secret. (internal/settingsnap's own test checks
// the same rows in more detail.)
func TestSettingsSnapshotAllowListIsPlainBoolOrEnum(t *testing.T) {
	t.Parallel()
	for _, k := range settingsnap.Keys {
		leaf, ok := configschema.Lookup(k.Path)
		if !ok {
			t.Errorf("%s: not in the settings inventory", k.Path)
			continue
		}
		if leaf.Tier != configschema.TierPlain || leaf.Secret {
			t.Errorf("%s: tier %s secret=%v, only plain non-secret keys may ship", k.Path, leaf.Tier, leaf.Secret)
		}
		isBool := leaf.Kind == configschema.KindBool
		isEnum := leaf.Kind == configschema.KindString && len(leaf.Enum) > 0
		if !isBool && !isEnum {
			t.Errorf("%s: kind %s, only bools and closed enums may ship", k.Path, leaf.Kind)
		}
	}
}

// TestSettingsSnapshotNormalizeDropsAnythingOpen: the one normalizer both
// sides run keeps only allow-listed keys with closed spellings, so a buggy or
// hostile node cannot store a path, a host or free text on the server.
func TestSettingsSnapshotNormalizeDropsAnythingOpen(t *testing.T) {
	t.Parallel()
	in := orgcontract.SettingsSnapshotRow{Values: map[string]string{
		"cloud.auto_sync":               "true",
		"compression.conversation.mode": "/Users/dev/secret-project",
		"update.channel":                "edge",
		"observer.db_path":              "/Users/dev/.observer/observer.db",
		"proxy.upstreams.anthropic":     "https://internal.example.com",
		"cloud.auto_enrich":             "maybe",
	}}
	got := orgcontract.NormalizeSettingsSnapshot(in, settingsnap.ValueAllowed, settingsnap.MaxEntries)
	want := map[string]string{"cloud.auto_sync": "true", "update.channel": "edge"}
	if !reflect.DeepEqual(got.Values, want) {
		raw, _ := json.Marshal(got)
		t.Fatalf("normalized = %s, want %v", raw, want)
	}
	if out := orgcontract.NormalizeSettingsSnapshot(in, nil, 0); len(out.Values) != 0 {
		t.Fatal("a nil checker must keep nothing")
	}
}
