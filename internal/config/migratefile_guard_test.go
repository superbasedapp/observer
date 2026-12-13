package config

import (
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config/migrate"
)

// TestLoadGuardRefusesAResultThatWouldNotLoad pins the guard every step
// sits behind (v1.49.2 M1): a migrated text the loader would reject comes
// back Skipped, carrying the input and no change, with the decoder's
// reason; anything else passes through unchanged.
func TestLoadGuardRefusesAResultThatWouldNotLoad(t *testing.T) {
	// The comma left as an array's first token, which TOML rejects.
	broken := migrate.Result{
		Text:        "[components]\nadd = [\n  , \"integration.service\"\n]\n",
		Changes:     []migrate.Change{{From: "components.add", Kind: "remove-item", Item: "egress.aggregate-share"}},
		FromVersion: 6,
		ToVersion:   7,
		Migrated:    true,
	}
	good := broken
	good.Text = "[components]\nadd = [\"integration.service\"]\n"
	notMigrated := migrate.Result{Text: "[observer]\n", FromVersion: 7, ToVersion: 7}
	loads := "[components]\nadd = [\n  \"egress.aggregate-share\"\n  , \"integration.service\"\n]\n"
	cases := []struct {
		name   string
		body   string
		res    migrate.Result
		reason string // empty: res passes through unchanged
	}{
		{"a body that loads, a result that does not", loads, broken, "the migrated file would not load"},
		{"a body that does not load as it is", "[components]\nadd = [\n", broken, "the file does not load as it is"},
		{"a result that loads", loads, good, ""},
		{"nothing migrated", "[observer]\n", notMigrated, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := loadGuard(tc.body, tc.res)
			if tc.reason == "" {
				if got.Text != tc.res.Text || got.Skipped != tc.res.Skipped || got.Migrated != tc.res.Migrated || len(got.Changes) != len(tc.res.Changes) {
					t.Fatalf("want the result unchanged, got %+v", got)
				}
				return
			}
			if !got.Skipped || got.Migrated || !strings.Contains(got.SkipReason, tc.reason) || !strings.Contains(got.SkipReason, "unexpected") {
				t.Fatalf("want Skipped with %q and the decoder's reason, got %+v", tc.reason, got)
			}
			if got.Text != tc.body || len(got.Changes) != 0 || got.ToVersion != got.FromVersion {
				t.Errorf("a skipped result must carry the input and no change: %+v", got)
			}
		})
	}
}

// TestMigrateFileWritesNothingWhenTheFileDoesNotLoad runs the guard through
// MigrateFile on a real file the migrator would otherwise change: it does
// not load as it is (a key defined twice), so nothing is written, no backup
// is made, and the result says why.
func TestMigrateFileWritesNothingWhenTheFileDoesNotLoad(t *testing.T) {
	body := "[observer]\nlog_level = \"info\"\nlog_level = \"debug\"\n\n[aggregate_share]\nenabled = true\n"
	if res, err := migrate.Apply(body); err != nil || !res.Migrated {
		t.Fatalf("fixture: the migrator must want to change this file: %+v, %v", res, err)
	}
	p := writeCfgFile(t, body)
	res, err := MigrateFile(p)
	if err != nil {
		t.Fatalf("MigrateFile: %v", err)
	}
	if !res.Skipped || res.Migrated || !strings.Contains(res.SkipReason, "the file does not load as it is") {
		t.Fatalf("want Skipped naming the file as unloadable, got %+v", res)
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != body {
		t.Errorf("the file changed:\n%s", after)
	}
	if _, err := os.Stat(p + ".bak"); !os.IsNotExist(err) {
		t.Errorf("no backup may be written when nothing is: %v", err)
	}
	// The dry run reads the same guard.
	if dry, err := MigrateText(body); err != nil || !dry.Skipped {
		t.Fatalf("MigrateText = %+v, %v; want Skipped", dry, err)
	}
}

// TestMigrateFileLeadingCommaListLoads runs the real migrator through
// MigrateFile on the separator styles v1.49.2 M1 named and on a CRLF file
// (S1): each is written, still loads, and no longer names the retired id.
func TestMigrateFileLeadingCommaListLoads(t *testing.T) {
	for name, body := range map[string]string{
		"leading commas":         "[components]\nadd = [\n    \"egress.aggregate-share\"\n  , \"integration.service\"\n]\n",
		"a lone comma line":      "[components]\nadd = [\n  \"egress.aggregate-share\"\n  ,\n  \"integration.service\"\n]\n",
		"a comment before comma": "[components]\nadd = [\n  \"egress.aggregate-share\"  # gone\n  , \"integration.service\"\n]\n",
		"CRLF multiline":         "[components]\r\nadd = [\r\n  \"integration.service\",\r\n  \"egress.aggregate-share\",\r\n]\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := writeCfgFile(t, body)
			res, err := MigrateFile(p)
			if err != nil {
				t.Fatalf("MigrateFile: %v", err)
			}
			if !res.Migrated || res.Skipped {
				t.Fatalf("want Migrated, got %+v", res)
			}
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), "egress.aggregate-share") {
				t.Errorf("the retired id survived:\n%s", got)
			}
			cfg, err := Load(LoadOptions{GlobalPath: p, Env: noEnv})
			if err != nil {
				t.Fatalf("Load after migrate: %v\n%s", err, got)
			}
			if strings.Join(cfg.Components.Add, ",") != "integration.service" {
				t.Errorf("components.add = %v", cfg.Components.Add)
			}
		})
	}
}

// TestMigrateFileKeepsAByteOrderMark pins v1.49.2 R3-S1 end to end: a
// config file that starts with a UTF-8 byte order mark (Windows Notepad,
// PowerShell 5.1) is migrated, keeps the mark, loads, and is not changed
// again on the next start. Before, the mark hid the [observer] header on
// the first line, the migrated text defined [observer] twice, the guard
// skipped it, and the warning came back at every start.
func TestMigrateFileKeepsAByteOrderMark(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	for name, body := range map[string]string{
		"[observer] first":        bom + "[observer]\nconfig_version = 6\n\n[components]\nadd = [\"egress.aggregate-share\", \"integration.service\"]\n",
		"[components] first CRLF": bom + "[components]\r\nadd = [\"egress.aggregate-share\", \"integration.service\"]\r\n\r\n[observer]\r\nconfig_version = 6\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := writeCfgFile(t, body)
			res, err := MigrateFile(p)
			if err != nil {
				t.Fatalf("MigrateFile: %v", err)
			}
			if !res.Migrated || res.Skipped {
				t.Fatalf("want Migrated, got %+v", res)
			}
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(got), bom) || strings.Count(string(got), bom) != 1 || strings.Contains(string(got), "egress.aggregate-share") {
				t.Errorf("want the mark kept once and the retired id gone:\n%q", got)
			}
			cfg, err := Load(LoadOptions{GlobalPath: p, Env: noEnv})
			if err != nil {
				t.Fatalf("Load after migrate: %v\n%q", err, got)
			}
			if strings.Join(cfg.Components.Add, ",") != "integration.service" {
				t.Errorf("components.add = %v", cfg.Components.Add)
			}
			again, err := MigrateFile(p)
			if err != nil || again.Migrated || again.Skipped {
				t.Errorf("the next start must find nothing to do: %+v, %v", again, err)
			}
			if after, _ := os.ReadFile(p); string(after) != string(got) {
				t.Errorf("the second run changed the file:\n%q", after)
			}
		})
	}
}
