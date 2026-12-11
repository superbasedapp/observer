package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEditFileWritesOnlyTheEditedKey pins EditFile's promise: a small
// hand-written file keeps its lines and comments and gains only the edited
// key, an edit that changes nothing writes nothing, and a refused edit
// leaves the file as it was.
func TestEditFileWritesOnlyTheEditedKey(t *testing.T) {
	const small = "# mine\n[observer]\nlog_level = \"warn\" # quiet\n"
	cases := []struct {
		name      string
		edit      func(c *Config) error
		wantAdded []string
		wantSame  bool
		wantErr   bool
	}{
		{
			name:      "one key in a new table",
			edit:      func(c *Config) error { return SetConfigKey(c, "telemetry.tier", "off") },
			wantAdded: []string{"[telemetry]", `tier = "off"`},
		},
		{
			name:      "one key in an existing table",
			edit:      func(c *Config) error { return SetConfigKey(c, "observer.log_level", "debug") },
			wantAdded: []string{`log_level = "debug" # quiet`},
		},
		{
			name:     "no change writes nothing",
			edit:     func(c *Config) error { return SetConfigKey(c, "observer.log_level", "warn") },
			wantSame: true,
		},
		{
			name:     "an invalid value is refused",
			edit:     func(c *Config) error { c.Observer.LogLevel = "shout"; return nil },
			wantSame: true, wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(small), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := EditFile(path, tc.edit)
			if (err != nil) != tc.wantErr {
				t.Fatalf("EditFile err = %v, want error %v", err, tc.wantErr)
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Fatal(rerr)
			}
			got := string(raw)
			if tc.wantSame {
				if got != small {
					t.Fatalf("file changed:\n%s", got)
				}
				return
			}
			for _, w := range tc.wantAdded {
				if !strings.Contains(got, w) {
					t.Errorf("file lacks %q:\n%s", w, got)
				}
			}
			if !strings.Contains(got, "# mine\n") {
				t.Errorf("file lost its comment:\n%s", got)
			}
			if n := strings.Count(got, "\n"); n > strings.Count(small, "\n")+len(tc.wantAdded)+1 {
				t.Errorf("file grew to %d lines:\n%s", n, got)
			}
		})
	}
}
