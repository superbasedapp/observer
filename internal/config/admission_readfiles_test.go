package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAdmissionReadsFiles (r3 files S6): attached documents are read on the
// node unless read_files = false is set (operator ruling RU-5). The default
// is seeded by Default, so a config file that does not name the key, or an
// [observability.admission] block that sets only other keys, still reads.
func TestAdmissionReadsFiles(t *testing.T) {
	for _, c := range []struct {
		name string
		toml string
		want bool
	}{
		{"no file content", "", true},
		{"block without the key", "[observability.admission]\nenabled = true\n", true},
		{"set true", "[observability.admission]\nread_files = true\n", true},
		{"set false", "[observability.admission]\nread_files = false\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(c.toml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(LoadOptions{GlobalPath: path, Env: func(string) string { return "" }, GovernanceSidecar: NoGovernanceSidecar})
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.Observability.Admission.ReadsFiles(); got != c.want {
				t.Errorf("ReadsFiles = %v, want %v", got, c.want)
			}
		})
	}
}
