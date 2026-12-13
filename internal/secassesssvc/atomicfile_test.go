package secassesssvc

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestWriteFileAtomic: the write creates its directory, replaces an existing
// file whole, and leaves no temp file behind, on success and on failure.
func TestWriteFileAtomic(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, root string) (path string)
		data    string
		wantErr bool
	}{
		{
			name:  "creates the directory and the file",
			setup: func(t *testing.T, root string) string { return filepath.Join(root, "a", "b", "f.json") },
			data:  `{"x":1}`,
		},
		{
			name: "replaces an existing file whole",
			setup: func(t *testing.T, root string) string {
				p := filepath.Join(root, "f.json")
				if err := os.WriteFile(p, []byte("a much longer previous content"), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			},
			data: "new",
		},
		{
			name: "an unusable directory is an error and leaves nothing",
			setup: func(t *testing.T, root string) string {
				blocker := filepath.Join(root, "blocker")
				if err := os.WriteFile(blocker, []byte("a file, not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(blocker, "f.json")
			},
			data:    "never written",
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			p := tc.setup(t, root)
			err := writeFileAtomic(p, []byte(tc.data), ".t-*.tmp")
			if (err != nil) != tc.wantErr {
				t.Fatalf("writeFileAtomic error = %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr {
				got, rerr := os.ReadFile(p)
				if rerr != nil {
					t.Fatal(rerr)
				}
				if string(got) != tc.data {
					t.Errorf("content = %q, want %q", got, tc.data)
				}
				if runtime.GOOS != "windows" {
					fi, serr := os.Stat(p)
					if serr != nil {
						t.Fatal(serr)
					}
					if perm := fi.Mode().Perm(); perm != 0o600 {
						t.Errorf("mode = %o, want 600", perm)
					}
				}
			}
			temps, _ := filepath.Glob(filepath.Join(root, "*", "*.tmp"))
			more, _ := filepath.Glob(filepath.Join(root, "*.tmp"))
			deep, _ := filepath.Glob(filepath.Join(root, "*", "*", "*.tmp"))
			if all := append(append(temps, more...), deep...); len(all) != 0 {
				t.Errorf("temp files left behind: %v", all)
			}
		})
	}
}
