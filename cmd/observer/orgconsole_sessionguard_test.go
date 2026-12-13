package main

import (
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/keystore"
	"github.com/marmutapp/superbased-observer/internal/policy"
)

// TestOrgConsoleKeystoreFilesAreGuarded pins the review's M1 (v1.49.2
// FORKFIX round 2): on a platform whose keystore is the owner-only file
// store (Linux by default), the console cookie lives in a file beside the
// session file, and the guard must deny an agent reading every file the
// login leaves there, the way R-116 denied the old plain session file.
func TestOrgConsoleKeystoreFilesAreGuarded(t *testing.T) {
	if !keystore.FileFallbackSecure() {
		t.Skip("no verified file store on this platform build: the cookie is in the OS keychain or the login refuses")
	}
	home := t.TempDir()
	for _, tc := range []struct {
		name string
		path string
	}{
		{"the default session file", filepath.Join(home, ".observer", "org-console-session")},
		{"a session file the member chose", filepath.Join(home, "elsewhere", "console.session")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useOrgConsoleKeystore(t, keystore.NewFileStore(orgConsoleSessionKeystoreService, orgConsoleKeysDir(tc.path)))
			in := orgConsoleSession{CookieName: "__Host-sbo_org_session", Value: "sess-secret", Origin: "https://org.example", Via: orgConsoleViaDevice}
			if err := writeOrgConsoleSessionStore(tc.path, in); err != nil {
				t.Fatalf("write: %v", err)
			}
			e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: home})
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			err = filepath.WalkDir(orgConsoleKeysDir(tc.path), func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				n++
				v := e.Evaluate(policy.Event{Kind: policy.KindFileAccess, ActionType: "read_file", Target: p, Cwd: home, ProjectRoot: home})
				if v.Decision != policy.DecisionDeny {
					t.Errorf("reading %s: %s/%v, want a deny", p, v.RuleID, v.Decision)
				}
				sh := e.Evaluate(policy.Event{Kind: policy.KindShellExec, ActionType: "run_command", Target: "cat " + p, Cwd: home, ProjectRoot: home})
				if sh.Decision != policy.DecisionDeny {
					t.Errorf("cat %s: %s/%v, want a deny", p, sh.RuleID, sh.Decision)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Fatalf("the file store wrote nothing under %s", orgConsoleKeysDir(tc.path))
			}
		})
	}
}
