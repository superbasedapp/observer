package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/dashauth"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// TestDaemonDashboardClientToken: with [dashboard].require_client_token off
// the daemon neither reads nor creates the token file; with it on it
// creates an owner-only token on first use and reads the same one back; a
// file that holds no token leaves the daemon with none (fail closed: no
// presented token matches).
func TestDaemonDashboardClientToken(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sub", "dashboard-client-token")
	off := config.DashboardConfig{ClientTokenFile: file}
	if got := daemonDashboardClientToken(off, slog.Default()); got != "" {
		t.Fatalf("switch off: token %q", got)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("switch off created the token file: %v", err)
	}
	on := config.DashboardConfig{RequireClientToken: true, ClientTokenFile: file}
	tok := daemonDashboardClientToken(on, slog.Default())
	if !dashauth.ValidToken(tok) {
		t.Fatalf("switch on: token %q is not a token", tok)
	}
	if again := daemonDashboardClientToken(on, slog.Default()); again != tok {
		t.Fatalf("a second start made a new token: %q != %q", again, tok)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
	}
	// The CLI reads the same token, read-only, whatever the switch says.
	if got := cliDashboardClientToken(off); got != tok {
		t.Fatalf("CLI token %q, want the daemon's %q", got, tok)
	}

	bad := filepath.Join(dir, "bad-token")
	if err := os.WriteFile(bad, []byte("not-a-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := daemonDashboardClientToken(config.DashboardConfig{RequireClientToken: true, ClientTokenFile: bad}, slog.Default()); got != "" {
		t.Fatalf("a file with no token gave the daemon %q", got)
	}
	if got := cliDashboardClientToken(config.DashboardConfig{ClientTokenFile: bad}); got != "" {
		t.Fatalf("a file with no token gave the CLI %q", got)
	}
	// No file: the CLI sends nothing and creates nothing.
	missing := filepath.Join(dir, "missing")
	if got := cliDashboardClientToken(config.DashboardConfig{ClientTokenFile: missing}); got != "" {
		t.Fatalf("no file: CLI token %q", got)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("the CLI created the token file: %v", err)
	}
}

// TestDaemonTargetSendsTheClientToken: every daemon-backed verb's request
// carries the token the CLI holds, and none when it holds none.
func TestDaemonTargetSendsTheClientToken(t *testing.T) {
	tok := strings.Repeat("c", dashauth.TokenLen)
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get(dashauth.HeaderName))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	for _, target := range []daemonTarget{{Base: srv.URL, ClientToken: tok}, {Base: srv.URL}} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target.Base+"/api/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		target.identify(req)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if len(got) != 2 || got[0] != tok || got[1] != "" {
		t.Fatalf("headers sent = %q, want [%q \"\"]", got, tok)
	}
}

// TestNodeDashboardOptionsWiresTheOwnerCheck: the shared builder wires the
// owner lookup and this platform in every build (PSA-1), and the token only
// while the switch is on.
func TestNodeDashboardOptionsWiresTheOwnerCheck(t *testing.T) {
	for _, require := range []bool{false, true} {
		t.Run("require_client_token="+strconv.FormatBool(require), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			cfgPath := filepath.Join(home, "config.toml")
			tokenFile := filepath.Join(home, "dashboard-client-token")
			body := "[observer]\ndb_path = " + strconv.Quote(filepath.Join(home, "observer.db")) + "\n" +
				"[dashboard]\nrequire_client_token = " + strconv.FormatBool(require) + "\nclient_token_file = " + strconv.Quote(tokenFile) + "\n"
			if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			cfg, database, cleanup, err := loadConfigAndDB(ctx, cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cleanup)
			gov := newNodeGovernanceHandle(governanceIdentityLoader(store.New(database)), slog.Default())
			opts := nodeDashboardOptions(nodeDashboardDeps{
				Ctx: ctx, Cfg: cfg, ConfigPath: cfgPath, ResolvedConfigPath: cfgPath,
				DB: database, Governance: gov,
				EnrolManager: enrolManagerFor(cfgPath, false, gov),
			})
			checkOwnerWiring(t, opts, require)
			_, err = os.Stat(tokenFile)
			if require != (err == nil) {
				t.Fatalf("token file exists = %v, want %v", err == nil, require)
			}
		})
	}
}

func checkOwnerWiring(t *testing.T, opts dashapi.Options, require bool) {
	t.Helper()
	if opts.PeerOwner == nil {
		t.Fatal("PeerOwner is not wired")
	}
	if opts.PeerPlatform.GOOS != runtime.GOOS {
		t.Fatalf("PeerPlatform = %+v, want GOOS %s", opts.PeerPlatform, runtime.GOOS)
	}
	if opts.RequireClientToken != require || dashauth.ValidToken(opts.ClientToken) != require {
		t.Fatalf("RequireClientToken %v, token valid %v; want both %v", opts.RequireClientToken, dashauth.ValidToken(opts.ClientToken), require)
	}
}
