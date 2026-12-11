package sdkapptoken

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

func mint(t *testing.T, seed byte, name string) (string, App) {
	t.Helper()
	tok, app, err := Mint(bytes.NewReader(bytes.Repeat([]byte{seed}, 40)), MintRequest{Name: name, By: MintedByCLI}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return tok, app
}

func TestMintKeepsOnlyTheHash(t *testing.T) {
	t.Parallel()
	tok, app := mint(t, 7, "my-bot")
	if !strings.HasPrefix(tok, Prefix) || app.Status != StatusActive || !ValidID(app.ID) {
		t.Fatalf("token shape or app %+v", app)
	}
	if app.TokenHash != Hash(tok) || strings.Contains(app.TokenHash, tok) || strings.Contains(app.TokenHash, strings.TrimPrefix(tok, Prefix)) {
		t.Fatal("the record must hold the hash only")
	}
	if Bearer("Bearer "+tok) != tok {
		t.Fatal("a minted token must read back from its header")
	}
	if got := app.Scopes; len(got) != 1 || got[0] != ScopeSandbox {
		t.Fatalf("default scopes %v", got)
	}
	if got := app.Profiles; len(got) != 1 || got[0] != DefaultProfileKey {
		t.Fatalf("default profiles %v", got)
	}
}

func TestMintRefusals(t *testing.T) {
	t.Parallel()
	_, existing := mint(t, 3, "taken")
	revoked := existing
	revoked.Status = StatusRevoked
	cases := []struct {
		name     string
		random   []byte
		req      MintRequest
		existing []App
	}{
		{"short random", nil, MintRequest{Name: "x", By: MintedByCLI}, nil},
		{"bad name", make([]byte, 40), MintRequest{Name: "../bad", By: MintedByCLI}, nil},
		{"unknown scope", make([]byte, 40), MintRequest{Name: "ok", Scopes: []string{"sdk:admin"}, By: MintedByCLI}, nil},
		{"bad profile", make([]byte, 40), MintRequest{Name: "ok", Profiles: []string{"a/b"}, By: MintedByCLI}, nil},
		{"minted by an app", make([]byte, 40), MintRequest{Name: "ok", By: "app"}, nil},
		{"an active app of the same name", make([]byte, 40), MintRequest{Name: "TAKEN", By: MintedByDashboard}, []App{existing}},
	}
	for _, tc := range cases {
		if _, _, err := Mint(bytes.NewReader(tc.random), tc.req, tc.existing, now); err == nil {
			t.Errorf("%s: minted", tc.name)
		}
	}
	if _, _, err := Mint(bytes.NewReader(make([]byte, 40)), MintRequest{Name: "taken", By: MintedByCLI}, []App{revoked}, now); err != nil {
		t.Fatalf("a revoked app's name may be minted again: %v", err)
	}
}

func TestCheckProfiles(t *testing.T) {
	t.Parallel()
	got, err := CheckProfiles([]string{"py-data", "", "(default)", "py-data"})
	if err != nil || strings.Join(got, ",") != "(default),py-data" {
		t.Fatalf("%v %v", got, err)
	}
	a := App{Profiles: got}
	if !a.AllowsProfile("") || !a.AllowsProfile("py-data") || a.AllowsProfile("other") {
		t.Fatal("AllowsProfile")
	}
}

func TestCheckTable(t *testing.T) {
	t.Parallel()
	tok, app := mint(t, 1, "my-bot")
	other, _ := mint(t, 2, "other")
	cases := []struct {
		name   string
		status Status
		scopes []string
		token  string
		code   string
		http   int
	}{
		{"no token", StatusActive, []string{ScopeSandbox}, "", CodeUnauthorized, 401},
		{"unknown token", StatusActive, []string{ScopeSandbox}, other, CodeUnauthorized, 401},
		{"revoked", StatusRevoked, []string{ScopeSandbox}, tok, CodeAppRevoked, 403},
		{"no sdk:sandbox scope", StatusActive, nil, tok, CodeInsufficientScope, 403},
		{"active with the scope", StatusActive, []string{ScopeSandbox}, tok, "", 0},
	}
	for _, tc := range cases {
		a := app
		a.Status, a.Scopes = tc.status, tc.scopes
		_, ref := Check([]App{a}, tc.token, ScopeSandbox)
		switch {
		case tc.code == "" && ref != nil:
			t.Errorf("%s: refused %+v", tc.name, ref)
		case tc.code != "" && (ref == nil || ref.Code != tc.code || ref.Status != tc.http):
			t.Errorf("%s: got %+v, want %s/%d", tc.name, ref, tc.code, tc.http)
		case ref != nil && (!strings.HasSuffix(ref.Message, ".") || strings.Contains(ref.Message, tok) || strings.Contains(ref.Message, other)):
			t.Errorf("%s: message %q is not a plain sentence without the token", tc.name, ref.Message)
		}
	}
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	s, err := Transition(StatusActive, EventRevoke)
	if err != nil || s != StatusRevoked {
		t.Fatal(s, err)
	}
	if _, err := Transition(StatusRevoked, EventRevoke); !errors.Is(err, ErrTransition) {
		t.Fatalf("a revoked app cannot be revoked again: %v", err)
	}
}

func TestBearer(t *testing.T) {
	t.Parallel()
	good := Prefix + strings.Repeat("a", 43)
	for _, tc := range []struct{ in, want string }{
		{"Bearer " + good, good},
		{"bearer  " + good + " ", good},
		{"Bearer sbk_x", ""},
		{"Bearer " + Prefix + "short", ""},
		{good, ""},
		{"", ""},
	} {
		if got := Bearer(tc.in); got != tc.want {
			t.Errorf("Bearer(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if !LooksLikeToken("x?token=" + good) {
		t.Fatal("LooksLikeToken")
	}
}
