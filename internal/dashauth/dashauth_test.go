package dashauth

import (
	"strings"
	"testing"
)

const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var (
	linux   = Platform{GOOS: "linux"}
	wsl     = Platform{GOOS: "linux", WSL: true}
	darwin  = Platform{GOOS: "darwin"}
	windows = Platform{GOOS: "windows"}
	plan9   = Platform{GOOS: "plan9"}
)

// TestDecide is the per-request table, one case per row (and the shapes the
// dashboard relies on).
func TestDecide(t *testing.T) {
	write := Facts{Mutating: true, LocalPeer: true, Platform: linux}
	with := func(mod func(*Facts)) Facts { f := write; mod(&f); return f }
	same := Peer{Owner: OwnerSame, Account: UIDAccount(1000)}
	other := Peer{Owner: OwnerOther, Account: UIDAccount(1001)}
	root := Peer{Owner: OwnerPrivileged, Account: UIDAccount(0)}
	gone := Peer{Cause: CauseGone, Detail: "the connection is no longer listed"}
	cases := []struct {
		name string
		f    Facts
		want Verdict
		rule string
	}{
		{"read from another account passes", with(func(f *Facts) { f.Mutating = false; f.Peer = other }), Allow, "D1-read-only"},
		{"remote peer is the remote handler's", with(func(f *Facts) { f.LocalPeer = false; f.Peer = other }), Allow, "D2-remote-peer"},
		{"another account's write is refused", with(func(f *Facts) { f.Peer = other }), RefuseOtherAccount, "D3-other-account"},
		{"another account's write is refused even with the token", with(func(f *Facts) {
			f.Peer, f.TokenRequired, f.TokenPresented, f.TokenValid = other, true, true, true
		}), RefuseOtherAccount, "D3-other-account"},
		{"wrong token while required", with(func(f *Facts) { f.Peer, f.TokenRequired, f.TokenPresented = same, true, true }), RefuseTokenInvalid, "D4-token-invalid"},
		{"right token while required", with(func(f *Facts) {
			f.Peer, f.TokenRequired, f.TokenPresented, f.TokenValid = same, true, true, true
		}), Allow, "D5-token-valid"},
		{"right token rescues an unidentified peer on a fail-closed platform", with(func(f *Facts) {
			f.Peer, f.TokenRequired, f.TokenPresented, f.TokenValid = gone, true, true, true
		}), Allow, "D5-token-valid"},
		{"non-browser write without the token while required", with(func(f *Facts) { f.Peer, f.TokenRequired = same, true }), RefuseTokenMissing, "D6-token-missing"},
		{"browser write without the token while required", with(func(f *Facts) { f.Peer, f.TokenRequired, f.Browser = same, true, true }), Allow, "D7-same-account"},
		{"same account, token off", with(func(f *Facts) { f.Peer = same }), Allow, "D7-same-account"},
		{"a presented token is ignored while not required", with(func(f *Facts) { f.Peer, f.TokenPresented = same, true }), Allow, "D7-same-account"},
		{"root (the WSL2 relay, or root itself)", with(func(f *Facts) { f.Peer = root }), Allow, "D8-privileged-account"},
		{"unknown owner on Linux fails closed", with(func(f *Facts) { f.Peer = gone }), RefuseUnidentified, "D9-unknown-owner"},
		{"unknown owner on macOS is admitted", with(func(f *Facts) { f.Peer, f.Platform = Peer{Cause: CauseUnreadable}, darwin }), Allow, "D9-unknown-owner"},
		{"browser with an unknown owner on Windows while required is refused", with(func(f *Facts) {
			f.Peer, f.Platform, f.TokenRequired, f.Browser = Peer{Cause: CauseUnreadable}, windows, true, true
		}), RefuseUnidentified, "D9-unknown-owner"},
	}
	for _, tc := range cases {
		d := Decide(tc.f)
		if d.Verdict != tc.want || d.Rule != tc.rule {
			t.Errorf("%s: %v by %s, want %v by %s", tc.name, d.Verdict, d.Rule, tc.want, tc.rule)
		}
		if tc.want == Allow && (d.Status != 0 || d.Code != "" || d.Reason != "") {
			t.Errorf("%s: an Allow carries a refusal: %+v", tc.name, d)
		}
		if tc.want != Allow && (d.Status == 0 || d.Code == "" || !strings.Contains(d.Reason, "PSA-1")) {
			t.Errorf("%s: a refusal without status, code or ledger row: %+v", tc.name, d)
		}
	}
	seen := map[string]bool{}
	for _, r := range decideRows {
		if seen[r.name] {
			t.Fatalf("duplicate row %s", r.name)
		}
		seen[r.name] = true
	}
}

// TestDecideRefusalShapes pins the status and code of each refusal.
func TestDecideRefusalShapes(t *testing.T) {
	base := Facts{Mutating: true, LocalPeer: true, Platform: windows}
	for _, tc := range []struct {
		f      Facts
		status int
		code   string
		says   string
	}{
		{func() Facts {
			f := base
			f.Peer = Peer{Owner: OwnerOther, Account: SIDAccount("S-1-5-21-1-2-3-1002")}
			return f
		}(), 403, CodeOtherAccount, "S-1-5-21-1-2-3-1002"},
		{func() Facts { f := base; f.Peer = Peer{Cause: CauseUnreadable, Detail: "access is denied"}; return f }(), 403, CodeUnidentified, "access is denied"},
		{func() Facts { f := base; f.Peer = Peer{Owner: OwnerSame}; f.TokenRequired = true; return f }(), 401, CodeTokenMissing, HeaderName},
		{func() Facts {
			f := base
			f.Peer = Peer{Owner: OwnerSame}
			f.TokenRequired, f.TokenPresented = true, true
			return f
		}(), 401, CodeTokenInvalid, HeaderName},
	} {
		d := Decide(tc.f)
		if d.Status != tc.status || d.Code != tc.code || !strings.Contains(d.Reason, tc.says) {
			t.Errorf("%+v: got %d %s %q", tc.f, d.Status, d.Code, d.Reason)
		}
	}
}

// TestUnknownRuleRows is the per-platform unknown-owner table, one case per
// row.
func TestUnknownRuleRows(t *testing.T) {
	cases := []struct {
		name  string
		p     Platform
		c     Cause
		admit bool
		row   string
	}{
		{"WSL, a Windows caller under mirrored networking", wsl, CauseForeign, true, "U1-wsl-foreign-stack"},
		{"WSL, a local caller that closed after sending", wsl, CauseOwnerless, false, "U2-linux-fail-closed"},
		{"Linux, client end missing", linux, CauseForeign, false, "U2-linux-fail-closed"},
		{"Linux, connection gone", linux, CauseGone, false, "U2-linux-fail-closed"},
		{"Linux, /proc unreadable", linux, CauseUnreadable, false, "U2-linux-fail-closed"},
		{"macOS, lookup failed its self-check", darwin, CauseUnreadable, true, "U3-darwin-admit"},
		{"Windows, process cannot be opened", windows, CauseUnreadable, false, "U4-windows-fail-closed"},
		{"Windows, not in the TCP table", windows, CauseGone, false, "U4-windows-fail-closed"},
		{"another OS, no lookup", plan9, CauseUnsupported, true, "U5-no-lookup-admit"},
	}
	for _, tc := range cases {
		admit, row, why := UnknownRule(tc.p, tc.c)
		if admit != tc.admit || row != tc.row || why == "" {
			t.Errorf("%s: admit=%v by %s (%q), want %v by %s", tc.name, admit, row, why, tc.admit, tc.row)
		}
	}
}

// TestClassify: same, other, privileged and unknown, for uids and SIDs.
func TestClassify(t *testing.T) {
	me := "S-1-5-21-1-2-3-1001"
	cases := []struct {
		name       string
		peer, self Account
		want       Owner
	}{
		{"same uid", UIDAccount(1000), UIDAccount(1000), OwnerSame},
		{"other uid", UIDAccount(1001), UIDAccount(1000), OwnerOther},
		{"root", UIDAccount(0), UIDAccount(1000), OwnerPrivileged},
		{"a root daemon sees root as itself", UIDAccount(0), UIDAccount(0), OwnerSame},
		{"same SID", SIDAccount(me), SIDAccount(me), OwnerSame},
		{"other SID", SIDAccount("S-1-5-21-1-2-3-1002"), SIDAccount(me), OwnerOther},
		{"LocalSystem", SIDAccount("S-1-5-18"), SIDAccount(me), OwnerPrivileged},
		{"LocalService is another account", SIDAccount("S-1-5-19"), SIDAccount(me), OwnerOther},
		{"no uid", UIDAccount(-1), UIDAccount(1000), OwnerUnknown},
		{"a uid against a SID", UIDAccount(1000), SIDAccount(me), OwnerUnknown},
	}
	for _, tc := range cases {
		if got := Classify(tc.peer, tc.self); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if UIDAccount(7).String() != "uid 7" || SIDAccount(me).String() != me || UIDAccount(-1).String() == "" {
		t.Fatal("Account.String")
	}
}

// TestToken: the shape and the constant-time compare.
func TestToken(t *testing.T) {
	if !ValidToken(tok) || ValidToken(strings.ToUpper(tok)) || ValidToken(tok[:63]) || ValidToken("") {
		t.Fatal("ValidToken")
	}
	if !Equal(tok, tok) || Equal(tok, tok[:63]+"0") || Equal("", "") {
		t.Fatal("Equal")
	}
}
