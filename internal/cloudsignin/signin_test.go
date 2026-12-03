package cloudsignin

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)

func connectRecord(expires time.Time) Record {
	return Record{Kind: KindBrowserConnect, ExpiresAt: expires, Renewable: true, RenewIdleSeconds: int64((30 * 24 * time.Hour) / time.Second)}
}

// TestDerive has one case per viewRules row, plus the cases the live test
// found (RELAY-LT-1: a browser-connected sign-in read as a --dev-token).
func TestDerive(t *testing.T) {
	cases := []struct {
		name   string
		f      Facts
		state  State
		kind   Kind
		renews Renews
		ended  Ended
		rule   string
	}{
		{
			name: "nothing stored", f: Facts{Now: t0},
			state: StateSignedOut, kind: KindUnknown, renews: RenewsNo, rule: "nothing stored",
		},
		{
			name:  "a record without a token is still signed out",
			f:     Facts{Now: t0, Record: connectRecord(t0), RecordPresent: true},
			state: StateSignedOut, kind: KindUnknown, renews: RenewsNo, rule: "nothing stored",
		},
		{
			name: "renewal refused: machine disconnected",
			f: Facts{
				Now: t0, APITokenPresent: true, RecordPresent: true,
				Record: Record{Kind: KindBrowserConnect, Renewable: true, ExpiresAt: t0.Add(-time.Minute), Ended: EndedMachineDisconnected},
			},
			state: StateExpired, kind: KindBrowserConnect, renews: RenewsNo, ended: EndedMachineDisconnected, rule: "renewal refused",
		},
		{
			name: "a refusal outranks WorkOS material",
			f: Facts{
				Now: t0, APITokenPresent: true, WorkOSRefreshPresent: true, RecordPresent: true,
				Record: Record{Kind: KindWorkOS, Ended: EndedAccountSuspended},
			},
			state: StateExpired, kind: KindWorkOS, renews: RenewsNo, ended: EndedAccountSuspended, rule: "renewal refused",
		},
		{
			name:  "WorkOS refresh stored, no record (an older Observer)",
			f:     Facts{Now: t0, APITokenPresent: true, WorkOSRefreshPresent: true},
			state: StateSignedIn, kind: KindWorkOS, renews: RenewsYes, rule: "WorkOS refresh stored",
		},
		{
			name: "WorkOS refresh stored, token long expired still renews",
			f: Facts{
				Now: t0, APITokenPresent: true, WorkOSRefreshPresent: true, RecordPresent: true,
				Record: Record{Kind: KindWorkOS, ExpiresAt: t0.Add(-48 * time.Hour)},
			},
			state: StateSignedIn, kind: KindWorkOS, renews: RenewsYes, rule: "WorkOS refresh stored",
		},
		{
			name:  "browser-connected, idle limit passed",
			f:     Facts{Now: t0, APITokenPresent: true, RecordPresent: true, Record: connectRecord(t0.Add(-31 * 24 * time.Hour))},
			state: StateExpired, kind: KindBrowserConnect, renews: RenewsNo, ended: EndedIdle, rule: "browser-connected, idle limit passed",
		},
		{
			name:  "browser-connected, expired an hour ago, renews (the live case)",
			f:     Facts{Now: t0, APITokenPresent: true, RecordPresent: true, Record: connectRecord(t0.Add(-time.Hour))},
			state: StateSignedIn, kind: KindBrowserConnect, renews: RenewsYes, rule: "browser-connected, renews",
		},
		{
			name:  "browser-connected, live token",
			f:     Facts{Now: t0, APITokenPresent: true, RecordPresent: true, Record: connectRecord(t0.Add(time.Hour))},
			state: StateSignedIn, kind: KindBrowserConnect, renews: RenewsYes, rule: "browser-connected, renews",
		},
		{
			name: "browser-connected without renewal terms, expired: the next call tries (review L4)",
			f: Facts{
				Now: t0, APITokenPresent: true, RecordPresent: true,
				Record: Record{Kind: KindBrowserConnect, ExpiresAt: t0.Add(-time.Minute)},
			},
			state: StateSignedIn, kind: KindBrowserConnect, renews: RenewsUnknown, rule: "token stored",
		},
		{
			name: "browser-connected record wins over left-over WorkOS material (review M2)",
			f: Facts{
				Now: t0, APITokenPresent: true, WorkOSRefreshPresent: true, RecordPresent: true,
				Record: Record{Kind: KindBrowserConnect, ExpiresAt: t0.Add(-time.Minute)},
			},
			state: StateSignedIn, kind: KindBrowserConnect, renews: RenewsUnknown, rule: "token stored",
		},
		{
			name: "dev token, expired",
			f: Facts{
				Now: t0, APITokenPresent: true, RecordPresent: true,
				Record: Record{Kind: KindDevToken, ExpiresAt: t0.Add(-time.Second)},
			},
			state: StateExpired, kind: KindDevToken, renews: RenewsNo, rule: "expired, nothing renews it",
		},
		{
			name: "dev token, live",
			f: Facts{
				Now: t0, APITokenPresent: true, RecordPresent: true,
				Record: Record{Kind: KindDevToken, ExpiresAt: t0.Add(time.Minute)},
			},
			state: StateSignedIn, kind: KindDevToken, renews: RenewsNo, rule: "token stored",
		},
		{
			name:  "token stored with no record: unknown kind, never guessed",
			f:     Facts{Now: t0, APITokenPresent: true},
			state: StateSignedIn, kind: KindUnknown, renews: RenewsUnknown, rule: "token stored",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := Derive(tc.f)
			if v.State != tc.state || v.Kind != tc.kind || v.Renews != tc.renews || v.Ended != tc.ended || v.Rule != tc.rule {
				t.Fatalf("Derive = {state %q kind %q renews %q ended %q rule %q}, want {%q %q %q %q %q}",
					v.State, v.Kind, v.Renews, v.Ended, v.Rule, tc.state, tc.kind, tc.renews, tc.ended, tc.rule)
			}
			if v.SignedIn() != (tc.state == StateSignedIn) {
				t.Fatalf("SignedIn() = %v for state %q", v.SignedIn(), v.State)
			}
		})
	}
}

// TestEveryRuleHasACase keeps TestDerive's table in step with viewRules.
func TestEveryRuleHasACase(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range []Facts{
		{Now: t0},
		{Now: t0, APITokenPresent: true, RecordPresent: true, Record: Record{Ended: EndedIdle}},
		{Now: t0, APITokenPresent: true, WorkOSRefreshPresent: true},
		{Now: t0, APITokenPresent: true, RecordPresent: true, Record: connectRecord(t0.Add(-40 * 24 * time.Hour))},
		{Now: t0, APITokenPresent: true, RecordPresent: true, Record: connectRecord(t0)},
		{Now: t0, APITokenPresent: true, RecordPresent: true, Record: Record{Kind: KindDevToken, ExpiresAt: t0}},
		{Now: t0, APITokenPresent: true},
	} {
		seen[Derive(f).Rule] = true
	}
	for _, r := range viewRules {
		if !seen[r.name] {
			t.Errorf("viewRules row %q has no case", r.name)
		}
	}
}

func TestRecordRoundTrip(t *testing.T) {
	in := Record{Kind: KindBrowserConnect, ExpiresAt: t0, Renewable: true, RenewIdleSeconds: 2592000, Ended: EndedIdle, EndedAt: t0}
	raw, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("round trip = %+v, want %+v", out, in)
	}
	if got := in.RenewableUntil(); !got.Equal(t0.Add(30 * 24 * time.Hour)) {
		t.Fatalf("RenewableUntil = %v", got)
	}
}

func TestDecodeRefusesMalformed(t *testing.T) {
	for _, raw := range []string{"", "   ", "{", "[]", strings.Repeat("x", maxRecordBytes+1)} {
		if _, err := Decode(raw); !errors.Is(err, ErrMalformedRecord) {
			t.Errorf("Decode(%.20q) err = %v, want ErrMalformedRecord", raw, err)
		}
	}
}

func TestEveryEndedReasonHasText(t *testing.T) {
	for _, e := range []Ended{EndedMachineDisconnected, EndedAccountSuspended, EndedAccountClosed, EndedIdle, EndedSignedOut, EndedNotRenewable} {
		if e.Text() == "" || !e.Known() {
			t.Errorf("reason %q has no text", e)
		}
	}
	if Ended("from_the_future").Known() {
		t.Error("an unknown reason reads as known")
	}
	if !EndedNone.Known() || EndedNone.Text() != "" {
		t.Error("EndedNone must be known with no text")
	}
}

func TestRecoveryNeverPointsABrowserSignInAtCloudLogin(t *testing.T) {
	for _, k := range []Kind{KindBrowserConnect, KindUnknown, Kind("future")} {
		if strings.Contains(Recovery(k), "cloud login") {
			t.Errorf("Recovery(%q) = %q points at observer cloud login", k, Recovery(k))
		}
	}
	if !strings.Contains(Recovery(KindWorkOS), "cloud login") {
		t.Errorf("Recovery(workos) = %q", Recovery(KindWorkOS))
	}
}

// TestRecordBelongsTo (review M3): a record is bound to the token it was
// written beside; another token, or no fingerprint, is not a match.
func TestRecordBelongsTo(t *testing.T) {
	r := Record{Kind: KindBrowserConnect, TokenFP: TokenFingerprint("tok-new")}
	if !r.BelongsTo("tok-new") {
		t.Fatal("the record does not belong to its own token")
	}
	for _, other := range []string{"tok-old", ""} {
		if r.BelongsTo(other) {
			t.Fatalf("the record belongs to %q", other)
		}
	}
	if (Record{Kind: KindBrowserConnect}).BelongsTo("tok-new") {
		t.Fatal("a record with no fingerprint belongs to a token")
	}
	if fp := TokenFingerprint("tok-new"); len(fp) != 16 || strings.Contains(fp, "tok") {
		t.Fatalf("fingerprint %q is not a short one-way digest", fp)
	}
	// It survives the stored encoding.
	raw, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(raw)
	if err != nil || !back.BelongsTo("tok-new") {
		t.Fatalf("decoded record lost its token binding: %+v, %v", back, err)
	}
}
