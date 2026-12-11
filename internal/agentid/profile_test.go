package agentid

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dpop/jose"
)

// TestProfileClaims (SandHold O-9): email and name round-trip through Mint
// and VerifyFull, are omitted when empty, and an oversized or
// control-bearing value is refused at mint.
func TestProfileClaims(t *testing.T) {
	s := newSigner(t, jose.AlgEdDSA, "k")
	ring := ringOf(t, activeEntry(s, "k"))
	jwks, _ := ring.JWKS()
	rows := []struct {
		name, email, nm string
		wantErr         bool
	}{
		{"both stamped", "ada@example.com", "Ada Lovelace", false},
		{"both omitted", "", "", false},
		{"email only", "ada@example.com", "", false},
		{"email too long", strings.Repeat("a", MaxEmailBytes+1), "", true},
		{"name too long", "", strings.Repeat("n", MaxNameBytes+1), true},
		{"control in name", "", "Ada\nLovelace", true},
		{"invalid utf8 in email", "\xff@example.com", "", true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			o := mintOpts()
			o.Email, o.Name = r.email, r.nm
			tok, c, err := Mint(ring, principal(), testAud, 0, nil, o)
			if r.wantErr {
				if err == nil {
					t.Fatal("mint accepted an invalid profile claim")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Email != r.email || c.Name != r.nm {
				t.Fatalf("minted email %q name %q", c.Email, c.Name)
			}
			j, err := jose.Parse(tok, 0)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(j.Payload, &m); err != nil {
				t.Fatal(err)
			}
			for claim, want := range map[string]string{"email": r.email, "name": r.nm} {
				v, ok := m[claim]
				if ok != (want != "") || (ok && v != want) {
					t.Fatalf("payload %s = %v (present %v), want %q", claim, v, ok, want)
				}
			}
			got, err := VerifyFull(VerifyOptions{}, jwks, tok, testAud, testIss, t0.Add(time.Minute))
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if got.Email != r.email || got.Name != r.nm {
				t.Fatalf("verified email %q name %q", got.Email, got.Name)
			}
		})
	}
}
