package orgcontract

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// The signed owner_managed grant field (POLICY-OWNER-1, docs/policy-families.md):
// the one copy of "this organization is the developer's own" a node may act
// on. It is presence-versioned like initial_components and offered only to a
// node that advertised EnrolCapabilityOwnerManaged.

// TestSigningMessageByteIdenticalWithoutOwnerManaged is the compat golden: a
// grant that does not state owner_managed signs the pre-field bytes, so no
// stored grant stops verifying.
func TestSigningMessageByteIdenticalWithoutOwnerManaged(t *testing.T) {
	g := goldenGrant()
	if got := hex.EncodeToString(EnrolmentGrantSigningMessage(g)); got != goldenConsentFreeSigningMessage {
		t.Fatalf("grant without owner_managed = %s, want golden %s", got, goldenConsentFreeSigningMessage)
	}
	g.OwnerManaged = true
	if hex.EncodeToString(EnrolmentGrantSigningMessage(g)) == goldenConsentFreeSigningMessage {
		t.Fatal("owner_managed is not bound into the signing message")
	}
	// False marshals no key, so an older agent decodes the grant it always did.
	g.OwnerManaged = false
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "owner_managed") {
		t.Fatalf("false marshalled a key: %s", raw)
	}
}

// TestOwnerManagedBinding: the flag cannot be added to, or removed from, a
// signed grant.
func TestOwnerManagedBinding(t *testing.T) {
	pub, priv := newKey(t)
	team := goldenGrant()
	team.Signature = SignEnrolmentGrant(priv, team)
	owner := goldenGrant()
	owner.OwnerManaged = true
	owner.Signature = SignEnrolmentGrant(priv, owner)
	cases := []struct {
		name string
		g    EnrolmentGrant
		flip bool
		ok   bool
	}{
		{"a signed team grant verifies", team, false, true},
		{"a signed owner grant verifies", owner, false, true},
		{"adding owner_managed to a team grant is tampering", team, true, false},
		{"removing owner_managed from an owner grant is tampering", owner, true, false},
	}
	for _, tc := range cases {
		g := tc.g
		if tc.flip {
			g.OwnerManaged = !g.OwnerManaged
		}
		if err := VerifyEnrolmentGrant(g, pub); (err == nil) != tc.ok {
			t.Errorf("%s: verify err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// TestGrantForNodeOwnerManaged: the server offers the flag only to a node
// that can verify it; an older node gets the pre-field grant (a team, which
// asks), never a grant it would fail to verify.
func TestGrantForNodeOwnerManaged(t *testing.T) {
	g := goldenGrant()
	g.OwnerManaged = true
	if got := GrantForNode(g, nil); got.OwnerManaged {
		t.Fatal("a node without the capability was offered owner_managed")
	}
	if got := GrantForNode(g, []string{EnrolCapabilityInitialComponents}); got.OwnerManaged {
		t.Fatal("another capability unlocked owner_managed")
	}
	if got := GrantForNode(g, []string{" " + EnrolCapabilityOwnerManaged + " "}); !got.OwnerManaged {
		t.Fatal("a node with the capability lost owner_managed")
	}
}

// TestVerifyStoredGrantOwnerManaged: the stored copy re-verifies with the
// flag, a database edit that adds it does not, and a replacement row (whose
// signature never covers the field) that states it is refused.
func TestVerifyStoredGrantOwnerManaged(t *testing.T) {
	pub, priv, g, doc := storedGrantFixture(t)
	g.OwnerManaged = true
	g.Signature = SignEnrolmentGrant(priv, g)
	owner := doc
	owner.OwnerManaged, owner.Signature = true, g.Signature
	if err := VerifyStoredGrant(owner, pub); err != nil {
		t.Fatalf("signed owner row: %v", err)
	}
	stripped := owner
	stripped.OwnerManaged = false
	if err := VerifyStoredGrant(stripped, pub); err == nil {
		t.Fatal("an owner row with the flag removed still verified")
	}
	added := doc
	added.OwnerManaged = true
	if err := VerifyStoredGrant(added, pub); err == nil {
		t.Fatal("a team row with owner_managed added in the database verified")
	}
	r := GrantReplacement{
		OrgID: doc.OrgID, OrgServerURL: doc.OrgServerURL, KeyPinSHA256: doc.KeyPinSHA256,
		Generation: 1, Authority: doc.Authority, GrantedAt: doc.GrantedAt, ExpiresAt: doc.ExpiresAt,
	}
	r.Signature = SignGrantReplacement(priv, r)
	repl := StoredGrantDocument{
		OrgID: r.OrgID, OrgServerURL: r.OrgServerURL, KeyPinSHA256: r.KeyPinSHA256,
		Authority: r.Authority, GrantedAt: r.GrantedAt, ExpiresAt: r.ExpiresAt,
		Signature: r.Signature, ReplacementGeneration: 1,
	}
	if err := VerifyStoredGrant(repl, pub); err != nil {
		t.Fatalf("signed replacement row: %v", err)
	}
	repl.OwnerManaged = true
	if err := VerifyStoredGrant(repl, pub); err == nil {
		t.Fatal("a replacement row stating owner_managed verified")
	}
}
