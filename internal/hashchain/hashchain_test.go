package hashchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

const testDomain = "sbo-test-row-v1"

// row is a test record: what a caller would encode.
type row struct {
	id    string
	usd   float64
	count int64
}

func (r row) canonical(seq int64) []byte {
	return NewEncoder(testDomain).Str("id", r.id).Float("usd", r.usd).Int("count", r.count).Int("seq", seq).Bytes()
}

// build chains rows from org's genesis the way a single writer does.
func build(org string, rows ...row) []Entry {
	prev := Genesis(testDomain, org)
	out := make([]Entry, 0, len(rows))
	for i, r := range rows {
		seq := int64(i + 1)
		c := r.canonical(seq)
		h := Link(prev, c)
		out = append(out, Entry{Seq: seq, PrevHash: prev, RowHash: h, Canonical: c})
		prev = h
	}
	return out
}

func sample() []row {
	return []row{{"a", 0.25, 1}, {"b", 1.5, 2}, {"c", 0, 3}, {"d", 12.125, 4}}
}

func TestEncoderIsLengthPrefixedAndUnambiguous(t *testing.T) {
	a := NewEncoder("d").Str("x", "ab").Str("y", "c").Bytes()
	b := NewEncoder("d").Str("x", "a").Str("y", "bc").Bytes()
	if bytes.Equal(a, b) {
		t.Fatal("two different field splits encode the same bytes")
	}
	got := string(NewEncoder("dom").Str("k", "v\nw").Int("n", -3).Unix("t", time.Time{}).Unix("u", time.Unix(5, 0)).Bytes())
	want := "dom\nk=3:v\nw\nn=2:-3\nt=0:\nu=1:5\n"
	if got != want {
		t.Fatalf("encoding = %q, want %q", got, want)
	}
}

func TestGenesisIsPerOrgAndPerDomain(t *testing.T) {
	if bytes.Equal(Genesis(testDomain, "org1"), Genesis(testDomain, "org2")) {
		t.Fatal("two orgs share a genesis hash")
	}
	if bytes.Equal(Genesis("d1", "org1"), Genesis("d2", "org1")) {
		t.Fatal("two domains share a genesis hash")
	}
}

func TestLinkOrders(t *testing.T) {
	prev, c := []byte("prev"), []byte("canonical")
	want := sha256.Sum256([]byte("prevcanonical"))
	if !bytes.Equal(Link(prev, c), want[:]) {
		t.Fatal("Link is not SHA-256(prev || canonical)")
	}
	want2 := sha256.Sum256([]byte("canonicalprev"))
	if !bytes.Equal(LinkCanonicalFirst(prev, c), want2[:]) {
		t.Fatal("LinkCanonicalFirst is not SHA-256(canonical || prev)")
	}
}

// TestChainDetectsTamper: an intact chain verifies; an edit, a delete, a
// reorder, an insertion and a re-linked forgery are each reported at the
// first broken seq.
func TestChainDetectsTamper(t *testing.T) {
	org := "org1"
	g := Position{Seq: 0, Hash: Genesis(testDomain, org)}
	intact := build(org, sample()...)
	if res := Verify(g, intact, Link); !res.OK() || res.Records != 4 || res.Head.Seq != 4 {
		t.Fatalf("intact chain: %+v", res)
	}
	cases := []struct {
		name    string
		mutate  func([]Entry) []Entry
		wantSeq int64
		reason  string
	}{
		{"edit a column", func(e []Entry) []Entry {
			e[1].Canonical = row{"b", 1.6, 2}.canonical(2)
			return e
		}, 2, "altered"},
		{"delete a row", func(e []Entry) []Entry { return append(e[:1:1], e[2:]...) }, 3, "deleted"},
		{"reorder two rows", func(e []Entry) []Entry {
			e[1], e[2] = e[2], e[1]
			return e
		}, 3, "reordered"},
		{"edit and relink the edited row only", func(e []Entry) []Entry {
			e[1].Canonical = row{"b", 9, 2}.canonical(2)
			e[1].RowHash = Link(e[1].PrevHash, e[1].Canonical)
			return e
		}, 3, "prev_hash"},
		{"break prev_hash", func(e []Entry) []Entry {
			e[2].PrevHash = bytes.Repeat([]byte{1}, HashSize)
			return e
		}, 3, "prev_hash"},
		{"unencodable row", func(e []Entry) []Entry {
			e[0].Canonical = nil
			return e
		}, 1, "encoded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := tc.mutate(build(org, sample()...))
			res := Verify(g, entries, Link)
			if res.OK() {
				t.Fatal("tamper not detected")
			}
			if res.Fault.Seq != tc.wantSeq || !strings.Contains(res.Fault.Reason, tc.reason) {
				t.Fatalf("fault = %+v, want seq %d with %q", *res.Fault, tc.wantSeq, tc.reason)
			}
			if !errors.Is(*res.Fault, ErrTamper) {
				t.Fatal("fault does not wrap ErrTamper")
			}
		})
	}
}

func TestVerifyFromAnchorPositionSkipsThePrefix(t *testing.T) {
	entries := build("org1", sample()...)
	from := Position{Seq: 2, Hash: entries[1].RowHash}
	if res := Verify(from, entries[2:], Link); !res.OK() || res.Records != 2 || res.Head.Seq != 4 {
		t.Fatalf("walk from seq 2: %+v", res)
	}
	if res := Verify(from, entries[3:], Link); res.OK() {
		t.Fatal("a hole right after the anchor verified")
	}
	if res := Verify(from, nil, Link); !res.OK() || res.Head.Seq != 2 {
		t.Fatalf("empty walk: %+v", res)
	}
}

func TestVerifyWithCanonicalFirstOrder(t *testing.T) {
	org := "org1"
	prev := Genesis(testDomain, org)
	c := row{"a", 1, 1}.canonical(1)
	e := Entry{Seq: 1, PrevHash: prev, RowHash: LinkCanonicalFirst(prev, c), Canonical: c}
	if res := Verify(Position{Hash: prev}, []Entry{e}, LinkCanonicalFirst); !res.OK() {
		t.Fatalf("canonical-first chain: %+v", res)
	}
	if res := Verify(Position{Hash: prev}, []Entry{e}, Link); res.OK() {
		t.Fatal("a canonical-first chain verified under Link")
	}
}

// TestAnchorVerifiesOffline: an anchor verifies with only its fields and the
// public key, and any change to a signed field (or another key) fails.
func TestAnchorVerifiesOffline(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	pub, _ := key.Public().(ed25519.PublicKey)
	entries := build("org1", sample()...)
	at := time.Date(2026, 11, 26, 10, 0, 0, 999, time.UTC)
	a, err := SignAnchor(testDomain, key, "org1", 3, entries[2].RowHash, at)
	if err != nil {
		t.Fatal(err)
	}
	if !a.SignedAt.Equal(at.Truncate(time.Second)) || !bytes.Equal(a.PublicKey, pub) {
		t.Fatalf("anchor = %+v", a)
	}
	if !VerifyAnchor(testDomain, a, pub) {
		t.Fatal("a fresh anchor does not verify")
	}
	// The anchor starts a walk that needs no earlier row.
	if res := Verify(a.Position(), entries[3:], Link); !res.OK() {
		t.Fatalf("walk from the anchor: %+v", res)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	mutations := map[string]func(Anchor) Anchor{
		"seq":       func(a Anchor) Anchor { a.Seq++; return a },
		"row hash":  func(a Anchor) Anchor { a.RowHash = entries[1].RowHash; return a },
		"org":       func(a Anchor) Anchor { a.Org = "org2"; return a },
		"signed at": func(a Anchor) Anchor { a.SignedAt = a.SignedAt.Add(time.Second); return a },
		"signature": func(a Anchor) Anchor {
			a.Signature = append([]byte(nil), a.Signature...)
			a.Signature[0] ^= 1
			return a
		},
	}
	for name, m := range mutations {
		if VerifyAnchor(testDomain, m(a), pub) {
			t.Errorf("anchor with a changed %s verified", name)
		}
	}
	if VerifyAnchor(testDomain, a, other) {
		t.Error("anchor verified under another key")
	}
	if VerifyAnchor("another-domain", a, pub) {
		t.Error("anchor verified under another domain")
	}
	if VerifyAnchor(testDomain, a, pub[:5]) {
		t.Error("anchor verified under a short key")
	}
	if _, err := SignAnchor(testDomain, key[:10], "org1", 1, nil, at); !errors.Is(err, ErrBadKey) {
		t.Fatalf("short key: err = %v", err)
	}
}
