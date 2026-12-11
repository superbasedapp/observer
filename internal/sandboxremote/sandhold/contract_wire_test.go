package sandhold

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The SandHold Wire contract (testdata/contract/wire, a byte-identical copy
// of SandHold's contract/wire): the chain vectors verify here with code
// written apart from the node's, and the operator event types (ops.read,
// break-glass, grants) are in the catalogue.
func TestWireContract(t *testing.T) {
	b, err := os.ReadFile("testdata/contract/wire/vectors/chain.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PublicKey, KeyID, Head string
		Events                 []struct {
			Event     json.RawMessage
			Canonical string
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(v.PublicKey, "ed25519:"))
	pub := ed25519.PublicKey(raw)
	kid := sha256.Sum256(pub)
	if hex.EncodeToString(kid[:])[:16] != v.KeyID {
		t.Fatalf("key id %s", v.KeyID)
	}
	prev, seq := "", int64(0)
	for _, x := range v.Events {
		d := json.NewDecoder(bytes.NewReader(x.Event))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		hash, sig := m["hash"].(string), m["sig"].(string)
		for _, k := range []string{"hash", "sig", "cursor", "erased"} {
			delete(m, k)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.Encode(m)
		can := strings.TrimSuffix(buf.String(), "\n")
		if can != x.Canonical {
			t.Fatalf("canonical bytes differ:\n%s\n%s", can, x.Canonical)
		}
		sum := sha256.Sum256([]byte(can))
		if "sha256:"+hex.EncodeToString(sum[:]) != hash {
			t.Fatalf("hash of seq %v", m["seq"])
		}
		s, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, "ed25519:"))
		if !ed25519.Verify(pub, []byte(can), s) {
			t.Fatalf("signature of seq %v", m["seq"])
		}
		n, _ := m["seq"].(json.Number).Int64()
		p, _ := m["prev"].(string)
		if n != seq+1 || p != prev {
			t.Fatalf("chain broken at seq %d", n)
		}
		prev, seq = hash, n
	}
	if prev != v.Head {
		t.Fatalf("head %s, want %s", prev, v.Head)
	}
	tb, err := os.ReadFile("testdata/contract/wire/types.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{`"ops.read"`, `"ops.break_glass"`, `"ops.grant.started"`, `"ops.grant.ended"`} {
		if !bytes.Contains(tb, []byte(typ)) {
			t.Errorf("types.json lacks %s", typ)
		}
	}
}
