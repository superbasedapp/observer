package hashchain

import (
	"errors"
	"testing"
)

// TestDecodeRoundTrip (lane W2-AUDIT2): Decode reads back exactly the fields
// an Encoder wrote, values with newlines, equals signs and colons included,
// and refuses bytes that are not an encoding.
func TestDecodeRoundTrip(t *testing.T) {
	b := NewEncoder("dom").Str("a", "x=1:\ny").Int("n", -7).Str("empty", "").Bytes()
	domain, fields, err := Decode(b)
	if err != nil || domain != "dom" || len(fields) != 3 {
		t.Fatalf("Decode = %q %v %v", domain, fields, err)
	}
	if v, ok := Lookup(fields, "a"); !ok || v != "x=1:\ny" {
		t.Fatalf("a = %q", v)
	}
	if v, _ := Lookup(fields, "n"); v != "-7" {
		t.Fatalf("n = %q", v)
	}
	if _, ok := Lookup(fields, "missing"); ok {
		t.Fatal("a missing field was found")
	}
	for _, bad := range []string{"", "dom", "dom\na=5:xy\n", "dom\na=x:1\n", "dom\n=1:x\n", "dom\na=1:xy"} {
		if _, _, err := Decode([]byte(bad)); !errors.Is(err, ErrBadEncoding) {
			t.Errorf("%q decoded", bad)
		}
	}
}
