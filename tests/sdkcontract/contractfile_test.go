package sdkcontract

import (
	"os"
	"path/filepath"
	"testing"
)

// contractFile reads one SDK contract fixture from sdk/contract. It lives in
// its own file because the public tree drops admission_seam_test.go (it
// imports the private tools/sdkverdictgen/gen) while public tests such as
// machine_admission_test.go read the same fixtures.
func contractFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "sdk", "contract", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return raw
}
