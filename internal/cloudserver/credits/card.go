package credits

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Card fingerprint kinds, as the feed's card.saved event names them.
const (
	FingerprintTest   = "test"
	FingerprintPaddle = "paddle"
)

// TestCardFingerprint is a test card number's fingerprint: the same on
// every node and in every account (SandHold's TestCardFingerprint, so a
// test card claimed at a node and here is one card).
func TestCardFingerprint(number string) string {
	sum := sha256.Sum256([]byte("sandhold-test-card:" + number))
	return "fp_test_" + hex.EncodeToString(sum[:12])
}

// PaddleCardFingerprint is the fingerprint of a card Paddle saved. Paddle
// exposes no card fingerprint, so it is derived from brand, last four and
// expiry: weak (two cards can share it, a reissued card does not), which
// the design records as CREDITS-8 and open question 2.
func PaddleCardFingerprint(brand, last4 string, expMonth, expYear int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("sbci-paddle-card-v1:%s|%s|%02d/%04d", strings.ToLower(brand), last4, expMonth, expYear)))
	return "fp_pdl_" + hex.EncodeToString(sum[:12])
}

// TestCardBrand is a test card number's brand by its prefix.
func TestCardBrand(number string) string {
	switch {
	case strings.HasPrefix(number, "4"):
		return "visa"
	case strings.HasPrefix(number, "5"), strings.HasPrefix(number, "2"):
		return "mastercard"
	case strings.HasPrefix(number, "34"), strings.HasPrefix(number, "37"):
		return "amex"
	}
	return "card"
}

// NormalizeCardNumber strips spaces and dashes from a test card number and
// refuses anything that is not 12 to 19 digits.
func NormalizeCardNumber(s string) (string, bool) {
	n := strings.NewReplacer(" ", "", "-", "").Replace(s)
	if len(n) < 12 || len(n) > 19 {
		return "", false
	}
	for i := 0; i < len(n); i++ {
		if n[i] < '0' || n[i] > '9' {
			return "", false
		}
	}
	return n, true
}
