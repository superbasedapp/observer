package main

import (
	"strings"
	"testing"
)

// TestCentralBillingNotBuilt: a build without central billing treats unset
// (or blank) as off and refuses a set SBCI_CENTRAL_BILLING_URL rather than
// silently ignoring it.
func TestCentralBillingNotBuilt(t *testing.T) {
	for _, tc := range []struct {
		url    string
		refuse bool
	}{
		{"", false},
		{"  ", false},
		{"/", false},
		{"https://billing.example", true},
	} {
		err := centralBillingNotBuilt(func(k string) string {
			if k == envCentralBillingURL {
				return tc.url
			}
			return ""
		})
		if (err != nil) != tc.refuse || (err != nil && !strings.Contains(err.Error(), "this build does not include")) {
			t.Errorf("%q: %v", tc.url, err)
		}
	}
}
