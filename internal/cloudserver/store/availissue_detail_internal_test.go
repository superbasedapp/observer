package store

import (
	"strings"
	"testing"
)

// TestCleanIssueDetail pins how a failed issue request's detail is stored
// (cloud 0165): printable characters, runs of spaces folded, bounded.
func TestCleanIssueDetail(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, in, want string }{
		{"empty", "", ""},
		{"plain", "signer build 1.47.0 (f0ffb9ba0f12), worker build 1.48.0 (3f2a9c000000)", "signer build 1.47.0 (f0ffb9ba0f12), worker build 1.48.0 (3f2a9c000000)"},
		{"controls", "a\n\tb\x00\x1bc  ", "a b c"},
		{"leading spaces", "   x", "x"},
		{"long", strings.Repeat("é", 600), strings.Repeat("é", MaxIssueErrorDetail)},
	}
	for _, tc := range cases {
		if got := cleanIssueDetail(tc.in); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
