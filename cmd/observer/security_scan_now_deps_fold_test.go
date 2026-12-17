//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import "testing"

func TestFoldDriverOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want string
	}{
		{"none", nil, "clean"},
		{"scalibr clean, osv missing", []string{"clean", "not_scanned"}, "clean"},
		{"osv missing first, scalibr findings", []string{"not_scanned", "findings"}, "findings"},
		{"neither ran", []string{"not_scanned", "not_scanned"}, "not_scanned"},
		{"failed driver wins", []string{"failed", "not_scanned"}, "failed"},
		{"worst of ran", []string{"clean", "unknown", "findings"}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := foldDriverOutcomes(tc.in); got != tc.want {
				t.Fatalf("foldDriverOutcomes(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
