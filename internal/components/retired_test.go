package components

import (
	"strings"
	"testing"
)

// TestRetiredIDsAreNotRows: a retired id has a release, is never a live
// catalog row again, and the aggregate rail's id is among them (v1.49.1,
// decisions log L-476).
func TestRetiredIDsAreNotRows(t *testing.T) {
	ids := RetiredIDs()
	if len(ids) == 0 {
		t.Fatal("no retired ids; the check would be vacuous")
	}
	for _, id := range ids {
		rel, ok := Retired(id)
		if !ok || rel == "" {
			t.Errorf("%s: retired with no release", id)
		}
		if _, live := Get(id); live {
			t.Errorf("%s: retired in %s but still a catalog row", id, rel)
		}
	}
	if rel, ok := Retired("egress.aggregate-share"); !ok || rel != "v1.49.1" {
		t.Errorf("egress.aggregate-share: Retired = %q, %v; want v1.49.1, true", rel, ok)
	}
	if _, ok := Retired("guard"); ok {
		t.Error("a live row must not read as retired")
	}
	// Validate refuses a retired id that comes back as a row.
	if p := validateRows([]Component{{ID: "egress.aggregate-share", Class: ClassFeature, Binary: BinaryNode}}, nil); !containsSubstring(p, "is retired") {
		t.Errorf("Validate let a retired id back in: %v", p)
	}
}

func containsSubstring(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
