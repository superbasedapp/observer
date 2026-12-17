//go:build !sbo_omit_security

package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestSubjectNameLeavesOnlyUnderFullContent: a subject's finding always
// carries its kind and hash to the organization; its name (a server alias,
// an image file) only under the full-content rule.
func TestSubjectNameLeavesOnlyUnderFullContent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC()
	const root = "4b1c0ffee0000000000000000000000000000000000000000000000000000001"
	for _, c := range []struct {
		name  string
		share ShareOptions
		raw   bool
	}{
		{"metadata only", ShareOptions{}, false},
		{"full content", ShareOptions{FullContent: true}, true},
		{"enterprise grant", ShareOptions{EnterpriseGranted: true}, true},
	} {
		s, _ := newTestStore(t)
		if err := s.UpsertSecSubject(ctx, SecSubject{RootHash: root, Kind: "host", ID: "m1", Label: "prod-db-7"}, now, now); err != nil {
			t.Fatal(err)
		}
		f := secFinding(root, "k1")
		if _, _, err := s.UpsertSecFinding(ctx, f, now); err != nil {
			t.Fatal(err)
		}
		s.SetSecurityOrgProviders(secOrgProviders(s, SecurityShare{Level: "findings"}))
		b, err := s.SelectUnpushedSince(ctx, PushCursor{}, 1<<20, "org", "dev@x", c.share, ScopeOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(b.SecurityFindings) != 1 {
			t.Fatalf("%s: findings %d", c.name, len(b.SecurityFindings))
		}
		got := b.SecurityFindings[0]
		if got.SubjectKind != "host" || got.SubjectHash != SecuritySubjectRef(root) {
			t.Errorf("%s: subject kind/hash = %q %q", c.name, got.SubjectKind, got.SubjectHash)
		}
		wire, _ := json.Marshal(b)
		if has := strings.Contains(string(wire), "prod-db-7"); has != c.raw {
			t.Errorf("%s: name on the wire = %v, want %v", c.name, has, c.raw)
		}
	}
}
