package sandhold

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestBoxPostureReadsTheNodeBack pins the read-back the box assessment relies on: the
// network word and isolation class come from the node's own answer for the running
// sandbox, a word the node did not send or one Observer does not know reads as not
// reported (never a default), and a sandbox that is gone is ErrNotFound.
func TestBoxPostureReadsTheNodeBack(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		network string
		iso     vocab.IsoClass
		wantErr error
	}{
		{"none and vault", 200, `{"id":"sb1","state":"Running","isolation":"vault","network":"none"}`, "none", vocab.ClassHWVM, nil},
		{"open and shielded", 200, `{"id":"sb1","state":"Running","isolation":"shielded","network":"open"}`, "open", vocab.ClassContainer, nil},
		{"limited", 200, `{"id":"sb1","state":"Running","isolation":"sealed","network":"limited"}`, "limited", vocab.ClassUserspaceKernel, nil},
		{"nothing reported", 200, `{"id":"sb1","state":"Running"}`, "", "", nil},
		{"an unknown word", 200, `{"id":"sb1","state":"Running","isolation":"fortress","network":"mesh"}`, "", "", nil},
		{"gone", 404, `{"error":"no such sandbox"}`, "", "", sandboxremote.ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/sandboxes/sb1" {
					t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			b, err := NewBox(srv.URL, "test-key")
			if err != nil {
				t.Fatal(err)
			}
			var pr sandboxremote.PostureReader = b
			got, err := pr.Posture(context.Background(), "sb1")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Network != tc.network || got.Isolation != tc.iso || got.HostsKnown {
				t.Fatalf("got %+v, want network %q iso %q and hosts not known", got, tc.network, tc.iso)
			}
		})
	}
}
