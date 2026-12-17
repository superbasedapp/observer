//go:build !sbo_omit_security

package dashboard

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// TestAPITestBaseRefusesObserversOwnPorts: the plan and the launch read the base
// address through apitestBase, which refuses a port Observer itself listens on (a
// port the daemon reports through the seam, or the proxy port the dashboard was
// given) with its own code, and leaves another port and the older refusals as
// they were.
func TestAPITestBaseRefusesObserversOwnPorts(t *testing.T) {
	s := &Server{opts: dashapi.Options{ProxyPort: 8820}}
	seam := &dashapi.APITest{OwnPorts: func() []int { return []int{8081, 4318} }}
	cases := []struct {
		name string
		seam *dashapi.APITest
		base string
		code string
	}{
		{"the dashboard's port, from the seam", seam, "http://127.0.0.1:8081", secassessapi.CodeBaseObserver},
		{"a receiver's port, by name", seam, "http://localhost:4318/v1", secassessapi.CodeBaseObserver},
		{"the proxy port the dashboard was given", seam, "http://127.0.0.1:8820", secassessapi.CodeBaseObserver},
		{"the proxy port with no seam ports", &dashapi.APITest{}, "http://[::1]:8820", secassessapi.CodeBaseObserver},
		{"the person's own app", seam, "http://127.0.0.1:8080", ""},
		{"no seam", nil, "http://127.0.0.1:8080", ""},
		{"not this machine, still the older refusal", seam, "http://example.com:8081", secassessapi.CodeNotLoopback},
		{"no port, still the older refusal", seam, "http://127.0.0.1", secassessapi.CodeBaseNoPort},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, ref := s.apitestBase(c.seam, c.base)
			switch {
			case c.code == "" && ref != nil:
				t.Fatalf("%s refused: %+v", c.base, ref)
			case c.code != "" && (ref == nil || ref.Code != c.code || ref.Words == ""):
				t.Fatalf("%s: refusal %+v, want %s with words", c.base, ref, c.code)
			}
		})
	}
}
