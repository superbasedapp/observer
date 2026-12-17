package seccloudapinet

import (
	"slices"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/seccloudapi"
)

// TestHostsMatchTheChecker: the lane's list is the checker's, and nothing
// else is reached.
func TestHostsMatchTheChecker(t *testing.T) {
	a, b := AllowedHosts(), seccloudapi.Hosts()
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		t.Fatalf("lane hosts %v, checker hosts %v", a, b)
	}
	c, _ := New("")
	for raw, want := range map[string]bool{
		"https://api.hetzner.cloud/v1/servers":      true,
		"http://api.hetzner.cloud/v1/servers":       false,
		"https://api.hetzner.cloud:8443/v1/servers": false,
		"https://user:pw@api.scaleway.com/x":        false,
		"https://evil.example/api.hetzner.cloud":    false,
		"http://127.0.0.1:9000/v1/servers":          false,
	} {
		if c.Allowed(raw) != want {
			t.Errorf("%s: allowed %v", raw, !want)
		}
	}
	s, err := New("http://127.0.0.1:9000")
	if err != nil || !s.Allowed("http://127.0.0.1:9000/v1/servers") || s.Allowed("https://api.hetzner.cloud/v1/servers") {
		t.Fatal("a stand-in client reaches only its stand-in")
	}
	if _, err := New("https://203.0.113.1"); err == nil {
		t.Fatal("a stand-in off this machine was taken")
	}
}
