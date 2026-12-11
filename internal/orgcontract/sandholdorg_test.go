package orgcontract

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func goodSandHold() *SandboxManagedSandHoldV1 {
	allow := []string{"api.example.com", "*.pkg.example.org"}
	return &SandboxManagedSandHoldV1{
		NodeURL: "https://sandhold.example.com", Issuer: "https://org.example.com",
		MinIsolation: "userspace_kernel", NetworkAllow: &allow, NetworkStrict: true,
		MaxTimeoutSeconds: 3600, MaxLifetimeSeconds: 86400, RequireOrgConnection: true,
	}
}

func TestSandHoldRoundTrip(t *testing.T) {
	p := SandboxManagedPolicyV1{Schema: SandboxManagedSchema, HostedSandHold: goodSandHold()}
	raw, err := MarshalSandboxManagedPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSandboxManagedPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(p.HostedSandHold)
	b, _ := json.Marshal(got.HostedSandHold)
	if string(a) != string(b) {
		t.Fatalf("round trip changed the field:\n%s\n%s", a, b)
	}
	// An empty allow list is a set list (no hosts), not an absent one.
	none := []string{}
	p.HostedSandHold.NetworkAllow = &none
	raw, _ = MarshalSandboxManagedPolicy(p)
	got, err = DecodeSandboxManagedPolicy(raw)
	if err != nil || got.HostedSandHold.NetworkAllow == nil || len(*got.HostedSandHold.NetworkAllow) != 0 {
		t.Fatalf("empty list lost: %s %v", raw, err)
	}
}

func TestSandHoldForCaller(t *testing.T) {
	p := SandboxManagedPolicyV1{Schema: SandboxManagedSchema, HostedSandHold: goodSandHold()}
	if SandboxHostedSandHoldForCaller(p, []string{SandboxCapabilityOrgOpenShell}).HostedSandHold != nil {
		t.Fatal("field served without the capability")
	}
	if SandboxHostedSandHoldForCaller(p, []string{SandboxCapabilityHostedSandHold}).HostedSandHold == nil {
		t.Fatal("field withheld from a capable caller")
	}
	raw, _ := MarshalSandboxManagedPolicy(SandboxHostedSandHoldForCaller(p, nil))
	if strings.Contains(string(raw), "hosted_sandhold") {
		t.Fatalf("stripped body still names the field: %s", raw)
	}
}

func TestSandHoldValidate(t *testing.T) {
	cases := []struct {
		name string
		mut  func(s *SandboxManagedSandHoldV1)
		ok   bool
	}{
		{"good", func(*SandboxManagedSandHoldV1) {}, true},
		{"loopback http node", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "http://127.0.0.1:8080" }, true},
		{"no issuer", func(s *SandboxManagedSandHoldV1) { s.Issuer = "" }, true},
		{"issuer with path", func(s *SandboxManagedSandHoldV1) { s.Issuer = "https://org.example.com/sts" }, true},
		{"no allow list", func(s *SandboxManagedSandHoldV1) { s.NetworkAllow = nil }, true},
		{"http remote node", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "http://sandhold.example.com" }, false},
		{"node with path", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://sandhold.example.com/v1" }, false},
		{"node with query", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://sandhold.example.com?x=1" }, false},
		{"node with user", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://u@sandhold.example.com" }, false},
		{"empty node", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "" }, false},
		{"http issuer", func(s *SandboxManagedSandHoldV1) { s.Issuer = "http://org.example.com" }, false},
		{"bad class", func(s *SandboxManagedSandHoldV1) { s.MinIsolation = "strong" }, false},
		{"host with port", func(s *SandboxManagedSandHoldV1) { l := []string{"a.example.com:443"}; s.NetworkAllow = &l }, false},
		{"bare star", func(s *SandboxManagedSandHoldV1) { l := []string{"*"}; s.NetworkAllow = &l }, false},
		{"single label", func(s *SandboxManagedSandHoldV1) { l := []string{"localhost"}; s.NetworkAllow = &l }, false},
		{"duplicate host", func(s *SandboxManagedSandHoldV1) {
			l := []string{"a.example.com", "a.example.com"}
			s.NetworkAllow = &l
		}, false},
		{"node with no host", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://:8443" }, false},
		{"node in mixed case", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://SandHold.example.com" }, false},
		{"issuer in mixed case (the org server's own)", func(s *SandboxManagedSandHoldV1) { s.Issuer = "https://Org.Example.com/sts" }, true},
		{"node on an IP", func(s *SandboxManagedSandHoldV1) { s.NodeURL = "https://203.0.113.7:8443" }, true},
		{"host in mixed case", func(s *SandboxManagedSandHoldV1) { l := []string{"API.example.com"}; s.NetworkAllow = &l }, false},
		{"IPv4 literal host", func(s *SandboxManagedSandHoldV1) { l := []string{"203.0.113.7"}; s.NetworkAllow = &l }, false},
		{"IPv6 literal host", func(s *SandboxManagedSandHoldV1) { l := []string{"2001:db8::1"}; s.NetworkAllow = &l }, false},
		{"wildcard over numbers", func(s *SandboxManagedSandHoldV1) { l := []string{"*.113.7"}; s.NetworkAllow = &l }, false},
		{"digits in a name", func(s *SandboxManagedSandHoldV1) { l := []string{"api2.example.com"}; s.NetworkAllow = &l }, true},
		{"timeout too low", func(s *SandboxManagedSandHoldV1) { s.MaxTimeoutSeconds = 5 }, false},
		{"lifetime too high", func(s *SandboxManagedSandHoldV1) { s.MaxLifetimeSeconds = SandHoldOrgMaxLifetimeSeconds + 1 }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := goodSandHold()
			c.mut(s)
			err := SandboxManagedPolicyV1{Schema: SandboxManagedSchema, HostedSandHold: s}.Validate()
			if c.ok != (err == nil) {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
			if err != nil && !errors.Is(err, ErrSandboxManagedBody) {
				t.Fatalf("not a body error: %v", err)
			}
		})
	}
}
