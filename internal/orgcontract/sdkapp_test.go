package orgcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSDKAppSubject pins the subject spelling and the canonical service.
func TestSDKAppSubject(t *testing.T) {
	cases := []struct{ service, env, want string }{
		{"checkout", "", "sdk-app:checkout|"},
		{"  Checkout ", "", "sdk-app:checkout|"},
		{"CHECKOUT", "env_Prod1", "sdk-app:checkout|env_Prod1"},
		{"checkout", "  env_1 ", "sdk-app:checkout|env_1"},
		{"", "", "sdk-app:|"},
	}
	for _, c := range cases {
		if got := SDKAppSubject(c.service, c.env); got != c.want {
			t.Errorf("SDKAppSubject(%q, %q) = %q, want %q", c.service, c.env, got, c.want)
		}
	}
}

// TestSDKAppVocabulary pins the closed vocabularies: distinct values, and
// the capability-safe lowercase spelling SDKs compare byte for byte.
func TestSDKAppVocabulary(t *testing.T) {
	for name, vals := range map[string][]string{
		"routes":   AdmissionRoutes(),
		"sources":  RouteSources(),
		"statuses": SDKPolicyStatuses(),
	} {
		seen := map[string]bool{}
		for _, v := range vals {
			if v == "" || v != strings.ToLower(v) || seen[v] {
				t.Errorf("%s: bad or repeated value %q", name, v)
			}
			seen[v] = true
		}
	}
	if got := strings.Join(AdmissionRoutes(), ","); got != "in-sdk,org,edge,both,none" {
		t.Errorf("routes = %s", got)
	}
}

// TestSDKCredentialAdditionsOmitEmpty proves the A0 additions are absent
// from an unbound mint's JSON (compat both directions) and round-trip when
// set.
func TestSDKCredentialAdditionsOmitEmpty(t *testing.T) {
	for _, v := range []any{SDKCredentialRequest{KeyID: "k"}, SDKCredentialMinted{KeyID: "k"}} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{`"service"`, `"org_policy_public_key"`} {
			if strings.Contains(string(raw), key) {
				t.Errorf("%T encodes %s when unset: %s", v, key, raw)
			}
		}
	}
	req := SDKCredentialRequest{Service: "checkout", EnvironmentID: "env_1"}
	raw, _ := json.Marshal(req)
	var back SDKCredentialRequest
	if err := json.Unmarshal(raw, &back); err != nil || back != req {
		t.Errorf("request round trip = %+v, %v", back, err)
	}
	m := SDKCredentialMinted{Service: "checkout", OrgPolicyPublicKey: "AAAA"}
	raw, _ = json.Marshal(m)
	var mb SDKCredentialMinted
	if err := json.Unmarshal(raw, &mb); err != nil || mb.Service != "checkout" || mb.OrgPolicyPublicKey != "AAAA" {
		t.Errorf("minted round trip = %+v, %v", mb, err)
	}
}

// TestSDKPolicyResponseShape pins the wire keys the SDKs read.
func TestSDKPolicyResponseShape(t *testing.T) {
	raw, err := json.Marshal(SDKPolicyResponse{APIVersion: "1", Family: "admission.input"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"api_version":"1","family":"admission.input","service":"","environment_id":"","resource":null,"sdk_required_capabilities":null,"judged":false}`
	if string(raw) != want {
		t.Errorf("got %s", raw)
	}
	raw, _ = json.Marshal(SDKLeaseRequest{Op: SDKLeaseOpAcquire, InstanceID: "0123456789abcdef"})
	if string(raw) != `{"op":"acquire","instance_id":"0123456789abcdef"}` {
		t.Errorf("lease request = %s", raw)
	}
}
