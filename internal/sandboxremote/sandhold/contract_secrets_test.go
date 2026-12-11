package sandhold

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// contract_secrets_test.go checks the secrets client (secrets.go) and the
// profile view's secret links against SandHold's contract vectors secret-*,
// secrets, profile-secret-* and sandbox-create-secrets (2026-12-02).

func TestContractSecrets(t *testing.T) {
	ctx := context.Background()
	list, err := contractNode(t, loadVector(t, "secrets")).ListSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Secret{}
	for _, s := range list {
		byName[s.Name] = s
	}
	gh, plain := byName["GH_TOKEN"], byName["PLAIN_NOTE"]
	if !gh.Bound || len(gh.Hosts) != 2 || !strings.Contains(gh.HostsWords(), "bound to github.com, api.github.com") {
		t.Fatalf("GH_TOKEN: %+v", gh)
	}
	if plain.Bound || !strings.Contains(plain.HostsWords(), "plain") {
		t.Fatalf("PLAIN_NOTE: %+v", plain)
	}
	s, err := contractNode(t, loadVector(t, "secret-get")).GetSecret(ctx, "GH_TOKEN")
	if err != nil || !s.Bound || s.UpdatedBy != "root" {
		t.Fatalf("get: %+v %v", s, err)
	}
}

func TestContractSecretPut(t *testing.T) {
	ctx := context.Background()
	s, err := contractNode(t, loadVector(t, "secret-put")).PutSecret(ctx, "GH_TOKEN", "ghp_contract-not-real", []string{"github.com", "api.github.com"}, false)
	if err != nil || !s.Bound || len(s.Hosts) != 2 || s.Warning != "" {
		t.Fatalf("put: %+v %v", s, err)
	}
	s, err = contractNode(t, loadVector(t, "secret-put-plain")).PutSecret(ctx, "PLAIN_NOTE", "not-a-real-value", nil, true)
	if err != nil || s.Bound || !strings.Contains(s.Warning, "real value") {
		t.Fatalf("plain: %+v %v", s, err)
	}
	// The client refuses neither and both before asking the node.
	if _, err := NewClient("http://127.0.0.1:1", "").PutSecret(ctx, "X", "v", nil, false); err == nil || !strings.Contains(err.Error(), "say which hosts") {
		t.Fatalf("no hosts: %v", err)
	}
	if _, err := NewClient("http://127.0.0.1:1", "").PutSecret(ctx, "X", "v", []string{"a.example"}, true); err == nil {
		t.Fatal("hosts and plain together were sent")
	}
	if _, err := NewClient("http://127.0.0.1:1", "").PutSecret(ctx, "X", "v", []string{"https://a.example/"}, false); err == nil {
		t.Fatal("a URL was taken for a host")
	}
	var ae *APIError
	_, err = contractNode(t, loadVector(t, "secret-put-hosts-required")).PutSecret(ctx, "GH_TOKEN", "ghp_contract-not-real", nil, true)
	// The vector's request has no plain; the client sends plain true, and
	// the node's refusal (as replayed) still reads as the code.
	if !errors.As(err, &ae) || ae.Code != CodeSecretHostsRequired || ae.Fix == "" {
		t.Fatalf("hosts required: %v", err)
	}
	_, err = contractNode(t, loadVector(t, "secret-put-member")).PutSecret(ctx, "GH_TOKEN", "x", []string{"github.com"}, false)
	if !errors.As(err, &ae) || ae.Code != "org_admin_only" {
		t.Fatalf("member: %v", err)
	}
	if err := contractNode(t, loadVector(t, "secret-delete")).DeleteSecret(ctx, "FAR_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient("http://127.0.0.1:1", "").GetSecret(ctx, "../x"); err == nil {
		t.Fatal("a bad name went into a path")
	}
}

func TestContractProfileSecretLinks(t *testing.T) {
	ctx := context.Background()
	v := loadVector(t, "profile-secret-links")
	p, err := contractNode(t, v).SaveProfile(ctx, "linked", ProfileSave{Setup: ProfileSetup{Isolation: "shielded", Network: &CreateNetwork{Allow: []string{"pypi.org"}}, Secrets: []string{"GH_TOKEN", "PLAIN_NOTE"}}, About: "GitHub access"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.SecretLinks) != 2 || !p.SecretLinks[0].Bound || p.SecretLinks[1].Bound || !strings.Contains(p.SecretLinks[1].Words(), "plain") {
		t.Fatalf("links: %+v", p.SecretLinks)
	}
	if p.Network == nil || p.Network.Mode != NetworkLimited || len(p.Network.Allow) != 3 || len(p.Network.FromSecrets["GH_TOKEN"]) != 2 {
		t.Fatalf("network: %+v", p.Network)
	}
	if w := p.Network.Words(); !strings.Contains(w, "pypi.org, github.com, api.github.com") || !strings.Contains(w, "GH_TOKEN -> github.com, api.github.com") {
		t.Fatalf("network words: %q", w)
	}
	if len(p.Warnings) == 0 || !strings.Contains(p.Warnings[0], "PLAIN_NOTE") || !strings.Contains(p.StartNote, "cold") {
		t.Fatalf("warnings %q, start note %q", p.Warnings, p.StartNote)
	}
	var ae *APIError
	_, err = contractNode(t, loadVector(t, "profile-secret-beyond-ceiling")).SaveProfile(ctx, "far", ProfileSave{Setup: ProfileSetup{Secrets: []string{"FAR_KEY"}}}, "")
	if !errors.As(err, &ae) || ae.Code != CodeSecretHostsBeyondCeiling || !strings.Contains(ae.Msg, "FAR_KEY") {
		t.Fatalf("beyond ceiling: %v", err)
	}
}

func TestContractCreateWithSecrets(t *testing.T) {
	// The vector names the profile as "profile"; Observer's create sends
	// "template" (every node knows it), so the answer is read through Do.
	var sb Sandbox
	err := contractNode(t, loadVector(t, "sandbox-create-secrets")).Do(context.Background(), "POST", "/v1/sandboxes", map[string]string{"profile": "linked"}, &sb)
	if err != nil {
		t.Fatal(err)
	}
	if len(sb.Allow) != 3 || len(sb.AllowFromSecrets["GH_TOKEN"]) != 2 || len(sb.Warnings) == 0 {
		t.Fatalf("create: allow %v from %v warnings %v", sb.Allow, sb.AllowFromSecrets, sb.Warnings)
	}
	derived := &ProfileNetwork{Mode: NetworkLimited, Allow: []string{"pypi.org", "github.com", "api.github.com"}}
	if err := CheckDerivedGot(derived, sb); err != nil {
		t.Fatal(err)
	}
	if err := CheckProfileGot(ProfileSetup{Secrets: []string{"GH_TOKEN"}}, sb); err != nil {
		t.Fatalf("a profile with only secrets is limited: %v", err)
	}
	narrow := &ProfileNetwork{Mode: NetworkLimited, Allow: []string{"pypi.org"}}
	if err := CheckDerivedGot(narrow, sb); err == nil || !strings.Contains(err.Error(), "github.com") {
		t.Fatalf("a host beyond the derived network: %v", err)
	}
	if err := CheckDerivedGot(nil, sb); err != nil {
		t.Fatal(err)
	}
}
