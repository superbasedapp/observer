package sandhold

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// contract_profiles_test.go checks the profiles client (profiles.go)
// against SandHold's contract vectors profile-*, profiles, template-get.

func TestContractProfiles(t *testing.T) {
	c := contractNode(t, loadVector(t, "profiles"))
	ps, err := c.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 2 {
		t.Fatalf("profiles: %+v", ps)
	}
	var tools *Profile
	for i := range ps {
		if ps[i].Name == "tools" {
			tools = &ps[i]
		}
	}
	if tools == nil || tools.Scope != "personal" || tools.ETag == "" || tools.Version < 1 || !tools.Mine {
		t.Fatalf("tools as listed: %+v", tools)
	}
	if w := (ProfileSetup{Env: map[string]string{"A": "1"}}).Words(); !strings.Contains(w, "1 variable") || strings.Contains(w, "1 variables") {
		t.Fatalf("one variable: %q", w)
	}
	if w := tools.Setup.Words(); !strings.Contains(w, "packages jq") || !strings.Contains(w, "Shielded") {
		t.Errorf("words: %q", w)
	}
}

func TestContractProfileGetSaveEdit(t *testing.T) {
	ctx := context.Background()
	c := contractNode(t, loadVector(t, "profile-get"))
	p, err := c.GetProfile(ctx, "tools")
	if err != nil {
		t.Fatal(err)
	}
	if p.ETag != `"1"` || p.Setup.Size == nil || p.Setup.Size.Memory != "512Mi" || p.Setup.Workdir != "/workspace/app" || p.Setup.Env["MODE"] != "ci" || len(p.Setup.Packages) != 1 {
		t.Fatalf("profile: %+v", p)
	}
	save := ProfileSave{Setup: p.Setup, About: p.About}
	// A create sends If-None-Match: * (profile-save) and a taken name is
	// ErrProfileExists (profile-exists).
	if _, err := contractNode(t, loadVector(t, "profile-save")).SaveProfile(ctx, "tools", save, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := contractNode(t, loadVector(t, "profile-exists")).SaveProfile(ctx, "tools", save, ""); !errors.Is(err, ErrProfileExists) {
		t.Fatalf("exists: %v", err)
	}
	// An edit sends the ETag it read; a stale one is ErrProfileChanged
	// with the node's "reload" fix.
	got, err := contractNode(t, loadVector(t, "profile-edit")).SaveProfile(ctx, "tools", save, p.ETag)
	if err != nil || got.Version != 2 || got.ETag != `"2"` {
		t.Fatalf("edit: %+v %v", got, err)
	}
	_, err = contractNode(t, loadVector(t, "profile-edit-conflict")).SaveProfile(ctx, "tools", save, p.ETag)
	var ae *APIError
	if !errors.Is(err, ErrProfileChanged) || !errors.As(err, &ae) || ae.Code != CodeProfileChanged || !strings.Contains(ae.Fix, "reload") {
		t.Fatalf("conflict: %v", err)
	}
}

func TestContractProfileDelete(t *testing.T) {
	ctx := context.Background()
	d := loadVector(t, "profile-delete")
	if err := contractNode(t, d).DeleteProfile(ctx, "tools", d.Headers["If-Match"]); err != nil {
		t.Fatal(err)
	}
	dc := loadVector(t, "profile-delete-conflict")
	if err := contractNode(t, dc).DeleteProfile(ctx, "tools", dc.Headers["If-Match"]); !errors.Is(err, ErrProfileChanged) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := (&Client{URL: "http://x"}).DeleteProfile(ctx, "tools", ""); err == nil {
		t.Fatal("a delete without an ETag went out")
	}
}

// TestContractProfileRefusals: the node's refusals at save come back in
// its words with their codes.
func TestContractProfileRefusals(t *testing.T) {
	for name, code := range map[string]string{"profile-org-member": "org_admin_only", "profile-beyond-ceiling": "network_beyond_ceiling", "profile-packages-need-network": "packages_need_network"} {
		v := loadVector(t, name)
		name := strings.TrimPrefix(v.Path, "/v1/profiles/")
		_, err := contractNode(t, v).SaveProfile(context.Background(), name, ProfileSave{Setup: ProfileSetup{Isolation: "shielded"}, About: "x", Shared: true}, v.Headers["If-Match"])
		var ae *APIError
		if !errors.As(err, &ae) || ae.Code != code || ae.Msg == "" {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
}

func TestProfileNamesAndBounds(t *testing.T) {
	for _, bad := range []string{"", "Tools", "../x", "a b", strings.Repeat("a", 41), "-x"} {
		if _, err := (&Client{URL: "http://x"}).GetProfile(context.Background(), bad); err == nil {
			t.Errorf("%q was put in a path", bad)
		}
	}
	for _, s := range []ProfileSave{
		{About: "a\nb"},
		{Setup: ProfileSetup{Packages: []string{""}}},
		{Setup: ProfileSetup{Network: &CreateNetwork{Allow: []string{"a/b"}}}},
		{Setup: ProfileSetup{Env: map[string]string{"A": "x\x00"}}},
		{Setup: ProfileSetup{Size: &ProfileSize{CPU: strings.Repeat("9", 40)}}},
	} {
		if s.Problem() == "" {
			t.Errorf("no problem with %+v", s)
		}
	}
}

// TestCheckProfileGot: a box below its profile is refused.
func TestCheckProfileGot(t *testing.T) {
	sealed := ProfileSetup{Isolation: "sealed", Network: &CreateNetwork{Allow: []string{"deb.debian.org"}}, Packages: []string{"jq"}, Size: &ProfileSize{Memory: "512Mi"}}
	ok := Sandbox{ID: "s", Isolation: "sealed", Network: "limited", Packages: []string{"jq"}, Size: &ProfileSize{CPU: "1", Memory: "512Mi"}}
	if err := CheckProfileGot(sealed, ok); err != nil {
		t.Fatal(err)
	}
	for name, sb := range map[string]Sandbox{
		"below":          {ID: "s", Isolation: "shielded", Network: "limited"},
		"unsaid":         {ID: "s", Network: "limited"},
		"more open":      {ID: "s", Isolation: "vault", Network: "open"},
		"size":           {ID: "s", Isolation: "sealed", Network: "limited", Size: &ProfileSize{Memory: "1Gi"}},
		"no package":     {ID: "s", Isolation: "sealed", Network: "limited", Packages: []string{}},
		"unsaid network": {ID: "s", Isolation: "sealed"},
	} {
		if err := CheckProfileGot(sealed, sb); err == nil {
			t.Errorf("%s: accepted %+v", name, sb)
		}
	}
	if err := CheckProfileGot(ProfileSetup{}, Sandbox{ID: "s", Network: "limited"}); err == nil {
		t.Error("a profile with no network accepted a limited one")
	}
}
