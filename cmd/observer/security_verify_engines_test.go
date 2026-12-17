//go:build !sbo_omit_security

package main

import (
	"strings"
	"testing"
)

// TestVerifyOnlyLoopback: only a namespace with loopback alone counts as no
// network; Trivy runs only then.
func TestVerifyOnlyLoopback(t *testing.T) {
	head := "Inter-|   Receive\n face |bytes\n"
	cases := []struct {
		dev  string
		want bool
	}{
		{head + "    lo:       0       0    0\n", true},
		{head + "    lo:       0       0    0\n  eth0:  1234      10    0\n", false},
		{head, false},
		{"", false},
	}
	for _, c := range cases {
		if got := verifyOnlyLoopback([]byte(c.dev)); got != c.want {
			t.Errorf("verifyOnlyLoopback(%q) = %v, want %v", c.dev, got, c.want)
		}
	}
}

// TestVerifyTrivyDirs: Trivy reads the directory of each changed
// infrastructure file, and a Helm file's whole chart.
func TestVerifyTrivyDirs(t *testing.T) {
	head := map[string]verifyTreeEntry{"charts/web/Chart.yaml": {}, "charts/web/templates/deploy.yaml": {}}
	got := verifyTrivyDirs([]string{"infra/sg.tf", "charts/web/templates/deploy.yaml", "app/app.py"}, head)
	if len(got) != 2 || got["infra"] || !got["charts/web"] {
		t.Fatalf("dirs %v, want infra (flat) and charts/web (whole chart)", got)
	}
	if !verifyInDirs("charts/web/values.yaml", got) || !verifyInDirs("infra/main.tf", got) || verifyInDirs("infra/mod/x.tf", got) || verifyInDirs("app/app.py", got) {
		t.Error("verifyInDirs picked the wrong files")
	}
}

// A pull request must not hide its own Terraform mistake with an inline
// ignore: the markers are neutralised in Trivy's copy, length kept.
func TestVerifyNeutraliseInlineIgnores(t *testing.T) {
	in := "#trivy:ignore:AWS-0107\nresource \"x\" {}\n// TFSEC:IGNORE:aws-ec2-no-public-ingress-sgr\n# Trivy:Ignore:*\n"
	out := string(verifyNeutraliseInlineIgnores([]byte(in)))
	if len(out) != len(in) {
		t.Fatalf("length changed: %d -> %d", len(in), len(out))
	}
	for _, m := range []string{"trivy:ignore", "tfsec:ignore"} {
		if strings.Contains(strings.ToLower(out), m) {
			t.Fatalf("marker %q survived: %q", m, out)
		}
	}
}

// A changed file the engine did not read (padded past Opengrep's own
// 1,000,000-byte limit) leaves the engine not checked and is named.
func TestVerifyUnreadFileIsAGap(t *testing.T) {
	written := map[string]int64{"app/a.py": 120, "app/big.py": 1_000_001, "app/empty.py": 0}
	if got := verifyUnread(written, []string{"app/a.py"}, 1_000_000); !strings.Contains(got, `"app/big.py"`) || !strings.Contains(got, "1000000-byte") {
		t.Fatalf("unread file not named with its reason: %q", got)
	}
	if got := verifyUnread(written, []string{"app/a.py", "app/big.py"}, 1_000_000); got != "" {
		t.Fatalf("every non-empty file was read, got %q", got)
	}
}
