//go:build !sbo_omit_org_update

package main

import (
	"strings"
	"testing"
)

// TestUpdateHintLine is one case per row of updateHintRules.
func TestUpdateHintLine(t *testing.T) {
	behind := updateStatusReport{InstalledVersion: "v1.45.0", TargetVersion: "v1.47.0", InstallMethod: "binary", SelfApply: true}
	cases := []struct {
		name string
		edit func(*updateStatusReport)
		want string // a substring; "" means no line
	}{
		{"not behind: no line", func(r *updateStatusReport) { r.TargetVersion = "v1.45.0" }, ""},
		{"no target: no line", func(r *updateStatusReport) { r.TargetVersion = "" }, ""},
		{"a dev build: no line", func(r *updateStatusReport) { r.InstalledVersion = "dev" }, ""},
		{"package-manager install: how to update it", func(r *updateStatusReport) {
			r.SelfApply, r.InstallMethod, r.Advice = false, "npm", "npm i -g @superbased/observer@v1.47.0"
		}, "This install (npm) does not update itself: npm i -g @superbased/observer@v1.47.0"},
		{"auto-apply on", func(r *updateStatusReport) { r.AutoApply = true }, "It applies automatically"},
		{"auto-apply off", func(*updateStatusReport) {}, "Apply it with `observer update apply`"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := behind
			c.edit(&r)
			got := updateHintLine(r)
			if c.want == "" {
				if got != "" {
					t.Fatalf("line = %q; want none", got)
				}
				return
			}
			if !strings.Contains(got, c.want) || !strings.HasPrefix(got, "Update: v1.47.0 is published by your organization; this machine runs v1.45.0.") {
				t.Fatalf("line = %q; want it to contain %q", got, c.want)
			}
		})
	}
	if n := len(updateHintRules()); n != 4 {
		t.Fatalf("%d rules; the cases above cover 4", n)
	}
}
