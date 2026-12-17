package components

import "testing"

// TestSettingsHintFollowsThePages pins L-495 part 8: the hint names the
// Settings > Components page only when the binary has the dashboard's
// pages. A build without the dashboard, or with the dashboard's API but no
// web app, names the CLI instead.
func TestSettingsHintFollowsThePages(t *testing.T) {
	cases := []struct {
		name      string
		omit      []string
		wantHint  string
		wantWhere string
	}{
		{name: "full build", wantHint: "Settings > Components", wantWhere: "in Settings > Components or with `observer components add x`"},
		{name: "no dashboard", omit: []string{"ui.dashboard"}, wantHint: "`observer components status`", wantWhere: "with `observer components add x`"},
		{name: "API but no web app", omit: []string{"ui.webapp"}, wantHint: "`observer components status`", wantWhere: "with `observer components add x`"},
		{name: "neither", omit: []string{"ui.dashboard", "ui.webapp"}, wantHint: "`observer components status`", wantWhere: "with `observer components add x`"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			omitMu.Lock()
			saved := omitted
			omitted = map[string]bool{}
			for _, id := range tc.omit {
				omitted[id] = true
			}
			omitMu.Unlock()
			t.Cleanup(func() {
				omitMu.Lock()
				omitted = saved
				omitMu.Unlock()
			})
			if got := SettingsHint(); got != tc.wantHint {
				t.Errorf("SettingsHint() = %q, want %q", got, tc.wantHint)
			}
			if got := WhereToChange("`observer components add x`"); got != tc.wantWhere {
				t.Errorf("WhereToChange() = %q, want %q", got, tc.wantWhere)
			}
		})
	}
}
