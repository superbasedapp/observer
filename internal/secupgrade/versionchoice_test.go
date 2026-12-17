package secupgrade

import "testing"

// TestVersionChoice: a direct package with a smaller version that clears
// this finding alone offers both, and picking it makes it the version the
// trial applies; a choice for a package pulled in by others passes through.
func TestVersionChoice(t *testing.T) {
	f := Finding{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Suggested: "4.18.1", ThisOnly: "4.17.19", Relationship: "direct"}
	vs := VersionChoices(f)
	if len(vs) != 2 || vs[0].ID != "" || vs[0].Version != "4.18.1" || vs[1].ID != ChoiceThisOnly || vs[1].Version != "4.17.19" {
		t.Fatalf("versions %+v", vs)
	}
	cases := []struct {
		name, relationship, thisOnly, id string
		want, left                       string
	}{
		{"the suggested one", "direct", "4.17.19", "", "4.18.1", ""},
		{"the smaller one", "direct", "4.17.19", ChoiceThisOnly, "4.17.19", ""},
		{"no smaller one", "direct", "", ChoiceThisOnly, "4.18.1", ChoiceThisOnly},
		{"pulled in by others", "transitive", "4.17.19", ChoiceThisOnly, "4.18.1", ChoiceThisOnly},
		{"another choice", "transitive", "4.17.19", ChoiceOverride, "4.18.1", ChoiceOverride},
	}
	for _, c := range cases {
		g := f
		g.Relationship, g.ThisOnly = c.relationship, c.thisOnly
		got, left := g.WithVersionChoice(c.id)
		if got.Suggested != c.want || left != c.left {
			t.Errorf("%s: %s, choice %q", c.name, got.Suggested, left)
		}
	}
}
