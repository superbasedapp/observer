package scanroot

import (
	"path/filepath"
	"testing"
)

// TestDecide: one case per rule, plus the closest-container choice.
func TestDecide(t *testing.T) {
	t.Parallel()
	home := filepath.FromSlash("/home/dev")
	shop := filepath.Join(home, "work", "shop")
	web := filepath.Join(shop, "web")
	for _, c := range []struct {
		name     string
		in       Input
		root     string
		register bool
		reason   string
	}{
		{"filesystem root", Input{Folder: filepath.FromSlash("/"), Home: home}, filepath.FromSlash("/"), false, ReasonFilesystemRoot},
		{"home", Input{Folder: home, Home: home, GitRoot: home}, home, false, ReasonHome},
		{"inside a git tree", Input{Folder: web, Home: home, GitRoot: shop}, shop, true, ReasonGitRoot},
		{"inside a known project", Input{Folder: web, Home: home, Projects: []string{shop}}, shop, true, ReasonKnownProject},
		{"closest container wins", Input{Folder: web, Home: home, GitRoot: shop, Projects: []string{web}}, web, true, ReasonKnownProject},
		{"home as a project is no container", Input{Folder: web, Home: home, Projects: []string{home}}, web, true, ReasonOwn},
		{"a sibling is no container", Input{Folder: shop, Home: home, Projects: []string{shop + "-old"}}, shop, true, ReasonOwn},
		{"own folder", Input{Folder: shop, Home: home}, shop, true, ReasonOwn},
	} {
		d := Decide(c.in)
		if d.Root != c.root || d.Register != c.register || d.Reason != c.reason {
			t.Errorf("%s: Decide = %+v, want root %s register %v reason %s", c.name, d, c.root, c.register, c.reason)
		}
	}
}
