//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBoxGoModulesAt(t *testing.T) {
	const requires = "module example.com/app\n\ngo 1.22\n\nrequire github.com/google/uuid v1.6.0\n"
	const none = "module example.com/app\n\ngo 1.22\n"
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"no go.mod", map[string]string{"main.go": "package main\n"}, false},
		{"a module with no requirement", map[string]string{"go.mod": none}, false},
		{"a module that requires one", map[string]string{"go.mod": requires}, true},
		{"vendored modules need no network", map[string]string{"go.mod": requires, "vendor/modules.txt": "# github.com/google/uuid v1.6.0\n"}, false},
		{"a go.mod that is a folder", map[string]string{"go.mod/x": "y"}, false},
		{"a read bound does not hide a requirement near the top", map[string]string{"go.mod": requires + "// " + strings.Repeat("x", boxGoModMax+10) + "\n"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := hardRealTemp(t)
			for rel, body := range tc.files {
				hardPutFile(t, root, rel, []byte(body))
			}
			if got := boxGoModulesAt(root); got != tc.want {
				t.Errorf("boxGoModulesAt = %v, want %v", got, tc.want)
			}
		})
	}
	if boxGoModulesAt("") {
		t.Error("an empty folder name reads as a Go project")
	}
	if boxGoModulesAt(filepath.Join(hardRealTemp(t), "gone")) {
		t.Error("a folder that is not there reads as a Go project")
	}
}

// TestBoxGoModulesAtFollowsNoLinkInTheProject: a go.mod that is a link, or one that sits
// in a folder that is a link, is not read (it could lead anywhere), where the project's
// own folder being reached through a link is the person's own layout and still reads.
func TestBoxGoModulesAtFollowsNoLinkInTheProject(t *testing.T) {
	const requires = "module example.com/app\n\nrequire github.com/google/uuid v1.6.0\n"
	outside := hardRealTemp(t)
	hardPutFile(t, outside, "go.mod", []byte(requires))

	t.Run("go.mod is a link", func(t *testing.T) {
		root := hardRealTemp(t)
		hardLink(t, filepath.Join(outside, "go.mod"), filepath.Join(root, "go.mod"))
		if boxGoModulesAt(root) {
			t.Error("a linked go.mod was read")
		}
	})
	t.Run("the project's own folder is a link", func(t *testing.T) {
		project := hardRealTemp(t)
		hardPutFile(t, project, "go.mod", []byte(requires))
		via := filepath.Join(hardRealTemp(t), "project")
		hardLink(t, project, via)
		if !boxGoModulesAt(via) {
			t.Error("a project reached through a link on its own folder was not read")
		}
	})
}
