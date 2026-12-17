//go:build !sbo_omit_security

package dashboard

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

func TestIndexSecurityProjectsNamesMovedWorktrees(t *testing.T) {
	main := store.SecProjectRef{ID: 345, Root: "/work/main-repo", Name: "superbased-observer"}
	bare := store.SecProjectRef{ID: 7, Root: "/work/bare-main", Name: ""}
	for _, tc := range []struct {
		name string
		ref  store.SecProjectRef
		want string
	}{
		{"moved to named project", store.SecProjectRef{ID: 1, Root: "/wt/intelligent-hodgkin-372426", Name: store.WorktreeRootMovedMark(345)}, "superbased-observer › intelligent-hodgkin-372426"},
		{"target without name uses its folder", store.SecProjectRef{ID: 2, Root: "/wt/feat-x", Name: store.WorktreeRootMovedMark(7)}, "bare-main › feat-x"},
		{"target missing", store.SecProjectRef{ID: 3, Root: "/wt/orphan", Name: store.WorktreeRootMovedMark(999)}, "orphan"},
		{"ordinary name untouched", store.SecProjectRef{ID: 4, Root: "/wt/plain", Name: "plain-name"}, "plain-name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := indexSecurityProjects([]store.SecProjectRef{main, bare, tc.ref})
			got := idx[secposture.ProjectRootHash(tc.ref.Root)]
			if got.Name != tc.want {
				t.Fatalf("name = %q, want %q", got.Name, tc.want)
			}
		})
	}
}
