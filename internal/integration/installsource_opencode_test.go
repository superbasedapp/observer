package integration

import (
	"strings"
	"testing"
)

// TestInstallSourceMatchesHostNPMRow makes a stale in-box pin visible: for
// every tool with both a pinned in-box npm source and an npm host install
// row, the two name the same package. OpenCode moved from opencode-ai
// (OpenCode 1, frozen at 1.19.6) to @opencode/cli (OpenCode 2); a pin left on
// the old package would install an OpenCode whose free models no longer
// answer (fresh-machine fixes, 2026-12-02).
func TestInstallSourceMatchesHostNPMRow(t *testing.T) {
	for _, src := range allInstallSources() {
		if src.Kind != InstallerNPM {
			continue
		}
		spec, ok := For(src.Tool)
		if !ok || spec.Binary == nil {
			continue
		}
		for _, h := range spec.Binary.Installs {
			if h.Channel != "npm" || len(h.Argv) < 4 {
				continue
			}
			pkg := h.Argv[len(h.Argv)-1]
			if at := strings.LastIndex(pkg, "@"); at > 0 {
				pkg = pkg[:at]
			}
			if pkg != src.Package {
				t.Errorf("%s: the host installs npm %q but the in-box source pins %q", src.Tool, pkg, src.Package)
			}
		}
	}
}
