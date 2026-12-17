//go:build !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os

package scalibrfacade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor"

	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
)

// TestOSCanariesFlagTheirAdvisory checks every release's canary row against
// the release's own stripped file, the one the mirror publishes: the
// matcher flags the canary's Version by its Advisory, does not flag its
// Fixed version by that advisory, and the canary path (the one a scan
// runs) hits. SBO_OS_RELEASE_FILES names a folder holding the files by
// their published names ("Debian-12.zip"), as `vendorsign osvosexport`
// writes them under security.osv_os_export/.
func TestOSCanariesFlagTheirAdvisory(t *testing.T) {
	dir := os.Getenv("SBO_OS_RELEASE_FILES")
	if dir == "" {
		t.Skip("SBO_OS_RELEASE_FILES not set: needs the published release files")
	}
	ctx := context.Background()
	for _, r := range osvdb.OSReleases {
		t.Run(r.Artifact, func(t *testing.T) {
			c, ok := depscan.OSCanaryFor(r.Label())
			if !ok {
				t.Fatalf("%s has no canary row", r.Label())
			}
			db := t.TempDir()
			if err := os.MkdirAll(filepath.Join(db, "osv-scalibr", r.Base), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, r.ExportArtifact()), filepath.Join(db, "osv-scalibr", r.Base, "all.zip")); err != nil {
				t.Fatal(err)
			}
			release := map[string]string{"ID": r.Distro, "VERSION_ID": r.Version}
			if strings.HasSuffix(r.Ecosystem, ":LTS") {
				release["VERSION"] = r.Version + " LTS"
			}
			can := OSCanary{Kind: c.Kind, Name: c.Name, Source: c.Source, Version: c.Version}
			var pkgs []*extractor.Package
			for _, v := range []string{c.Version, c.Fixed} {
				p := can
				p.Version = v
				ep, err := osCanaryPackage(p, release)
				if err != nil {
					t.Fatal(err)
				}
				pkgs = append(pkgs, ep)
			}
			inv := &Inventory{impl: &osImpl{pkgs: pkgs, release: release}}
			res, err := MatchOS(ctx, inv, OSMatchRequest{Indices: []int{0, 1}}, MatchOptions{DBDir: db})
			if err != nil {
				t.Fatal(err)
			}
			ids := [2][]string{}
			for _, v := range res.Vulns {
				ids[v.Index] = append(ids[v.Index], v.ID)
			}
			if !slices.Contains(ids[0], c.Advisory) {
				t.Errorf("%s %s: flagged by %v, want %s", c.Name, c.Version, ids[0], c.Advisory)
			}
			if slices.Contains(ids[1], c.Advisory) {
				t.Errorf("%s %s (the fix): still flagged by %s", c.Name, c.Fixed, c.Advisory)
			}
			hit, err := MatchOS(ctx, &Inventory{impl: &osImpl{release: release}}, OSMatchRequest{Canary: &can}, MatchOptions{DBDir: db})
			if err != nil {
				t.Fatal(err)
			}
			if !hit.CanaryHit {
				t.Errorf("%s: the canary path does not hit", r.Label())
			}
			t.Logf("%s: %s %s flagged by %s and %d other(s); the fix %s by %d other advisory(ies)", r.Label(), c.Name, c.Version, c.Advisory, len(ids[0])-1, c.Fixed, len(ids[1]))
		})
	}
}
