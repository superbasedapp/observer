//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security && !sbo_omit_security_deps

package main

import "github.com/marmutapp/superbased-observer/internal/secfeed"

// security_upgrade_lookup_scope.go gives the upgrade lookup the install
// gate's private-name check (security_deps_scope.go): a name is sent to a
// registry only when every package-manager configuration of the project's
// folder, under the daemon's environment, says it is public. A build
// without the dependency checks sends no name at all.
func init() {
	upgradeLookupPublic = func(root, dir, eco string) func(string) bool {
		c := depsClassifier(secfeed.Scope{ProjectRoot: root, Dirs: []string{dir}})
		if c == nil {
			return nil
		}
		e := secfeed.Ecosystem(eco)
		return func(name string) bool { return c(secfeed.InstallSpec{Eco: e, Spec: name, Name: name}) }
	}
}
