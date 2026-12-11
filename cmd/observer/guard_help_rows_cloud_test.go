//go:build !sbo_omit_cloud_intelligence

package main

import "strings"

// addCloudGuardHelpTargets adds every cloud account write verb to the
// guarded verbs whose help the guard reads through the verb's own flags. It
// is a file of its own because cloudAccountVerbs exists only in a build with
// cloud intelligence; the omit build's twin adds nothing.
func addCloudGuardHelpTargets(add func(path, need []string)) {
	for _, v := range cloudAccountVerbs {
		if !v.Write && !v.Destructive {
			continue
		}
		var need []string
		for _, a := range []string{v.IDArg, v.QueryArg} {
			if a != "" {
				need = append(need, "x")
			}
		}
		if v.Destructive {
			need = append(need, "--yes")
		}
		add(append([]string{"cloud"}, strings.Fields(v.Path)...), need)
	}
}
