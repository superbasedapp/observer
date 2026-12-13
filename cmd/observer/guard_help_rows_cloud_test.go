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
	// GRD-S3 (v1.49.2 lane GUARD): the terms acceptance.
	add([]string{"cloud", "login"}, []string{"--accept-terms"})
	// PLN-1: deleting the account (deny) and signing out (ask).
	add([]string{"cloud", "delete-account"}, []string{"--yes"})
	add([]string{"cloud", "logout"}, nil)
	// PLN-2: the consent verbs (enable, grant and a session's consent deny;
	// disable and revoke ask).
	add([]string{"cloud", "enable"}, nil)
	add([]string{"cloud", "consent", "grant"}, []string{"--purpose", "p"})
	add([]string{"cloud", "consent"}, []string{"--session", "s1"})
	add([]string{"cloud", "disable"}, nil)
	add([]string{"cloud", "consent", "revoke"}, []string{"--purpose", "p"})
	// Beside PLN-2: the relay consent (deny) and turning the relay off (ask).
	add([]string{"cloud", "relay", "enable"}, []string{"--consent", "v1"})
	add([]string{"cloud", "relay", "disable"}, nil)
}
