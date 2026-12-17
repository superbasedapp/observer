//go:build sbo_omit_security || sbo_omit_security_surface || sbo_omit_security_dast

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

// securitySurfaceSubcommands is a hidden stub in a build without
// security.surface: the verb answers that the Domains check is not in this
// build.
func securitySurfaceSubcommands() []*cobra.Command {
	return []*cobra.Command{{
		Use:    "surface",
		Hidden: true,
		RunE: func(*cobra.Command, []string) error {
			return errors.New("the Domains check (security.surface) is not in this build")
		},
	}}
}
