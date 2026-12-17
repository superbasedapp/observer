//go:build !sbo_omit_security && sbo_omit_security_secret_check

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

// security_secret_check_omit.go stands in for security_secret_check.go in a
// build without security.secret-check: no secret is read again and nothing
// is sent to an issuer.

func securitySecretSubcommands() []*cobra.Command {
	return []*cobra.Command{{Use: "secret", Short: "Not in this build (security.secret-check)", Hidden: true, RunE: func(*cobra.Command, []string) error {
		return errors.New("security.secret-check is not in this build: no secret is checked")
	}}}
}
