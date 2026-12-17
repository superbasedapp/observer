//go:build !sbo_omit_security && sbo_omit_security_cloud

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

// security_cloud_omit.go stands in for security_cloud.go in a build without
// security.cloud: no Prowler runs and nothing is claimed about an account.

func securityCloudSubcommands() []*cobra.Command {
	return []*cobra.Command{{Use: "cloud", Short: "Not in this build (security.cloud)", Hidden: true, RunE: func(*cobra.Command, []string) error {
		return errors.New("security.cloud is not in this build: cloud accounts are not checked")
	}}}
}
