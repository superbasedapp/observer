//go:build sbo_omit_security || sbo_omit_security_secret_check

package main

import (
	"database/sql"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// securitySecretCheckDash is nil: the secret check is not in this build.
func securitySecretCheckDash(string, *sql.DB) *dashapi.SecuritySecretCheck { return nil }
