//go:build sbo_omit_security || sbo_omit_terminals_sandbox || sbo_omit_isolation || sbo_omit_terminals

package main

import (
	"context"
	"database/sql"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_assess_box_wire_omit.go stands in for security_assess_box_wire.go in a
// build without the security module or without the hosted sandboxes: no seam is
// wired (the Options field stays nil, so a plan says this machine cannot run a box
// assessment and nothing starts), and the restart pass has no box to delete.
func dashboardBox(context.Context, config.Config, string, *sql.DB) *dashapi.Box { return nil }

// boxCleanupFor has no box to delete in such a build.
func boxCleanupFor() func(ctx context.Context, runID string) error { return nil }
