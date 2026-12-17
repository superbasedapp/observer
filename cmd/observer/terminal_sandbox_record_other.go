//go:build !linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/secrecordhold"
)

// recordHolderProbe says the recording is not available on this system.
func recordHolderProbe(context.Context, string, []int) error {
	return secrecordhold.ErrUnavailable
}
