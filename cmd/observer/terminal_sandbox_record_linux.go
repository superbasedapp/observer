//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/secrecordhold"
)

// recordProbeTimeout bounds the holder's preflight.
const recordProbeTimeout = 10 * time.Second

// recordHolderProbe starts the holder's preflight exactly as a run would start
// it (new user and network space, the two capabilities) and reports why it
// could not set up its recorder. It makes no file and runs no box.
func recordHolderProbe(ctx context.Context, observerBin string, ports []int) error {
	argv, err := sandbox.HolderProbeArgv(observerBin, ports)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, recordProbeTimeout)
	defer cancel()
	//nolint:gosec // G204: the argv is the planner's own holder preflight, never client input
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = secrecordhold.Attr()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndex(msg, "cannot be recorded: "); i >= 0 {
			msg = msg[i+len("cannot be recorded: "):]
		}
		switch {
		case msg != "":
			return errors.New(msg)
		case ctx.Err() != nil:
			return fmt.Errorf("the recorder did not answer within %s", recordProbeTimeout)
		}
		return fmt.Errorf("the recorder could not start (%w); this machine may not allow a user namespace", err)
	}
	return nil
}
