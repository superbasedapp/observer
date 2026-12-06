//go:build !sbo_omit_terminals_sandbox_oci && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/agentconfig"
)

// TestN2EveryFieldUnderTheContainerSandbox: the parser the container hook
// passes reports every ignored field. (TestOneDevcontainerReader, the source
// scan that pins N2's one parser, lives in tests/sourcescan.)
func TestN2EveryFieldUnderTheContainerSandbox(t *testing.T) {
	full := devcontainerFieldsFor(agentconfig.TrustCondDevcontainerHost, agentconfig.TrustCondOCISandbox)
	ignored, _, err := full([]byte(n2Devcontainer))
	if err != nil || strings.Join(ignored, ",") != "initializeCommand,postCreateCommand,runArgs" {
		t.Fatalf("got %v %v", ignored, err)
	}
}
