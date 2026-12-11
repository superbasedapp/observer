//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
)

// TestSandholdOpenRedactsByConstruction (N2, v1.49.1 round 2): an error
// leaving sandholdOpenPortal has the connection's secrets out of its text,
// and a node's refusal stays findable with errors.As, redacted too; the
// not-connected sentinel passes through untouched.
func TestSandholdOpenRedactsByConstruction(t *testing.T) {
	const key = "sk-sandhold-secret-0123"
	secrets := []string{key}

	plain := sandholdOpenRedact(fmt.Errorf("dial node with key %s: refused", key), secrets)
	if strings.Contains(plain.Error(), key) || !strings.Contains(plain.Error(), "[redacted]") {
		t.Fatalf("plain error not redacted: %q", plain)
	}

	refusal := fmt.Errorf("portal handoff: %w", &sandhold.APIError{Status: 401, Msg: "bad key " + key, Fix: "rotate " + key, Code: "unauthorized"})
	got := sandholdOpenRedact(refusal, secrets)
	if strings.Contains(got.Error(), key) {
		t.Fatalf("refusal text not redacted: %q", got)
	}
	var ae *sandhold.APIError
	if !errors.As(got, &ae) {
		t.Fatalf("the redacted refusal is not an APIError: %T", got)
	}
	if strings.Contains(ae.Msg, key) || strings.Contains(ae.Fix, key) || ae.Status != 401 || ae.Code != "unauthorized" {
		t.Fatalf("redacted refusal = %+v", ae)
	}

	if err := sandholdOpenRedact(errSandholdOpenNotConnected, secrets); !errors.Is(err, errSandholdOpenNotConnected) || err.Error() != errSandholdOpenNotConnected.Error() {
		t.Fatalf("sentinel changed: %v", err)
	}
	if sandholdOpenRedact(nil, secrets) != nil {
		t.Fatal("nil became an error")
	}
}
