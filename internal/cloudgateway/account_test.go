package cloudgateway

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudclient"
)

// TestBootstrapAccountUnconfigured: with no base URL an account call has no
// network to reach, and needs no consent grant to get that far.
func TestBootstrapAccountUnconfigured(t *testing.T) {
	g := newTestGateway(t, nil, "")
	if _, err := g.BootstrapAccount(context.Background(), AccountRequest{Op: AccountBilling}); !errors.Is(err, ErrNoBaseURL) {
		t.Fatalf("BootstrapAccount: %v, want ErrNoBaseURL", err)
	}
}

// TestAccountRefusal hands the CLI the service's own status and body.
func TestAccountRefusal(t *testing.T) {
	err := fmt.Errorf("wrap: %w", &cloudclient.APIError{StatusCode: 403, Body: `{"code":"not_owner"}`})
	if s, b, ok := AccountRefusal(err); !ok || s != 403 || string(b) != `{"code":"not_owner"}` {
		t.Fatalf("AccountRefusal = %d %q %v", s, b, ok)
	}
	if _, _, ok := AccountRefusal(errors.New("dial")); ok {
		t.Fatal("a transport error read as a refusal")
	}
}
