package browser

import (
	"context"
	"net"
	"testing"
)

// TestOptionsListenOpensTheListener pins the daemon's listener seam
// (operator ruling L-495): the listener opens through Options.Listen when it
// is set.
func TestOptionsListenOpensTheListener(t *testing.T) {
	var asked []string
	r, err := New(Options{
		Addr:    "127.0.0.1:0",
		Handler: func(context.Context, []byte) error { return nil },
		Listen: func(network, addr string) (net.Listener, error) {
			asked = append(asked, network+" "+addr)
			return net.Listen(network, addr)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = r.Shutdown(context.Background()) }()
	if len(asked) != 1 || asked[0] != "tcp 127.0.0.1:0" {
		t.Fatalf("Options.Listen opened %v, want the one listener", asked)
	}
}
