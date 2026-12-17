package bridge

import (
	"net"
	"testing"
)

// TestListenerOptionsListenOpensTheListener pins the daemon's listener seam
// (operator ruling L-495): the accept listener opens through
// ListenerOptions.Listen when it is set.
func TestListenerOptionsListenOpensTheListener(t *testing.T) {
	var asked []string
	l, err := NewListener(ListenerOptions{
		Addr:  "127.0.0.1:0",
		Token: testToken,
		Listen: func(network, addr string) (net.Listener, error) {
			asked = append(asked, network+" "+addr)
			return net.Listen(network, addr)
		},
	})
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	defer func() { _ = l.Close() }()
	if len(asked) != 1 || asked[0] != "tcp 127.0.0.1:0" {
		t.Fatalf("ListenerOptions.Listen opened %v, want the one listener", asked)
	}
}
