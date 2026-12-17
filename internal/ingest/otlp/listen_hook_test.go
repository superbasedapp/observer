package otlp

import (
	"context"
	"net"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
)

// TestOptionsListenOpensEveryListener pins the daemon's listener seam
// (operator ruling L-495): both the gRPC and the HTTP listener open through
// Options.Listen when it is set, so a daemon that replaces a running one
// waits for these ports and a hand-over gives them up.
func TestOptionsListenOpensEveryListener(t *testing.T) {
	var asked []string
	r, err := New(Options{
		GRPCAddr: "127.0.0.1:0", HTTPAddr: "127.0.0.1:0",
		TraceHandler: func(context.Context, *coltracepb.ExportTraceServiceRequest) error { return nil },
		Listen: func(network, addr string) (net.Listener, error) {
			asked = append(asked, network+" "+addr)
			return net.Listen(network, addr)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = r.Shutdown(context.Background()) }()
	if len(asked) != 2 {
		t.Fatalf("Options.Listen opened %v, want the gRPC and the HTTP listener", asked)
	}
}
