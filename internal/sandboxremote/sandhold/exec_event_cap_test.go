package sandhold

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// TestStreamEventDataIsCapped: a stream that keeps sending data: lines
// without the blank line that ends the event ends the command with an
// error once the event passes the cap, instead of growing it without
// bound; an event under the cap is still read.
func TestStreamEventDataIsCapped(t *testing.T) {
	old := maxEventData
	maxEventData = 64
	t.Cleanup(func() { maxEventData = old })
	run := func(stream string) (int, error) {
		p := &streamProcess{body: io.NopCloser(strings.NewReader(stream)), out: newOutBuf(), done: make(chan struct{})}
		go p.read()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return p.Wait(ctx)
	}
	endless := "event: stdout\n" + strings.Repeat("data: 0123456789\n", 100)
	if code, err := run(endless); code != -1 || err == nil || !strings.Contains(err.Error(), "larger than 64 bytes") {
		t.Fatalf("an endless event: code %d, err %v; want the cap's error", code, err)
	}
	ok := "event: exit\ndata: {\"exitCode\":\ndata: 3}\n\n"
	if code, err := run(ok); code != 3 || err != nil {
		t.Fatalf("an event of two data lines under the cap: code %d, err %v", code, err)
	}
}
