package apm

import (
	"bytes"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer safe for the handler's writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The line Go apps copy, slog.SetDefault(slog.New(apm.Handler(slog.Default().Handler()))),
// deadlocks on the first record without the stand-in: slog's default handler
// writes through the log package, which SetDefault points at the new handler.
func TestHandlerOverSlogsDefaultDoesNotHang(t *testing.T) {
	origLogger, origOut, origFlags := slog.Default(), log.Writer(), log.Flags()
	out := &syncBuffer{}
	origStderr := handlerStderr
	handlerStderr = out
	hung := false
	t.Cleanup(func() {
		if hung {
			return // the log package's lock is held by the hung goroutine
		}
		slog.SetDefault(origLogger)
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
		handlerStderr = origStderr
	})
	if got := slog.Default().Handler(); typeName(got) != slogDefaultHandler {
		t.Skipf("slog's default handler is %s here, not %s", typeName(got), slogDefaultHandler)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		slog.SetDefault(slog.New(Handler(slog.Default().Handler())))
		slog.Info("first record")
		log.Print("through the log package")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		hung = true
		t.Fatal("logging through apm.Handler(slog.Default().Handler()) hung")
	}
	got := out.String()
	for _, want := range []string{"level=WARN", "slog's default handler", "msg=\"first record\"", "through the log package"} {
		if !strings.Contains(got, want) {
			t.Errorf("stderr lacks %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "slog's default handler"); n != 1 {
		t.Errorf("the warning was written %d times, want 1", n)
	}
}

func typeName(v any) string { return fmt.Sprintf("%T", v) }
