//go:build linux

package claudecode

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/marmutapp/superbased-observer/internal/adapter"
)

// TestParseAtEndOfTranscriptDoesNotOpenIt pins the caught-up early return:
// a transcript whose cursor is at its end is not opened, the result is the
// one the full read gave (nothing but the cursor), and a later append is
// parsed as before.
func TestParseAtEndOfTranscriptDoesNotOpenIt(t *testing.T) {
	src, err := os.ReadFile(fixturePath(t, "simple-session.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "11111111-2222-4333-8444-555555555555.jsonl")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	a := New()
	ctx := context.Background()
	first, err := a.ParseSessionFile(ctx, path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if first.NewOffset != int64(len(src)) || len(first.ToolEvents) == 0 {
		t.Fatalf("first parse: offset %d of %d, %d tool events; the fixture should parse whole", first.NewOffset, len(src), len(first.ToolEvents))
	}

	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Skipf("inotify unavailable: %v", err)
	}
	defer unix.Close(fd)
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN); err != nil {
		t.Skipf("inotify watch: %v", err)
	}

	again, err := a.ParseSessionFile(ctx, path, first.NewOffset)
	if err != nil {
		t.Fatal(err)
	}
	if want := (adapter.ParseResult{NewOffset: first.NewOffset}); !reflect.DeepEqual(again, want) {
		t.Errorf("parse at the end = %+v, want only the cursor %d", again, first.NewOffset)
	}
	buf := make([]byte, 4096)
	if n, _ := unix.Read(fd, buf); n > 0 {
		t.Errorf("the parse at the end opened the transcript (%d bytes of inotify events)", n)
	}

	// A later append is parsed from the cursor, as before.
	tail := src[:indexAfterFirstLine(src)]
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(tail); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	grown, err := a.ParseSessionFile(ctx, path, first.NewOffset)
	if err != nil {
		t.Fatal(err)
	}
	if grown.NewOffset != first.NewOffset+int64(len(tail)) {
		t.Errorf("after an append: offset %d, want %d", grown.NewOffset, first.NewOffset+int64(len(tail)))
	}
}

// indexAfterFirstLine is the length of b's first line, newline included.
func indexAfterFirstLine(b []byte) int {
	for i, c := range b {
		if c == '\n' {
			return i + 1
		}
	}
	return len(b)
}
