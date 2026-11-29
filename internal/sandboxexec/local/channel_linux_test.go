//go:build linux

package local

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// fakeTools answers nested calls and records them.
type fakeTools struct {
	mu      sync.Mutex
	calls   []string
	args    []string
	queries []string
}

func (f *fakeTools) Call(_ context.Context, name string, args json.RawMessage) sandboxexec.ToolResult {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.args = append(f.args, string(args))
	f.mu.Unlock()
	switch name {
	case "echo":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(args, &in)
		out, _ := json.Marshal(map[string]string{"text": in.Text})
		return sandboxexec.ToolResult{Result: out}
	case "add":
		var in struct{ A, B int }
		_ = json.Unmarshal(args, &in)
		out, _ := json.Marshal(map[string]int{"sum": in.A + in.B})
		return sandboxexec.ToolResult{Result: out}
	}
	return sandboxexec.ToolResult{ErrorCode: "denied", Error: "the policy denies " + name}
}

func (f *fakeTools) Search(_ context.Context, query string, k int) json.RawMessage {
	f.mu.Lock()
	f.queries = append(f.queries, query)
	f.mu.Unlock()
	return json.RawMessage(`[{"name":"echo","description":"echoes text"}]`)
}

func (f *fakeTools) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// dialFrames connects to the socket.
func dialFrames(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

// send writes one request frame.
func send(t *testing.T, c net.Conn, rq map[string]any) {
	t.Helper()
	b, _ := json.Marshal(rq)
	if err := writeFrame(c, b); err != nil {
		t.Fatal(err)
	}
}

// recv reads one answer frame.
func recv(t *testing.T, c net.Conn) toolAnswer {
	t.Helper()
	b, err := readFrame(c, MaxFrameBytes)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	var a toolAnswer
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// closedWithoutAnswer reports whether the server closed c without writing.
func closedWithoutAnswer(c net.Conn) bool {
	var b [1]byte
	_, err := c.Read(b[:])
	return errors.Is(err, io.EOF)
}

// TestToolSocketOwnerOnlyAndKeyed: the socket file is 0600; a keyed request
// is answered; a wrong key, an oversize length prefix and a body that is not
// a request each close the connection with no answer; max_tool_calls holds.
func TestToolSocketOwnerOnlyAndKeyed(t *testing.T) {
	dir := t.TempDir()
	const key = "6b6579"
	tools := &fakeTools{}
	ch, err := openChannel(context.Background(), dir, key, tools, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()

	fi, err := os.Lstat(ch.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, want a socket with 0600", fi.Mode())
	}

	t.Run("a keyed call and a search are answered on one connection", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		send(t, c, map[string]any{"key": key, "id": 1, "op": "call", "name": "echo", "args": map[string]string{"text": "hi"}})
		if a := recv(t, c); a.ID != 1 || string(a.Result) != `{"text":"hi"}` {
			t.Fatalf("answer = %+v", a)
		}
		send(t, c, map[string]any{"key": key, "id": 2, "op": "search", "query": "echo"})
		if a := recv(t, c); a.ID != 2 || a.ErrorCode != "" || len(a.Result) == 0 {
			t.Fatalf("answer = %+v", a)
		}
		send(t, c, map[string]any{"key": key, "id": 3, "op": "launch"})
		if a := recv(t, c); a.ErrorCode != codeUnknownOp {
			t.Fatalf("answer = %+v", a)
		}
	})
	t.Run("a wrong key closes the connection without an answer", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		send(t, c, map[string]any{"key": "wrong", "id": 1, "op": "call", "name": "echo"})
		if !closedWithoutAnswer(c) {
			t.Fatal("the connection answered or stayed open")
		}
	})
	t.Run("a missing key closes the connection without an answer", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		send(t, c, map[string]any{"id": 1, "op": "search", "query": "x"})
		if !closedWithoutAnswer(c) {
			t.Fatal("the connection answered or stayed open")
		}
	})
	t.Run("an oversize length prefix is dropped", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes+1)
		if _, err := c.Write(hdr[:]); err != nil {
			t.Fatal(err)
		}
		if !closedWithoutAnswer(c) {
			t.Fatal("the connection answered or stayed open")
		}
	})
	t.Run("a body that is not a request is dropped", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		if err := writeFrame(c, []byte("not json")); err != nil {
			t.Fatal(err)
		}
		if !closedWithoutAnswer(c) {
			t.Fatal("the connection answered or stayed open")
		}
	})
	t.Run("max_tool_calls holds on the channel", func(t *testing.T) {
		c := dialFrames(t, ch.path)
		defer c.Close()
		send(t, c, map[string]any{"key": key, "id": 1, "op": "call", "name": "add", "args": map[string]int{"a": 1, "b": 2}})
		if a := recv(t, c); string(a.Result) != `{"sum":3}` {
			t.Fatalf("answer = %+v", a)
		}
		send(t, c, map[string]any{"key": key, "id": 2, "op": "call", "name": "echo"})
		if a := recv(t, c); a.ErrorCode != sandboxexec.ToolCallLimitCode {
			t.Fatalf("answer = %+v, want tool_call_limit", a)
		}
	})
	if got := tools.seen(); len(got) != 2 || ch.callCount() != 2 {
		t.Fatalf("calls forwarded = %v (count %d), want echo and add only", got, ch.callCount())
	}
	ch.close()
	if _, err := os.Lstat(ch.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the socket file is still there after close: %v", err)
	}
}
