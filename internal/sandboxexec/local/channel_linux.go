//go:build linux

package local

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
)

// maxSocketPath is the longest unix socket path the executor binds (the
// kernel's sun_path is 108 bytes with its terminating NUL).
const maxSocketPath = 104

// channel is one execution's tool socket: a unix listener in the run's
// output directory, served one connection at a time, one request at a time.
type channel struct {
	ln    *net.UnixListener
	path  string
	key   []byte
	tools sandboxexec.Tools
	max   int

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	conn  net.Conn
	calls int
}

// openChannel listens on <dir>/tools.sock (mode 0600) and starts serving it.
// key is the per-execution hex key every request frame must carry; maxCalls
// caps the call requests forwarded to tools. The serving goroutine ends at
// close.
func openChannel(ctx context.Context, dir, key string, tools sandboxexec.Tools, maxCalls int) (*channel, error) {
	path := filepath.Join(dir, SocketName)
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("local.openChannel: the socket path is %d bytes, over the %d a unix socket allows (use a shorter work directory)", len(path), maxSocketPath)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("local.openChannel: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("local.openChannel: %w", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	c := &channel{ln: ln, path: path, key: []byte(key), tools: tools, max: maxCalls, ctx: cctx, cancel: cancel, done: make(chan struct{})}
	go c.serve()
	return c, nil
}

// serve accepts connections one at a time until the listener closes.
func (c *channel) serve() {
	defer close(c.done)
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		c.mu.Lock()
		closed := c.ctx.Err() != nil
		if !closed {
			c.conn = conn
		}
		c.mu.Unlock()
		if closed {
			_ = conn.Close()
			return
		}
		c.handle(conn)
		_ = conn.Close()
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
	}
}

// handle answers one connection's requests in order. An oversize or short
// frame, a body that is not a request, or a wrong key closes the connection
// without an answer.
func (c *channel) handle(conn net.Conn) {
	for {
		body, err := readFrame(conn, MaxFrameBytes)
		if err != nil {
			return
		}
		rq, err := decodeRequest(body)
		if err != nil {
			return
		}
		if subtle.ConstantTimeCompare([]byte(rq.Key), c.key) != 1 {
			return
		}
		if err := writeFrame(conn, encodeAnswer(c.answer(rq))); err != nil {
			return
		}
	}
}

// answer runs one keyed request.
func (c *channel) answer(rq toolRequest) toolAnswer {
	switch rq.Op {
	case opCall:
		if rq.Name == "" {
			return toolAnswer{ID: rq.ID, ErrorCode: codeBadRequest, Error: "a call names no tool"}
		}
		if !c.admitCall() {
			return toolAnswer{ID: rq.ID, ErrorCode: sandboxexec.ToolCallLimitCode, Error: fmt.Sprintf("this execution may make at most %d tool calls", c.max)}
		}
		if c.tools == nil {
			return toolAnswer{ID: rq.ID, ErrorCode: sandboxexec.ToolsUnavailableCode, Error: "no tools are available to this execution"}
		}
		args := rq.Args
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		r := c.tools.Call(c.ctx, rq.Name, args)
		if r.ErrorCode != "" {
			return toolAnswer{ID: rq.ID, ErrorCode: r.ErrorCode, Error: r.Error}
		}
		return toolAnswer{ID: rq.ID, Result: r.Result}
	case opSearch:
		if c.tools == nil {
			return toolAnswer{ID: rq.ID, Result: json.RawMessage("[]")}
		}
		return toolAnswer{ID: rq.ID, Result: c.tools.Search(c.ctx, rq.Query, searchK(rq.K))}
	}
	return toolAnswer{ID: rq.ID, ErrorCode: codeUnknownOp, Error: fmt.Sprintf("unknown operation %q (want call or search)", rq.Op)}
}

// admitCall counts one call request while the cap allows it.
func (c *channel) admitCall() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.calls >= c.max {
		return false
	}
	c.calls++
	return true
}

// callCount returns how many call requests were admitted.
func (c *channel) callCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// close stops serving: the listener and the connection in hand are closed,
// a call in flight sees its context cancelled, and the serving goroutine is
// waited for. The socket file is removed. Safe to call more than once.
func (c *channel) close() {
	c.once.Do(func() {
		c.mu.Lock()
		c.cancel()
		if c.conn != nil {
			_ = c.conn.Close()
		}
		c.mu.Unlock()
		_ = c.ln.Close()
		<-c.done
		_ = os.Remove(c.path)
	})
}
