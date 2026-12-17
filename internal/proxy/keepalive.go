package proxy

import (
	"net/http"
	"sync"
)

// keepalive.go: ending keep-alives at a hand-over (operator ruling L-495,
// lead review 2026-12-15). A daemon that restarts by starting a new copy of
// itself gives its port to the new daemon, then finishes the requests it
// was serving. A client on a kept-alive connection would keep reaching this
// proxy (and its draining 503) for as long as it drains. EndKeepAlives
// closes the idle connections now; each response still being written, the
// draining 503 included, closes its connection after it; so a client's next
// request opens a new connection, which reaches the new daemon.

// keepAliveState is the proxy's HTTP servers and whether keep-alives ended.
type keepAliveState struct {
	mu      sync.Mutex
	servers map[*http.Server]struct{}
	ended   bool
}

// trackHTTPServer records srv so EndKeepAlives reaches it; a server started
// after EndKeepAlives starts with keep-alives off.
func (p *Proxy) trackHTTPServer(srv *http.Server) {
	k := &p.keepAlives
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.servers == nil {
		k.servers = map[*http.Server]struct{}{}
	}
	k.servers[srv] = struct{}{}
	if k.ended {
		srv.SetKeepAlivesEnabled(false)
	}
}

// untrackHTTPServer forgets srv once it stopped.
func (p *Proxy) untrackHTTPServer(srv *http.Server) {
	k := &p.keepAlives
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.servers, srv)
}

// EndKeepAlives turns keep-alives off on the proxy's servers: idle
// connections close now, and every response still being written (the
// draining 503 too) carries Connection: close.
func (p *Proxy) EndKeepAlives() {
	k := &p.keepAlives
	k.mu.Lock()
	defer k.mu.Unlock()
	k.ended = true
	for srv := range k.servers {
		srv.SetKeepAlivesEnabled(false)
	}
}

// keepAlivesEnded reports whether EndKeepAlives ran.
func (p *Proxy) keepAlivesEnded() bool {
	k := &p.keepAlives
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ended
}
