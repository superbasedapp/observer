package dashboard

import "net/http"

// keepalive.go: ending keep-alives at a hand-over (operator ruling L-495,
// lead review 2026-12-15). A daemon that restarts by starting a new copy of
// itself gives its port to the new daemon but finishes what it was serving.
// A client that kept its connection to this dashboard open (the browser's
// overlay, `observer restart` waiting for the new daemon) would keep asking
// this one, which no longer is the daemon, until it exits. EndKeepAlives
// closes the idle connections now and makes every response still being
// written close its connection after it, so the next request opens a new
// connection, which reaches the new daemon.

// trackHTTPServer records srv so EndKeepAlives reaches it; a server started
// after EndKeepAlives starts with keep-alives off.
func (s *Server) trackHTTPServer(srv *http.Server) {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	if s.httpServers == nil {
		s.httpServers = map[*http.Server]struct{}{}
	}
	s.httpServers[srv] = struct{}{}
	if s.keepAlivesOff {
		srv.SetKeepAlivesEnabled(false)
	}
}

// untrackHTTPServer forgets srv once it stopped.
func (s *Server) untrackHTTPServer(srv *http.Server) {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	delete(s.httpServers, srv)
}

// EndKeepAlives turns keep-alives off on every HTTP server this dashboard
// runs: idle connections close now, and each response still being written
// carries Connection: close.
func (s *Server) EndKeepAlives() {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	s.keepAlivesOff = true
	for srv := range s.httpServers {
		srv.SetKeepAlivesEnabled(false)
	}
}
