package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/ipclass"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/tunnelpipe"
	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// passthrough.go is the keyless OpenCode Zen pass-through (owner decision
// 2026-12-02; internal/zenpass holds the table and the rules). OpenCode Zen's
// free tier answers only the OpenCode client itself, so a launch with no Zen
// key cannot use the proxy's opencode-zen lane: the launcher points
// OpenCode's HTTPS_PROXY here instead, and this handler opens a CONNECT
// tunnel, unopened, to a zenpass.Hosts row only. Zen sees OpenCode's own TLS.
//
// What Observer keeps of a tunnel to the Zen API host: one api_turns row with
// provider "opencode", the model the launch named (the proxy user name; the
// request itself is encrypted), when it opened and how long it ran, zero
// tokens and zero cost, stop reason "pass_through". The bytes each way go to
// the daemon log. No prompt check can run on this route: the proxy never
// sees the request. The catalogue host is tunnelled but not recorded.
//
// Gates, in order: the feature is on (Options.ZenPassThrough: the [proxy]
// zen_pass_through switch and the Zen lane, fork review ZEN-3); an exposed
// listener without enforced client authentication refuses every tunnel (the
// app-lane rule); with client authentication enforced, the proxy password
// must be the client token; the target must be an exact zenpass.Hosts row;
// the organization does not rule the pass-through out (Options.ZenPassRefusal,
// asked per tunnel: a managed node whose organization enforces egress or
// admission refuses it, operator ruling for v1.49.2); the drain gate must be open (a draining or stopping proxy answers 503 with
// Retry-After, the way it answers any request); the default dialer refuses
// any resolved address that is not public; at most zenPassMaxTunnels tunnels
// run at once.
//
// Lifetime (fork review ZEN-1, ZEN-2; internal/tunnelpipe holds the rules): a
// tunnel holds a drain-gate slot while it runs, so an update's drain waits
// for it; while the gate is draining, or the proxy is stopping, the tunnel
// closes once no byte has crossed for tunnelpipe.DefaultQuiet (30 s, either
// way, so a streamed response that pauses is not cut), so an idle keep-alive
// tunnel never holds a drain or a restart. A tunnel no byte crosses for
// tunnelpipe.DefaultIdle is closed, and one older than
// tunnelpipe.DefaultMaxLife winds down (tunnelpipe.DefaultLifeQuiet). A stopping
// proxy waits for its tunnels within the same grace it gives requests
// (proxyShutdownGrace), then closes the rest. An open tunnel the
// organization comes to rule out closes at its next 30 s pause, and outright
// 30 s after the refusal (zenPassRefused, review R2-S4).

// zenPassMaxTunnels bounds the tunnels open at once.
const zenPassMaxTunnels = 64

// zenPassDialTimeout bounds the dial to the destination.
const zenPassDialTimeout = 15 * time.Second

// zenPassOpen counts the open tunnels (all proxies of the process; one in
// practice).
var zenPassOpen atomic.Int64

// zenPassLimits are a pass-through tunnel's bounds beyond the stop rule (a
// var for tests; zero fields take tunnelpipe's defaults).
var zenPassLimits = tunnelpipe.Limits{}

// zenTunnelSet is one proxy's open pass-through tunnels: what a stopping
// proxy winds down and waits for, since http.Server.Shutdown does not track
// a hijacked connection. The zero value is ready.
type zenTunnelSet struct {
	mu       sync.Mutex
	stopping bool
	open     map[*tunnelpipe.Tunnel]struct{}
	wg       sync.WaitGroup
}

// add registers a starting tunnel; false while the proxy is stopping.
func (s *zenTunnelSet) add(t *tunnelpipe.Tunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	if s.open == nil {
		s.open = map[*tunnelpipe.Tunnel]struct{}{}
	}
	s.open[t] = struct{}{}
	s.wg.Add(1)
	return true
}

// remove forgets a finished tunnel.
func (s *zenTunnelSet) remove(t *tunnelpipe.Tunnel) {
	s.mu.Lock()
	_, ok := s.open[t]
	delete(s.open, t)
	s.mu.Unlock()
	if ok {
		s.wg.Done()
	}
}

// isStopping reports whether the proxy is stopping.
func (s *zenTunnelSet) isStopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

// count is the number of open tunnels.
func (s *zenTunnelSet) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open)
}

// shutdown refuses new tunnels, lets each open one close once it has been
// quiet for tunnelpipe.Limits.Quiet, and waits for them until ctx is done;
// then it closes the rest and reports how many it had to close. A tunnel
// leaves the set only after serveConnect has written its record
// (recordZenPass, bounded at 10 s), so a stop can run up to that much past
// ctx: bounded, and it keeps the record.
func (s *zenTunnelSet) shutdown(ctx context.Context) int {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return 0
	case <-ctx.Done():
	}
	s.mu.Lock()
	rest := make([]*tunnelpipe.Tunnel, 0, len(s.open))
	for t := range s.open {
		rest = append(rest, t)
	}
	s.mu.Unlock()
	for _, t := range rest {
		t.Close()
	}
	<-done
	return len(rest)
}

// shutdownTunnels is Serve's tunnel half of a graceful stop (ZEN-1): it runs
// beside http.Server.Shutdown, within the same grace.
func (p *Proxy) shutdownTunnels(ctx context.Context) {
	if n := p.zenTunnels.shutdown(ctx); n > 0 {
		p.logger.Warn("proxy: OpenCode Zen pass-through tunnels outlived the shutdown grace; closed them", "tunnels", n)
	}
}

// zenPassWindingDown reports whether a tunnel should close at its next quiet
// moment: the proxy is stopping, or its drain gate is draining (an update).
// A drain gate without a Draining method only holds the slot.
func (p *Proxy) zenPassWindingDown() bool {
	if p.zenTunnels.isStopping() {
		return true
	}
	if d, ok := p.drainGate.(interface{ Draining() bool }); ok && d.Draining() {
		return true
	}
	return false
}

// zenPassRefused reports whether the organization now rules the
// pass-through out (Options.ZenPassRefusal), asked on every tick of an open
// tunnel (v1.49.2 review R2-S4: before, only a new CONNECT asked, so a
// tunnel opened before the grant changed ran on). A refused tunnel closes
// at its next pause of tunnelpipe.Limits.Quiet, and outright once the
// refusal has stood that long (tunnelpipe's refusal rule).
func (p *Proxy) zenPassRefused() bool {
	return p.zenRefusal != nil && p.zenRefusal() != ""
}

// errZenPassNotPublic refuses a destination that resolved to an address
// that is not public.
var errZenPassNotPublic = errors.New("the pass-through reaches public addresses only")

// zenPassDefaultDial dials addr, refusing any address that is not public at
// dial time (so a DNS answer cannot turn the tunnel onto this machine or the
// local network).
func zenPassDefaultDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: zenPassDialTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || ipclass.Classify(ip) != ipclass.ClassPublic {
				return errZenPassNotPublic
			}
			return nil
		},
	}
	return d.DialContext(ctx, network, addr)
}

// writeConnectRefusal answers a refused CONNECT (plain text: the client is a
// proxy-aware HTTP stack, and OpenCode shows the status).
func writeConnectRefusal(w http.ResponseWriter, status int, msg string) {
	writeConnectRefusalRetry(w, status, msg, 0)
}

// writeConnectRefusalRetry is writeConnectRefusal with a Retry-After hint in
// seconds (0 sends none): a draining or stopping proxy's refusal is
// retryable, as writeDrainRefusal's is for a request.
func writeConnectRefusalRetry(w http.ResponseWriter, status int, msg string, retryAfter int) {
	if status == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="observer"`)
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "observer proxy: "+msg+"\n")
}

// serveConnect handles one CONNECT.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	if !p.zenPass {
		writeConnectRefusal(w, http.StatusMethodNotAllowed, "this proxy opens no tunnels")
		return
	}
	if p.listenExposed.Load() && !p.ClientAuthEnforced() {
		writeConnectRefusal(w, http.StatusForbidden, "tunnels are refused on a listener that is not loopback while client authentication is off")
		return
	}
	label, pass := zenpass.ParseProxyAuth(r.Header.Get("Proxy-Authorization"))
	if p.ClientAuthEnforced() && subtle.ConstantTimeCompare([]byte(pass), []byte(p.clientAuth.token)) != 1 {
		p.clientAuth.refused.Add(1)
		writeConnectRefusal(w, http.StatusProxyAuthRequired, "the client token is required (as the proxy password)")
		return
	}
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	host, ok := zenpass.Allow(target)
	if !ok {
		p.logger.Info("proxy: refused a tunnel outside the OpenCode Zen pass-through", "target", target)
		writeConnectRefusal(w, http.StatusForbidden, fmt.Sprintf("only OpenCode Zen is passed through (%s); add other hosts to NO_PROXY", zenPassHostList()))
		return
	}
	// The organization's rule (ZEN-3): asked per tunnel, so a grant that
	// changes while the daemon runs takes effect on the next CONNECT.
	if p.zenRefusal != nil {
		if why := p.zenRefusal(); why != "" {
			p.logger.Info("proxy: refused an OpenCode Zen pass-through tunnel", "why", why)
			writeConnectRefusal(w, http.StatusForbidden, "the OpenCode Zen pass-through is off: "+why)
			return
		}
	}
	// The drain gate (ZEN-1): a tunnel is admitted like a request and
	// holds its slot while it runs, so an update's drain waits for it.
	if p.drainGate != nil {
		if !p.drainGate.Enter() {
			writeConnectRefusalRetry(w, http.StatusServiceUnavailable, drainRefusalMessage, p.drainGate.RetryAfterSeconds())
			return
		}
		defer p.drainGate.Leave()
	}
	if p.zenTunnels.isStopping() {
		writeConnectRefusalRetry(w, http.StatusServiceUnavailable, "the proxy is stopping; retry shortly", 1)
		return
	}
	if zenPassOpen.Add(1) > zenPassMaxTunnels {
		zenPassOpen.Add(-1)
		writeConnectRefusal(w, http.StatusServiceUnavailable, "too many pass-through tunnels are open")
		return
	}
	defer zenPassOpen.Add(-1)

	// The session, while the client's socket is still there to resolve
	// (the same order resolveAPITurnSessionID uses: a hosted run's relay
	// names the run; otherwise the process that owns the socket).
	session := ""
	if run := r.Header.Get(sandboxvocab.RelayRunHeader); run != "" {
		session = sandboxvocab.RelaySessionID(run, "")
	}
	if session == "" && p.sessions != nil {
		if sid, ok, err := p.sessions.Resolve(r.Context(), r.RemoteAddr); err == nil && ok {
			session = sid
		}
	}

	dial := p.zenDial
	if dial == nil {
		dial = zenPassDefaultDial
	}
	dctx, cancel := context.WithTimeout(r.Context(), zenPassDialTimeout)
	up, err := dial(dctx, "tcp", net.JoinHostPort(host.Name, fmt.Sprint(host.Port)))
	cancel()
	if err != nil {
		p.logger.Warn("proxy: OpenCode Zen pass-through could not reach its host", "host", host.Name, "err", err)
		writeConnectRefusal(w, http.StatusBadGateway, "could not reach "+host.Name)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		writeConnectRefusal(w, http.StatusInternalServerError, "this connection cannot carry a tunnel")
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	lim := zenPassLimits
	lim.Stop = p.zenPassWindingDown
	lim.Refuse = p.zenPassRefused
	tun := tunnelpipe.New(client, up, lim)
	if !p.zenTunnels.add(tun) {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = client.Close()
		_ = up.Close()
		return
	}
	defer p.zenTunnels.remove(tun)
	start := time.Now()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = up.Close()
		return
	}
	if n := buf.Reader.Buffered(); n > 0 {
		b, _ := buf.Reader.Peek(n)
		m, err := up.Write(b)
		tun.AddSent(int64(m))
		if err != nil {
			_ = client.Close()
			_ = up.Close()
			return
		}
	}
	st := tun.Run()
	dur := time.Since(start)
	p.logger.Info("proxy: OpenCode Zen pass-through closed", "host", host.Name, "model", label, "sent_bytes", st.Sent, "received_bytes", st.Received, "duration_ms", dur.Milliseconds(), "reason", st.Reason)
	if host.Call && p.sink != nil {
		p.recordZenPass(start, dur, label, session)
	}
}

// recordZenPass writes the free Zen call of one tunnel.
func (p *Proxy) recordZenPass(start time.Time, dur time.Duration, label, session string) {
	turn := models.APITurn{
		SessionID:       session,
		Timestamp:       start,
		Provider:        zenpass.Provider,
		Model:           label,
		RequestID:       "zenpass-" + newRequestID(),
		TotalResponseMS: dur.Milliseconds(),
		StopReason:      zenpass.StopReason,
		Source:          "proxy",
	}
	ctx, cancel := context.WithTimeout(context.Background(), turnInsertTimeout)
	defer cancel()
	if _, err := p.sink.InsertAPITurn(ctx, turn); err != nil {
		p.logger.Warn("proxy: insert OpenCode Zen pass-through call", "err", err)
		return
	}
	p.noteActivity(ActivityTurn)
}

// zenPassHostList names the pass-through hosts.
func zenPassHostList() string {
	s := ""
	for i, h := range zenpass.Hosts {
		if i > 0 {
			s += ", "
		}
		s += h.Name
	}
	return s
}
