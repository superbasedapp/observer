package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/internal/ipclass"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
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
// Gates, in order: the feature is on (Options.ZenPassThrough); an exposed
// listener without enforced client authentication refuses every tunnel (the
// app-lane rule); with client authentication enforced, the proxy password
// must be the client token; the target must be an exact zenpass.Hosts row;
// the default dialer refuses any resolved address that is not public; at
// most zenPassMaxTunnels tunnels run at once.

// zenPassMaxTunnels bounds the tunnels open at once.
const zenPassMaxTunnels = 64

// zenPassDialTimeout bounds the dial to the destination.
const zenPassDialTimeout = 15 * time.Second

// zenPassOpen counts the open tunnels (all proxies of the process; one in
// practice).
var zenPassOpen atomic.Int64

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
	if status == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="observer"`)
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
	start := time.Now()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = up.Close()
		return
	}
	var sent, recv int64
	if n := buf.Reader.Buffered(); n > 0 {
		b, _ := buf.Reader.Peek(n)
		m, err := up.Write(b)
		sent += int64(m)
		if err != nil {
			_ = client.Close()
			_ = up.Close()
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(up, client)
		sent += n
		closeWrite(up)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, up)
		recv = n
		closeWrite(client)
	}()
	wg.Wait()
	_ = client.Close()
	_ = up.Close()
	dur := time.Since(start)
	p.logger.Info("proxy: OpenCode Zen pass-through closed", "host", host.Name, "model", label, "sent_bytes", sent, "received_bytes", recv, "duration_ms", dur.Milliseconds())
	if host.Call && p.sink != nil {
		p.recordZenPass(start, dur, label, session)
	}
}

// closeWrite half-closes a connection's write side where it can, so the
// other direction can finish; otherwise it closes it.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
