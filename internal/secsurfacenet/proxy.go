package secsurfacenet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// The proxy's caps on one request and one answer.
const (
	maxProxyBody   = 1 << 20
	maxProxyAnswer = 2 << 20
)

// proxyMethods are the request methods the proxy sends on. nuclei's
// intrusive templates are excluded by tag; these are what the rest use.
var proxyMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "OPTIONS": true, "DELETE": true}

// Proxy starts a loopback HTTP proxy for nuclei. It accepts only its own
// random credential, lets a request through only to this host on ports,
// ends nuclei's TLS itself (nuclei does not check certificates) and sends
// each request on through the host's own client: counted, paced, pinned to
// the checked address, no redirect followed, no cookie or credential
// passed on. Once the budget refuses a request it answers 429 and calls
// onLimit.
func (h *hostNet) Proxy(ctx context.Context, ports []int, onLimit func()) (string, func() secsurface.ProxyCounts, error) {
	allowed := map[string]bool{}
	for _, p := range ports {
		allowed[strconv.Itoa(p)] = true
	}
	secretB := make([]byte, 16)
	if _, err := rand.Read(secretB); err != nil {
		return "", nil, err
	}
	secret := hex.EncodeToString(secretB)
	cert, err := selfSigned(h.name)
	if err != nil {
		return "", nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	p := &proxy{h: h, ctx: ctx, allowed: allowed, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte("sbo:"+secret)), cert: cert, onLimit: onLimit, conns: map[net.Conn]bool{}}
	go p.serve(ln)
	stop := func() secsurface.ProxyCounts {
		_ = ln.Close()
		p.mu.Lock()
		for c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		return secsurface.ProxyCounts{Sent: int(p.sent.Load()), NoAnswer: int(p.noAnswer.Load())}
	}
	return "http://sbo:" + secret + "@" + ln.Addr().String(), stop, nil
}

type proxy struct {
	h       *hostNet
	ctx     context.Context
	allowed map[string]bool
	auth    string
	cert    tls.Certificate
	onLimit func()
	once    sync.Once
	// sent counts the requests that went to the host; noAnswer those that
	// got none (answered 502 here).
	sent, noAnswer atomic.Int64

	mu    sync.Mutex
	conns map[net.Conn]bool
}

func (p *proxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns[c] = true
		p.mu.Unlock()
		go func() {
			defer func() {
				_ = c.Close()
				p.mu.Lock()
				delete(p.conns, c)
				p.mu.Unlock()
			}()
			p.handle(c)
		}()
	}
}

func (p *proxy) handle(c net.Conn) {
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Header.Get("Proxy-Authorization") != p.auth {
		writeStatus(c, http.StatusProxyAuthRequired, "proxy credential required")
		return
	}
	if req.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(req.Host)
		if err != nil || !strings.EqualFold(host, p.h.name) || !p.allowed[port] {
			writeStatus(c, http.StatusForbidden, "only the ticked host is reachable")
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{p.cert}, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(p.ctx); err != nil {
			return
		}
		n, _ := strconv.Atoi(port)
		p.loop(tc, bufio.NewReader(tc), "https", n)
		return
	}
	p.loopFirst(c, br, req)
}

// loopFirst serves a plain-HTTP proxied request already read, then the
// rest on the connection.
func (p *proxy) loopFirst(c net.Conn, br *bufio.Reader, req *http.Request) {
	for {
		if req.URL.Scheme != "http" {
			writeStatus(c, http.StatusBadRequest, "only http:// requests or CONNECT")
			return
		}
		port := req.URL.Port()
		if port == "" {
			port = "80"
		}
		if !strings.EqualFold(req.URL.Hostname(), p.h.name) || !p.allowed[port] {
			writeStatus(c, http.StatusForbidden, "only the ticked host is reachable")
			return
		}
		n, _ := strconv.Atoi(port)
		if !p.one(c, req, "http", n) {
			return
		}
		var err error
		if req, err = http.ReadRequest(br); err != nil {
			return
		}
		if req.Header.Get("Proxy-Authorization") != p.auth {
			writeStatus(c, http.StatusProxyAuthRequired, "proxy credential required")
			return
		}
	}
}

// loop serves the requests nuclei sends inside a CONNECT tunnel.
func (p *proxy) loop(c net.Conn, br *bufio.Reader, scheme string, port int) {
	for {
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Host != "" {
			if h, _, err := net.SplitHostPort(req.Host); err == nil {
				req.Host = h
			}
			if !strings.EqualFold(req.Host, p.h.name) {
				writeStatus(c, http.StatusForbidden, "only the ticked host is reachable")
				return
			}
		}
		req.URL.Scheme, req.URL.Host = scheme, p.h.name
		if !p.one(c, req, scheme, port) {
			return
		}
	}
}

// one sends req on and writes the answer back; false ends the connection.
func (p *proxy) one(c net.Conn, req *http.Request, scheme string, port int) bool {
	if !proxyMethods[req.Method] {
		writeStatus(c, http.StatusMethodNotAllowed, "method not sent on")
		return false
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxProxyBody+1))
	if err != nil || len(body) > maxProxyBody {
		writeStatus(c, http.StatusRequestEntityTooLarge, "request body too large")
		return false
	}
	path := req.URL.RequestURI()
	out, err := http.NewRequest(req.Method, scheme+"://"+p.h.name+path, bytes.NewReader(body)) //nolint:gosec // G704: the host is the ticked host, never the request's; h.do sends it only to its checked, pinned address
	if err != nil {
		writeStatus(c, http.StatusBadRequest, "bad request")
		return false
	}
	for k, v := range req.Header {
		if hopHeader(k) {
			continue
		}
		out.Header[k] = append([]string(nil), v...)
	}
	res, answer, _, err := p.h.do(p.ctx, scheme, port, out, maxProxyAnswer)
	if err != nil {
		if errors.Is(err, secsurface.ErrLimit) {
			p.once.Do(p.onLimit)
			writeStatus(c, http.StatusTooManyRequests, "the request limit for this host was reached")
			return false
		}
		if p.ctx.Err() == nil {
			p.sent.Add(1)
			p.noAnswer.Add(1)
		}
		writeStatus(c, http.StatusBadGateway, "the host did not answer")
		return p.ctx.Err() == nil
	}
	p.sent.Add(1)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", res.StatusCode, http.StatusText(res.StatusCode))
	for k, v := range res.Header {
		if hopHeader(k) || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, x := range v {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, strings.NewReplacer("\r", "", "\n", "").Replace(x))
		}
	}
	fmt.Fprintf(&buf, "Content-Length: %d\r\n\r\n", len(answer))
	if req.Method != http.MethodHead {
		buf.Write(answer)
	}
	_, err = c.Write(buf.Bytes())
	return err == nil
}

func hopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func writeStatus(c net.Conn, code int, msg string) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", code, http.StatusText(code), len(msg), msg)
}

// selfSigned is a throwaway certificate for name, used only between nuclei
// and the loopback proxy.
func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(6 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
