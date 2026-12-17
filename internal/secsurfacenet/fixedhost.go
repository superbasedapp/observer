package secsurfacenet

import (
	"context"
	"net"
	"net/http"
	"net/url"
)

// fixedHostDial is the dialer of a download from one fixed public host (the
// pinned templates archive, Cert Spotter). Every address it dials is refused
// when secsurface.Refusal refuses it (private, loopback, link-local, cloud
// metadata), except the HTTPS proxy the person configured for that URL
// (HTTPS_PROXY), which often runs on their own machine: refusing it would
// make the download impossible behind a local proxy. The exception is the
// proxy's own address exactly as configured, and only for the URL given.
func fixedHostDial(target string, proxy func(*http.Request) (*url.URL, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	strict := &net.Dialer{Timeout: RequestTimeout, Control: refuseControl}
	plain := &net.Dialer{Timeout: RequestTimeout}
	viaProxy := proxyAddr(target, proxy)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if viaProxy != "" && addr == viaProxy {
			return plain.DialContext(ctx, network, addr)
		}
		return strict.DialContext(ctx, network, addr)
	}
}

// proxyAddr is the host:port the transport dials for target's proxy, or ""
// when target goes direct.
func proxyAddr(target string, proxy func(*http.Request) (*url.URL, error)) string {
	if proxy == nil {
		return ""
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return ""
	}
	u, err := proxy(req)
	if err != nil || u == nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
