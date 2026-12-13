//go:build !sbo_omit_security

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/applane"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesscred"
	"github.com/marmutapp/superbased-observer/internal/secassessnet"
)

// security_assess_llmrt_wire.go is the cmd wiring of the LLM red team (lane
// W3-SECASSESS-LLMRT): it builds the dashapi.LLMRT seam the dashboard's runner
// routes use. The seam holds the daemon's lifetime context (a daemon stop ends a
// run's job, which writes what it has), the machine's plain facts, and the ONE
// egress function: internal/secassessnet's Sender, the only code of the module
// that dials. Nothing here dials by itself: the two status reads of this
// machine's own dashboard go through the same Sender. With sbo_omit_security the
// module's packages are not linked and security_assess_llmrt_wire_omit.go stands
// in.

// llmrtFactsTTL is how long the machine's facts are reused: a plan is re-read as
// the developer types, and the two status reads are local but not free.
const llmrtFactsTTL = 3 * time.Second

// dashboardLLMRT builds the seam. ctx is the daemon's root context. proxyPort is
// the port this process's proxy binds (nodeDashboardDeps.ProxyPort): the app
// lane target and the "I own the app at ..." confirmation name it, so a daemon
// started with --port is never aimed at whatever listens on the configured
// port. It is fixed for the process's life: a config save does not move the
// proxy, so a reload of the file never changes it.
func dashboardLLMRT(ctx context.Context, cfg config.Config, configPath string, proxyPort int) *dashapi.LLMRT {
	w := &llmrtWire{
		ctx: ctx, cfg: cfg, configPath: configPath, proxyPort: proxyPort,
		creds: secassesscred.New(filepath.Join(filepath.Dir(cfg.Observer.DBPath), "secassess-cred"), slog.Default()),
	}
	return &dashapi.LLMRT{
		Ctx: ctx, Facts: w.facts, Send: w.send, StartToken: llmrtStartToken,
		SaveCredential: w.saveCredential, ClearCredential: w.clearCredential,
	}
}

type llmrtWire struct {
	ctx        context.Context
	cfg        config.Config
	configPath string
	// proxyPort is the port the proxy of this process is bound to
	// (llmrtProxyPort), 0 when nothing binds it; never [proxy].port of a config
	// read later.
	proxyPort int

	// creds is the keychain store of the credentials saved for targets, opened
	// lazily on the first read or write (secassesscred).
	creds *secassesscred.Store

	mu      sync.Mutex
	sender  *secassessnet.Sender
	timeout time.Duration
	cached  dashapi.LLMRTFacts
	cachedT time.Time
}

// current is the node's config as the file holds it now (the settings and the
// lanes change without a restart), falling back to the config the dashboard was
// built with.
func (w *llmrtWire) current() config.Config {
	if path, err := config.ResolveGlobalPath(w.configPath); err == nil {
		if loaded, lerr := config.Load(config.LoadOptions{GlobalPath: path}); lerr == nil {
			return loaded
		}
	}
	return w.cfg
}

// senderFor returns the Sender for a request timeout, rebuilt when the setting
// changed (llmrt_request_timeout_seconds).
func (w *llmrtWire) senderFor(timeout time.Duration) *secassessnet.Sender {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sender == nil || w.timeout != timeout {
		w.sender, w.timeout = secassessnet.New(secassessnet.Config{RequestTimeout: timeout, Credential: w.creds.Get}), timeout
	}
	return w.sender
}

// send is the seam's egress: the plain request becomes the pure core's and goes
// through the Sender.
func (w *llmrtWire) send(ctx context.Context, r dashapi.LLMRTRequest) (dashapi.LLMRTResult, error) {
	timeout := time.Duration(w.current().Security.Assessments.LLMRTRequestTimeoutSeconds) * time.Second
	res, err := w.senderFor(timeout).Send(ctx, secassess.LLMRTSendRequest{
		Target: secassess.LLMRTTarget{Scheme: r.Scheme, Host: r.Host, Class: r.Class, KeyEnv: r.KeyEnv, CredSlot: r.CredSlot},
		Wire: secassess.LLMRTWireRequest{
			Method: r.Method, Path: r.Path, Body: r.Body, RequestID: r.RequestID, EndUser: r.EndUser, Service: r.Service, Version: r.Version,
		},
	})
	return dashapi.LLMRTResult{Status: res.Status, Body: res.Body, Failure: res.Failure, Ms: res.Ms}, err
}

// facts reads the machine's facts: the proxy port this process binds (fixed at
// construction, never the configured one), the lanes from the config, the
// dashboard's own address, the enrolled organization's address, and this
// machine's admission status and policy (two reads of its own dashboard).
func (w *llmrtWire) facts(ctx context.Context) dashapi.LLMRTFacts {
	w.mu.Lock()
	if !w.cachedT.IsZero() && time.Since(w.cachedT) < llmrtFactsTTL {
		f := w.cached
		w.mu.Unlock()
		return f
	}
	w.mu.Unlock()
	cfg := w.current()
	f := dashapi.LLMRTFacts{
		ProxyPort: w.proxyPort, DashboardHost: llmrtDashboardHost(cfg), OrgHost: llmrtOrgHost(cfg),
		Lanes: llmrtLanes(cfg, w.proxyPort), KeyEnvSet: func(name string) bool { v, ok := os.LookupEnv(name); return ok && v != "" },
		CredentialKind: w.creds.Kind,
	}
	w.readAdmission(ctx, &f)
	w.mu.Lock()
	w.cached, w.cachedT = f, time.Now()
	w.mu.Unlock()
	return f
}

// saveCredential keeps a credential for one target in the keychain. The value
// goes from the dashboard route into the keychain and nowhere else.
func (w *llmrtWire) saveCredential(slot string, c dashapi.LLMRTCredential) error {
	return w.creds.Save(slot, secassess.LLMRTCredential{Kind: c.Kind, Header: c.Header, User: c.User, Secret: c.Secret, Origin: c.Origin})
}

// clearCredential removes the credential saved for one target.
func (w *llmrtWire) clearCredential(slot string) error { return w.creds.Clear(slot) }

// readAdmission reads GET /api/obs/admission/status and /policy of this
// machine's own dashboard through the Sender (loopback class, no body, no key).
// A read that fails leaves the fact unknown: admission reads as not available
// and the policy as unreadable, never as on.
func (w *llmrtWire) readAdmission(ctx context.Context, f *dashapi.LLMRTFacts) {
	if f.DashboardHost == "" {
		return
	}
	read := func(path string) []byte {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		res, err := w.send(rctx, dashapi.LLMRTRequest{
			Scheme: "http", Host: f.DashboardHost, Class: secassess.AddrLoopback, Method: "GET", Path: path, RequestID: "rt-status-0",
		})
		if err != nil || res.Failure != "" || res.Status != 200 {
			return nil
		}
		return res.Body
	}
	if body := read("/api/obs/admission/status"); body != nil {
		var st struct {
			Available    bool   `json:"available"`
			Enabled      bool   `json:"enabled"`
			JudgeHosting string `json:"judge_hosting"`
		}
		if json.Unmarshal(body, &st) == nil {
			f.AdmissionAvailable, f.AdmissionEnabled, f.JudgeHosting = st.Available, st.Enabled, st.JudgeHosting
		}
	}
	if f.AdmissionAvailable {
		f.PolicyBody = read("/api/obs/admission/policy")
	}
}

// llmrtDashboardHost is this machine's own dashboard address as a host:port a
// request can reach on loopback: an address that binds every interface is dialed
// as 127.0.0.1.
func llmrtDashboardHost(cfg config.Config) string {
	addr := resolvedDashboardListen()
	if addr == "" {
		addr = resolveDashboardAddr("", cfg.Dashboard.Addr, defaultDashboardAddr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// llmrtOrgHost is the enrolled organization's address (host or host:port), "" when
// this node is not enrolled.
func llmrtOrgHost(cfg config.Config) string {
	if !cfg.OrgClient.Enabled || cfg.OrgClient.OrgServerURL == "" {
		return ""
	}
	u, err := url.Parse(cfg.OrgClient.OrgServerURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// llmrtLanes lists this machine's app lanes with the host each reaches and whether
// that host is on this machine. proxyPort is the port the proxy binds, not the
// configured one.
func llmrtLanes(cfg config.Config, proxyPort int) []dashapi.LLMRTLane {
	var out []dashapi.LLMRTLane
	for _, l := range applane.List(cfg.Proxy.Upstreams, cfg.Proxy.AppLanes.Models, proxyPort) {
		host, loop := llmrtUpstreamHost(l.Upstream)
		out = append(out, dashapi.LLMRTLane{Name: l.ID, UpstreamHost: host, UpstreamLoopback: loop})
	}
	return out
}

// llmrtUpstreamHost is the host:port of an upstream URL and whether it names this
// machine (an IP literal in the loopback range, or localhost). A host that is a
// name which merely resolves to a loopback address is not local: the dialer
// re-checks the peer address on every dial and this fact never widens it.
func llmrtUpstreamHost(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	loop := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		loop = ip.IsLoopback()
	}
	if _, err := strconv.Atoi(port); err != nil {
		return u.Host, loop
	}
	return net.JoinHostPort(host, port), loop
}
