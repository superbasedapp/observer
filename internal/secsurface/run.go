package secsurface

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secdast"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// ErrLimit is what the net layer returns once a host's budget is spent.
var ErrLimit = errors.New("the request limit for this host was reached")

// ErrPortClosed is what the net layer wraps a connection the host actively
// refused in: the port answered that nothing listens there. Any other
// failure (a timeout above all) is no answer, which proves nothing.
var ErrPortClosed = errors.New("the port refused the connection")

// PartRemoved is the part of a finding on a host the person removed from
// the domain's list: it closes with the next run that was not stopped.
const PartRemoved = "removed"

// Resolution is what DNS said about a host.
type Resolution struct {
	// CNAMEs is the alias chain, in order.
	CNAMEs []string
	// Addrs are the addresses the name resolved to.
	Addrs []netip.Addr
	// NotFound: the name (or the end of its alias chain) does not exist.
	NotFound bool
}

// Net is the network a run uses. The production Net is
// internal/secsurfacenet; tests pass their own.
type Net interface {
	// TXT reads the TXT records of name.
	TXT(ctx context.Context, name string) ([]string, error)
	// Resolve reads a host's alias chain and addresses.
	Resolve(ctx context.Context, host string) (Resolution, error)
	// Host binds host to the one address that was resolved and checked;
	// every connection to the host dials only that address, counted
	// against b. It refuses an address Refusal refuses.
	Host(host string, addr netip.Addr, b *Budget) (HostNet, error)
}

// HostNet is one host bound to its checked address.
type HostNet interface {
	// Connect opens and closes a TCP connection to port.
	Connect(ctx context.Context, port int) error
	// TLS makes a handshake on port (and one capped at TLS 1.1) and
	// reports the certificate facts.
	TLS(ctx context.Context, port int) (CertFacts, error)
	// Fetch is the shared HTTP check table's lane, bound to the host.
	Fetch(scheme string, port int) secdast.Fetch
	// Get makes one GET of path and reads at most max bytes of the body.
	Get(ctx context.Context, scheme string, port int, path string, max int) (int, []byte, error)
	// Proxy starts a loopback HTTP proxy that lets requests through to
	// this host on ports only, each counted and paced like the host's own;
	// onLimit is called once the budget refuses one. stop closes it and
	// says how many requests went to the host and how many got no answer.
	Proxy(ctx context.Context, ports []int, onLimit func()) (proxyURL string, stop func() ProxyCounts, err error)
}

// ProxyCounts is what one tick's proxy sent on: Sent requests went to the
// host, NoAnswer of them got no answer (the proxy said 502, which nuclei
// takes as an ordinary answer and still exits cleanly).
type ProxyCounts struct {
	Sent     int
	NoAnswer int
}

// Unanswered is why a tick is not complete when more than 1 in 100 of its
// requests got no answer from the host ("" when within that).
func (c ProxyCounts) Unanswered() string {
	if c.NoAnswer == 0 || c.NoAnswer*100 <= c.Sent {
		return ""
	}
	return strconv.Itoa(c.NoAnswer) + " of " + strconv.Itoa(c.Sent) + " requests got no answer from the host (more than 1 in 100)"
}

// NucleiRun is one tick's answer for one target.
type NucleiRun struct {
	Hits []NucleiHit
	// Completed: nuclei ran every selected template and exited cleanly.
	Completed bool
	// Reason says why not ("" when completed).
	Reason string
}

// Nuclei runs one tick against target through proxyURL. Nil when nuclei is
// not available here; a ticked run then says so.
type Nuclei func(ctx context.Context, t Tick, target, proxyURL string, l Limits) NucleiRun

// Input is one run.
type Input struct {
	Domain Domain
	Limits Limits
	// Ports default to DefaultPorts.
	Ports []int
	// Ticks are the nuclei ticks the person ticked for this run.
	Ticks []Tick
	// Nuclei runs a tick; nil when not available (the reason in
	// NucleiMissing).
	Nuclei        Nuclei
	NucleiMissing string
	// Logs, when set, lists names under the domain seen in certificate logs
	// (Cert Spotter, with the person's own key). It is called only after
	// the proof holds; its names are listed in Found, never checked.
	Logs func(ctx context.Context, domain string) []string
	// NotFoundPath is the random missing page the HTTP checks ask for.
	NotFoundPath string
	// Now is the clock.
	Now func() time.Time
}

// HostState is how far a host got.
type HostState string

// The host states.
const (
	HostChecked    HostState = "checked"
	HostNoWebPort  HostState = "no_web_port"
	HostNoAnswer   HostState = "no_answer"
	HostNoName     HostState = "no_such_name"
	HostPartial    HostState = "partial"
	HostLimit      HostState = "limit"
	HostStopped    HostState = "stopped"
	HostThirdParty HostState = "third_party"
	HostRefused    HostState = "refused"
	HostNotProven  HostState = "not_proven"
	HostNotTicked  HostState = "not_ticked"
	HostDNSFailed  HostState = "dns_failed"
)

// TickResult is one tick on one port.
type TickResult struct {
	Tick      Tick   `json:"tick"`
	Completed bool   `json:"completed"`
	Reason    string `json:"reason,omitempty"`
	Hits      int    `json:"hits"`
}

// PortResult is one open web port.
type PortResult struct {
	Port   int        `json:"port"`
	Scheme string     `json:"scheme"`
	TLS    *CertFacts `json:"tls,omitempty"`
	// Outcome is the HTTP checks' outcome (secdast's vocabulary).
	Outcome string       `json:"outcome"`
	Ticks   []TickResult `json:"ticks,omitempty"`
}

// HostResult is one host's run.
type HostResult struct {
	Host     string       `json:"host"`
	State    HostState    `json:"state"`
	Reason   string       `json:"reason,omitempty"`
	Address  string       `json:"address,omitempty"`
	Provider string       `json:"provider,omitempty"`
	Ports    []PortResult `json:"ports,omitempty"`
	// Closed are the ports that refused the connection (nothing listens).
	Closed []int `json:"closed,omitempty"`
	// NoAnswer are the ports that did not answer at all (a timeout): older
	// findings there stay open.
	NoAnswer []int `json:"no_answer,omitempty"`
	Requests int   `json:"requests"`
}

// Result is one run of one domain.
type Result struct {
	Domain      string       `json:"domain"`
	Method      Method       `json:"method"`
	Proven      bool         `json:"proven"`
	ProofDetail string       `json:"proof_detail"`
	Hosts       []HostResult `json:"hosts"`
	// Found are names under the domain seen in certificates that the
	// person has not entered: listed, never checked until entered.
	Found        []string  `json:"found,omitempty"`
	Hits         []Hit     `json:"hits"`
	Ticks        []Tick    `json:"ticks,omitempty"`
	Limits       Limits    `json:"limits"`
	LimitStopped bool      `json:"limit_stopped"`
	Stopped      bool      `json:"stopped"`
	Started      time.Time `json:"started"`
	Finished     time.Time `json:"finished"`
}

// Run proves the domain, then checks each ticked host. No proof means no
// connection to any host; a host's every connection goes to the one
// address that was resolved and checked; a host pointing at someone else's
// service is listed and not checked. progress, when set, is called after
// each host with the result so far.
func Run(ctx context.Context, in Input, n Net, progress func(Result)) Result {
	now := in.Now
	if now == nil {
		now = time.Now
	}
	l := in.Limits.Normalize()
	ports := in.Ports
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	d := in.Domain
	r := Result{Domain: d.Name, Method: d.Method, Limits: l, Ticks: append([]Tick(nil), in.Ticks...), Started: now().UTC(), Hits: []Hit{}}
	defer func() { r.Finished = now().UTC() }()

	r.Proven, r.ProofDetail = prove(ctx, d, n, l)
	if !r.Proven {
		for _, h := range d.Hosts {
			r.Hosts = append(r.Hosts, HostResult{Host: h, State: HostNotProven, Reason: "the domain is not proven; nothing was sent to it"})
		}
		r.Finished = now().UTC()
		return r
	}
	found := map[string]bool{}
	for _, host := range d.Hosts {
		if ctx.Err() != nil {
			r.Stopped = true
			r.Hosts = append(r.Hosts, HostResult{Host: host, State: HostStopped, Reason: "stopped before this host"})
			continue
		}
		hr := HostResult{Host: host}
		switch {
		case !d.Ticks(host):
			hr.State, hr.Reason = HostNotTicked, "not ticked for this run"
		case !Covers(d.Method, d.Name, host):
			hr.State, hr.Reason = HostNotProven, "the file proof covers "+d.Name+" only; add the DNS record to check names under it"
		default:
			hits := checkHost(ctx, in, n, l, ports, host, &hr, found)
			r.Hits = append(r.Hits, hits...)
		}
		if hr.State == HostLimit {
			r.LimitStopped = true
		}
		if hr.State == HostStopped {
			r.Stopped = true
		}
		r.Hosts = append(r.Hosts, hr)
		if progress != nil {
			progress(r)
		}
	}
	if in.Logs != nil && ctx.Err() == nil {
		for _, name := range in.Logs(ctx, d.Name) {
			if h, err := ValidateHost(name, d.Name); err == nil {
				found[h] = true
			}
		}
	}
	for name := range found {
		if !contains(d.Hosts, name) {
			r.Found = append(r.Found, name)
		}
	}
	sort.Strings(r.Found)
	r.Finished = now().UTC()
	return r
}

// prove checks the domain's proof again: the TXT record (DNS only), or the
// proof file with one GET to the domain name (HTTPS, then plain HTTP), under
// the same address rules as every other connection.
func prove(ctx context.Context, d Domain, n Net, l Limits) (bool, string) {
	switch d.Method {
	case MethodDNS:
		recs, err := n.TXT(ctx, TXTName(d.Name))
		if err != nil {
			return false, "the TXT record at " + TXTName(d.Name) + " could not be read: " + err.Error()
		}
		if TXTProves(recs, d.Token) {
			return true, "TXT record at " + TXTName(d.Name)
		}
		return false, "no TXT record at " + TXTName(d.Name) + " carries " + ProofValue(d.Token)
	case MethodFile:
		res, err := n.Resolve(ctx, d.Name)
		if err != nil || res.NotFound || len(res.Addrs) == 0 {
			return false, d.Name + " does not resolve"
		}
		for _, a := range res.Addrs {
			if why := Refusal(a); why != "" {
				return false, d.Name + " resolves to a " + why + "; it is never contacted"
			}
		}
		h, err := n.Host(d.Name, res.Addrs[0], NewBudget(2, l.RatePerSecond))
		if err != nil {
			return false, err.Error()
		}
		for _, try := range []struct {
			scheme string
			port   int
		}{{"https", 443}, {"http", 80}} {
			status, body, err := h.Get(ctx, try.scheme, try.port, WellKnownPath, MaxProofBody)
			if err == nil && status == 200 && FileProves(body, d.Token) {
				return true, "proof file at " + try.scheme + "://" + d.Name + WellKnownPath
			}
		}
		return false, "no proof file at " + d.Name + WellKnownPath + " carries " + ProofValue(d.Token)
	default:
		return false, "no proof method"
	}
}

func checkHost(ctx context.Context, in Input, n Net, l Limits, ports []int, host string, hr *HostResult, found map[string]bool) []Hit {
	var hits []Hit
	res, err := n.Resolve(ctx, host)
	if err != nil {
		hr.State, hr.Reason = HostDNSFailed, "the name could not be looked up: "+err.Error()
		return nil
	}
	if provider, target, ok := ThirdParty(res.CNAMEs); ok {
		hr.State, hr.Provider = HostThirdParty, provider
		hr.Reason = "points at " + provider + " (" + target + "); listed, not checked"
		if res.NotFound {
			hits = append(hits, Hit{Check: "surface.dns.dangling", Host: host, Evidence: "alias " + target + " (" + provider + ") does not resolve", Driver: Driver})
		}
		return hits
	}
	if res.NotFound || len(res.Addrs) == 0 {
		hr.State, hr.Reason = HostNoName, "the name does not resolve"
		return nil
	}
	for _, a := range res.Addrs {
		if why := Refusal(a); why != "" {
			hr.State, hr.Reason, hr.Address = HostRefused, "resolves to a "+why+"; it is never contacted", a.String()
			return nil
		}
	}
	addr := res.Addrs[0]
	hr.Address = addr.String()
	b := NewBudget(l.PerHost, l.RatePerSecond)
	h, err := n.Host(host, addr, b)
	if err != nil {
		hr.State, hr.Reason = HostRefused, err.Error()
		return nil
	}
	defer func() { hr.Requests = b.Used() }()
	partial := ""
	stop := func() bool {
		switch {
		case ctx.Err() != nil:
			hr.State, hr.Reason = HostStopped, "stopped"
			return true
		case b.Hit():
			hr.State, hr.Reason = HostLimit, "stopped at the limit of "+strconv.Itoa(l.PerHost)+" requests for this host"
			return true
		}
		return false
	}
	for _, port := range ports {
		if stop() {
			return hits
		}
		if err := h.Connect(ctx, port); err != nil {
			switch {
			case errors.Is(err, ErrPortClosed):
				hr.Closed = append(hr.Closed, port)
			case errors.Is(err, ErrLimit), ctx.Err() != nil:
				// stop() says so on the next turn.
			default:
				hr.NoAnswer = append(hr.NoAnswer, port)
			}
			continue
		}
		pr := PortResult{Port: port, Scheme: "http"}
		if facts, err := h.TLS(ctx, port); err == nil {
			f := facts
			pr.Scheme, pr.TLS = "https", &f
			hits = append(hits, TLSHits(host, port, facts, in.Now())...)
			for _, name := range facts.Names {
				name = strings.TrimPrefix(name, "*.")
				if n, err := ValidateHost(name, in.Domain.Name); err == nil {
					found[n] = true
				}
			}
		}
		if stop() {
			hr.Ports = append(hr.Ports, pr)
			return hits
		}
		t := secdast.Target{Scheme: pr.Scheme, Host: host, Port: strconv.Itoa(port), Path: "/"}
		rep := secdast.Run(ctx, t, in.NotFoundPath, h.Fetch(pr.Scheme, port))
		pr.Outcome = rep.Outcome
		hits = append(hits, FromDAST(host, port, rep.Hits)...)
		if rep.Outcome != secdast.OutcomeComplete && partial == "" {
			partial = "port " + strconv.Itoa(port) + ": " + rep.Outcome
		}
		for _, tick := range in.Ticks {
			if stop() {
				hr.Ports = append(hr.Ports, pr)
				return hits
			}
			tr, th := runTick(ctx, in, h, b, l, tick, host, pr.Scheme, port)
			hits = append(hits, th...)
			pr.Ticks = append(pr.Ticks, tr)
		}
		hr.Ports = append(hr.Ports, pr)
	}
	if stop() {
		return hits
	}
	switch {
	case len(hr.Ports) == 0 && len(hr.Closed) == 0:
		hr.State, hr.Reason = HostNoAnswer, "no web port answered ("+portList(ports)+"); the host may be down or drop connections, so its older findings stay open"
	case len(hr.Ports) == 0:
		hr.State, hr.Reason = HostNoWebPort, "no web port is open ("+portList(ports)+")"
	case partial != "":
		hr.State, hr.Reason = HostPartial, partial
	default:
		hr.State = HostChecked
	}
	return hits
}

// runTick runs one nuclei tick on one port through the host's own proxy.
// It is complete only when nuclei finished, the limit did not stop it, and
// at most 1 in 100 of its requests got no answer from the host.
func runTick(ctx context.Context, in Input, h HostNet, b *Budget, l Limits, tick Tick, host, scheme string, port int) (TickResult, []Hit) {
	tr := TickResult{Tick: tick}
	if in.Nuclei == nil {
		tr.Reason = in.NucleiMissing
		return tr, nil
	}
	tickCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	proxyURL, closeProxy, err := h.Proxy(tickCtx, []int{port}, cancel)
	if err != nil {
		tr.Reason = "the check proxy did not start: " + err.Error()
		return tr, nil
	}
	nr := in.Nuclei(tickCtx, tick, scheme+"://"+host+":"+strconv.Itoa(port), proxyURL, l)
	counts := closeProxy()
	if b.Hit() && nr.Completed {
		nr.Completed, nr.Reason = false, "stopped at the limit of "+strconv.Itoa(l.PerHost)+" requests for this host"
	}
	if why := counts.Unanswered(); why != "" && nr.Completed {
		nr.Completed, nr.Reason = false, why
	}
	tr.Completed, tr.Reason, tr.Hits = nr.Completed, nr.Reason, len(nr.Hits)
	hits := make([]Hit, 0, len(nr.Hits))
	for _, nh := range nr.Hits {
		hits = append(hits, HitFromNuclei(tick, host, port, nh))
	}
	return tr, hits
}

func portList(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}

// Coverage is the run's coverage for one engine (Driver or a tick's): a
// domain run closes older findings only when every host the person entered
// was ticked and checked in full, with no limit or stop. A host pointing at
// someone else's service is listed in the notes, not skipped. Not checked
// is never clean.
func (r Result) Coverage(driver string) secscan.Coverage {
	cov := secscan.Coverage{}
	if !r.Proven {
		cov.Outcome, cov.Reason = secscan.OutcomeNotScanned, "not_proven"
		cov.Notes = []string{"Nothing was checked: " + r.ProofDetail + "."}
		return cov
	}
	var tick Tick
	if driver != Driver {
		tick = Tick(strings.TrimPrefix(driver, "surface-nuclei-"))
	}
	for _, h := range r.Hosts {
		switch h.State {
		case HostChecked, HostNoWebPort, HostNoName:
			if tick != "" {
				if why := tickIncomplete(h, tick); why != "" {
					cov.Skipped = append(cov.Skipped, secscan.Skip{Path: h.Host, Reason: why})
					continue
				}
			}
			cov.FilesScanned++
		case HostThirdParty:
			if tick == "" {
				cov.FilesScanned++
			}
			cov.Notes = append(cov.Notes, h.Host+" "+h.Reason+".")
		default:
			cov.Skipped = append(cov.Skipped, secscan.Skip{Path: h.Host, Reason: string(h.State) + ": " + h.Reason})
		}
	}
	cov.Scanned = r.scanned(driver, tick)
	for _, h := range r.Hosts {
		if len(h.NoAnswer) > 0 && h.State != HostNoAnswer {
			cov.Notes = append(cov.Notes, h.Host+": port "+portList(h.NoAnswer)+" did not answer; older findings there stay open.")
		}
	}
	cov.Truncated = r.LimitStopped
	if r.LimitStopped {
		cov.Notes = append(cov.Notes, "A limit stopped the run ("+r.Limits.String()+"); raise it under [security.surface] to check further.")
	}
	found := false
	for _, h := range r.Hits {
		if h.Driver == driver {
			found = true
			break
		}
	}
	switch {
	case found:
		cov.Outcome = secscan.OutcomeFindings
	case len(cov.Skipped) > 0 || cov.Truncated || cov.FilesScanned == 0:
		cov.Outcome, cov.Reason = secscan.OutcomeUnknown, "incomplete"
	default:
		cov.Outcome = secscan.OutcomeClean
	}
	return cov
}

// scanned names the parts this run checked in full for one engine, so an
// older finding closes only within them (secsubject.StaleIn): a port that
// answered and was checked in full, or that refused the connection; the
// host's own DNS facts once its name was read; every finding of a host whose
// name no longer exists; and the hosts the person removed. A port that did
// not answer proves nothing, and a stopped or limited run closes nothing.
func (r Result) scanned(driver string, tick Tick) []string {
	if r.Stopped || r.LimitStopped {
		return nil
	}
	seen := map[string]bool{PartRemoved: true}
	for _, h := range r.Hosts {
		switch h.State {
		case HostNoName:
			seen[h.Host] = true
			continue
		case HostChecked, HostNoWebPort, HostNoAnswer, HostPartial, HostThirdParty, HostRefused:
			if driver == Driver {
				seen[h.Host] = true
			}
		default:
			continue
		}
		for _, p := range h.Closed {
			seen[h.Host+":"+strconv.Itoa(p)] = true
		}
		for _, p := range h.Ports {
			if portDone(p, tick) {
				seen[h.Host+":"+strconv.Itoa(p.Port)] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// portDone: the engine checked an answering port in full (Observer's own
// checks finished, or the tick completed on it).
func portDone(p PortResult, tick Tick) bool {
	if tick == "" {
		return p.Outcome == secdast.OutcomeComplete
	}
	for _, tr := range p.Ticks {
		if tr.Tick == tick {
			return tr.Completed
		}
	}
	return false
}

// PartOf reads a finding's part for this run's closing (Scanned): host:port
// for a finding on a port, the host for its DNS facts and for every finding
// of a host whose name no longer exists, and PartRemoved for a host the
// person removed from the list.
func (r Result) PartOf() func(secfinding.Finding) string {
	state := make(map[string]HostState, len(r.Hosts))
	for _, h := range r.Hosts {
		state[h.Host] = h.State
	}
	return func(f secfinding.Finding) string {
		loc := f.Location.RelPath
		if i := strings.IndexByte(loc, '/'); i >= 0 {
			loc = loc[:i]
		}
		host, port, hasPort := strings.Cut(loc, ":")
		st, listed := state[host]
		switch {
		case host == "":
			return ""
		case !listed:
			return PartRemoved
		case st == HostNoName || !hasPort:
			return host
		default:
			return host + ":" + port
		}
	}
}

func tickIncomplete(h HostResult, t Tick) string {
	for _, p := range h.Ports {
		ran := false
		for _, tr := range p.Ticks {
			if tr.Tick != t {
				continue
			}
			ran = true
			if !tr.Completed {
				return "nuclei " + string(t) + " on port " + strconv.Itoa(p.Port) + ": " + tr.Reason
			}
		}
		if !ran {
			return "nuclei " + string(t) + " did not run on port " + strconv.Itoa(p.Port)
		}
	}
	return ""
}
