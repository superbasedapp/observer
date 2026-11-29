package autoroute

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// StandInHeader is set on every response the stand-in serves. Do (client.go)
// reports it, and every verb labels a run that saw it PlumbingLabel.
const StandInHeader = "X-Gwbench-Standin"

// StandInConfig configures the stand-in: named upstreams (gwbench mocks)
// and routes keyed by the request's model name.
//
// The stand-in is NOT a gateway and is never benchmarked. It exists so the
// autoroute verbs can be run end to end on one machine before the real
// gateway's auto-policy admin API exists: it plans a direct route, a group
// (round robin) or an auto policy (objective latency: lowest first-byte EWMA
// with weight 0.2, a member with no sample first, then fewest in flight,
// then list order; objective category: the member a synthetic task's
// "(category X)" tag names, then the rest in order), forwards to the mock,
// retries the next member on a 429, a 5xx or a transport error, and reports
// its own planning time in a Server-Timing "route" metric.
//
// A model name "name@suffix" uses route "name" with its own state (fresh
// latency estimates), so a run can start every repeat on an empty pool.
type StandInConfig struct {
	Upstreams map[string]string       `json:"upstreams"`
	Routes    map[string]StandInRoute `json:"routes"`
	// Families generate routes "<prefix><size>" with size members each.
	Families []StandInFamily `json:"families,omitempty"`
}

// StandInMember is one (upstream, model) pair.
type StandInMember struct {
	Upstream string `json:"upstream"`
	Model    string `json:"model"`
}

// StandInRoute is one planned model name.
type StandInRoute struct {
	Kind        string          `json:"kind"`                // direct | group | auto
	Objective   string          `json:"objective,omitempty"` // auto: latency | category
	Members     []StandInMember `json:"members"`
	Category    map[string]int  `json:"category,omitempty"`     // category objective: category -> member index
	MaxAttempts int             `json:"max_attempts,omitempty"` // default: every member (direct: 1)
}

// StandInFamily expands into one route per size: members are
// (Upstream, ModelPrefix+"1") ... (Upstream, ModelPrefix+size).
type StandInFamily struct {
	Prefix      string `json:"prefix"`
	Kind        string `json:"kind"`
	Objective   string `json:"objective,omitempty"`
	Sizes       []int  `json:"sizes"`
	Upstream    string `json:"upstream"`
	ModelPrefix string `json:"model_prefix"`
}

// standInAlpha is the stand-in's latency EWMA weight.
const standInAlpha = 0.2

// StandIn is the loopback stand-in gateway (see StandInConfig).
type StandIn struct {
	cfg    StandInConfig
	client *http.Client
	mu     sync.Mutex
	state  map[string]*routeState
}

type routeState struct {
	next     int
	ewma     []float64 // ns
	sampled  []bool
	inFlight []int
}

// NewStandIn validates cfg, expands its families and returns the handler.
func NewStandIn(cfg StandInConfig) (*StandIn, error) {
	if cfg.Routes == nil {
		cfg.Routes = map[string]StandInRoute{}
	}
	for _, f := range cfg.Families {
		for _, n := range f.Sizes {
			r := StandInRoute{Kind: f.Kind, Objective: f.Objective}
			for i := 1; i <= n; i++ {
				r.Members = append(r.Members, StandInMember{Upstream: f.Upstream, Model: fmt.Sprintf("%s%d", f.ModelPrefix, i)})
			}
			cfg.Routes[fmt.Sprintf("%s%d", f.Prefix, n)] = r
		}
	}
	for name, r := range cfg.Routes {
		switch r.Kind {
		case "direct", "group", "auto":
		default:
			return nil, fmt.Errorf("stand-in route %s: kind %q (direct, group, auto)", name, r.Kind)
		}
		if r.Kind == "auto" && r.Objective != "latency" && r.Objective != "category" {
			return nil, fmt.Errorf("stand-in route %s: objective %q (latency, category)", name, r.Objective)
		}
		for _, m := range r.Members {
			if _, ok := cfg.Upstreams[m.Upstream]; !ok {
				return nil, fmt.Errorf("stand-in route %s: unknown upstream %q", name, m.Upstream)
			}
		}
	}
	return &StandIn{cfg: cfg, client: NewClient(512), state: map[string]*routeState{}}, nil
}

// Routes lists the route names (sorted), for the startup line.
func (s *StandIn) Routes() []string {
	out := make([]string, 0, len(s.cfg.Routes))
	for n := range s.cfg.Routes {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *StandIn) route(model string) (StandInRoute, bool) {
	if r, ok := s.cfg.Routes[model]; ok {
		return r, true
	}
	if base, _, ok := strings.Cut(model, "@"); ok {
		r, ok := s.cfg.Routes[base]
		return r, ok
	}
	return StandInRoute{}, false
}

func standInError(w http.ResponseWriter, status int, code string) {
	w.Header().Set(StandInHeader, "plumbing")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"gwbench stand-in: %s"}}`, code, code)
}

// ServeHTTP plans, forwards and copies the response through.
func (s *StandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	if r.Method != http.MethodPost {
		standInError(w, http.StatusNotFound, "not_found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		standInError(w, http.StatusBadRequest, "read_body")
		return
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		standInError(w, http.StatusBadRequest, "bad_json")
		return
	}
	var model string
	_ = json.Unmarshal(doc["model"], &model)
	t0 := time.Now()
	rt, ok := s.route(model)
	if !ok {
		standInError(w, http.StatusNotFound, "model_not_found")
		return
	}
	if len(rt.Members) == 0 {
		standInError(w, http.StatusServiceUnavailable, "auto_no_candidate")
		return
	}
	order := s.plan(model, rt, body)
	decision := time.Since(t0)
	max := rt.MaxAttempts
	if max <= 0 {
		max = len(order)
	}
	if rt.Kind == "direct" {
		max = 1
	}
	if max > len(order) {
		max = len(order)
	}
	for i := 0; i < max; i++ {
		idx := order[i]
		m := rt.Members[idx]
		doc["model"], _ = json.Marshal(m.Model)
		fwd, _ := json.Marshal(doc)
		last := i == max-1
		if s.attempt(w, r, model, rt, idx, m, fwd, decision, last) {
			return
		}
	}
}

// plan orders the members for one request.
func (s *StandIn) plan(key string, rt StandInRoute, body []byte) []int {
	n := len(rt.Members)
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state[key]
	if st == nil {
		st = &routeState{ewma: make([]float64, n), sampled: make([]bool, n), inFlight: make([]int, n)}
		s.state[key] = st
	}
	switch {
	case rt.Kind == "group":
		k := st.next % n
		st.next++
		order = append(order[k:], order[:k]...)
	case rt.Kind == "auto" && rt.Objective == "latency":
		sort.SliceStable(order, func(a, b int) bool {
			x, y := order[a], order[b]
			if st.sampled[x] != st.sampled[y] {
				return !st.sampled[x]
			}
			if st.ewma[x] != st.ewma[y] {
				return st.ewma[x] < st.ewma[y]
			}
			return st.inFlight[x] < st.inFlight[y]
		})
	case rt.Kind == "auto" && rt.Objective == "category":
		if k, ok := rt.Category[CategoryOf(string(body))]; ok && k >= 0 && k < n {
			order = append([]int{k}, append(order[:k:k], order[k+1:]...)...)
		}
	}
	return order
}

// attempt forwards one attempt. It returns true when the response was
// written to the client (success, or the last attempt's failure). A
// finished 200 attempt of an auto route feeds its first-byte time into the
// member's EWMA.
func (s *StandIn) attempt(w http.ResponseWriter, r *http.Request, key string, rt StandInRoute, idx int, m StandInMember, body []byte, decision time.Duration, last bool) bool {
	s.mu.Lock()
	st := s.state[key]
	st.inFlight[idx]++
	s.mu.Unlock()
	var ttfb time.Duration
	answered := false
	defer func() {
		s.mu.Lock()
		st.inFlight[idx]--
		if rt.Kind == "auto" && answered && ttfb > 0 {
			if st.sampled[idx] {
				st.ewma[idx] = standInAlpha*float64(ttfb) + (1-standInAlpha)*st.ewma[idx]
			} else {
				st.ewma[idx], st.sampled[idx] = float64(ttfb), true
			}
		}
		s.mu.Unlock()
	}()
	url := strings.TrimRight(s.cfg.Upstreams[m.Upstream], "/") + r.URL.Path
	// The scheme and host come only from the operator's StandInConfig.Upstreams
	// (local benchmark mocks); the inbound request contributes only the path.
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(body)) //nolint:gosec // G704: upstream host is operator-configured benchmark config, only the path is forwarded
	if err != nil {
		if last {
			standInError(w, http.StatusBadGateway, "upstream_build")
		}
		return last
	}
	req.Header.Set("Content-Type", "application/json")
	for _, h := range []string{"Anthropic-Version", "X-Gwbench-Id"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	sent := time.Now()
	resp, err := s.client.Do(req) //nolint:gosec // G704: same request as above, host fixed by operator-configured StandInConfig.Upstreams
	if err != nil {
		if last {
			standInError(w, http.StatusBadGateway, "upstream_transport")
		}
		return last
	}
	defer resp.Body.Close()
	if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && !last {
		_, _ = io.Copy(io.Discard, resp.Body)
		return false
	}
	h := w.Header()
	h.Set(StandInHeader, "plumbing")
	h.Set("Server-Timing", fmt.Sprintf("route;dur=%.4f", float64(decision)/float64(time.Millisecond)))
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		h.Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	var readErr error
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if ttfb == 0 {
				ttfb = time.Since(sent)
			}
			_, _ = w.Write(buf[:n])
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			break
		}
	}
	answered = resp.StatusCode == http.StatusOK && readErr == nil
	return true
}
