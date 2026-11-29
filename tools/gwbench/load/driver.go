package load

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

// MaxSkewP99 is the saturation bound: a run whose scheduled-vs-actual send
// skew p99 exceeds it is invalid (benchmark plan section 6.1).
const MaxSkewP99 = time.Millisecond

// Identity is one caller: its credential and, for a gateway that routes by
// host (a pooled gateway), the Host header. Keys are never written to disk.
type Identity struct {
	Key  string `json:"-"`
	Host string `json:"host,omitempty"`
}

// Target is one system under test (or the direct baseline).
type Target struct {
	Name        string            `json:"name"`
	URL         string            `json:"url"`
	Dialect     timeline.Dialect  `json:"dialect"`
	Model       string            `json:"model"`
	KeyHeader   string            `json:"key_header"`
	Identities  []Identity        `json:"identities"`
	Headers     map[string]string `json:"headers,omitempty"`
	InsecureTLS bool              `json:"insecure_tls,omitempty"`
}

// Cell is one measured configuration.
type Cell struct {
	Name        string        `json:"name"`
	Prompt      string        `json:"prompt"`
	Stream      bool          `json:"stream"`
	MaxTokens   int           `json:"max_tokens"`
	Arrival     Arrival       `json:"arrival"`
	Rate        float64       `json:"rate"`
	Concurrency int           `json:"concurrency,omitempty"`
	Warmup      time.Duration `json:"warmup_ns"`
	Duration    time.Duration `json:"duration_ns"`
	Timeout     time.Duration `json:"timeout_ns"`
	Conns       int           `json:"conns"`
	KeepAlive   bool          `json:"keep_alive"`
	Seed        uint64        `json:"seed"`
	ReadDelay   time.Duration `json:"read_delay_ns,omitempty"`
}

// Methodology checks a cell against the fixed rules (section 6.1) and lists
// every deviation. A deviating cell still runs; the report labels it.
func (c Cell) Methodology() []string {
	var d []string
	if c.Warmup < 60*time.Second {
		d = append(d, fmt.Sprintf("warm-up %v < 60s", c.Warmup))
	}
	if c.Duration < 5*time.Minute {
		d = append(d, fmt.Sprintf("run %v < 5m", c.Duration))
	}
	if !c.KeepAlive {
		d = append(d, "keep-alive off")
	}
	if c.MaxTokens != 256 {
		d = append(d, fmt.Sprintf("output %d tokens != 256", c.MaxTokens))
	}
	if c.Concurrency > 0 {
		d = append(d, "closed loop (coordinated omission possible)")
	}
	return d
}

// Record is one request's timeline. Offsets are nanoseconds from the
// request's SCHEDULED send time.
type Record struct {
	Seq           int    `json:"seq"`
	ID            string `json:"id"`
	Warmup        bool   `json:"warmup,omitempty"`
	SchedNs       int64  `json:"sched_ns"` // scheduled send, from the run start (warm-up included)
	SkewNs        int64  `json:"skew_ns"`
	Status        int    `json:"status"`
	Err           string `json:"err,omitempty"`
	HeadersNs     int64  `json:"headers_ns"`
	FirstByteNs   int64  `json:"first_byte_ns"`
	FirstTokenNs  int64  `json:"first_token_ns"`
	EndNs         int64  `json:"end_ns"`
	ContentEvents int    `json:"content_events"`
	Heartbeats    int    `json:"heartbeats"`
	MaxGapNs      int64  `json:"max_gap_ns"`
	BytesIn       int64  `json:"bytes_in"`
	UsageIn       int64  `json:"usage_in"`
	UsageOut      int64  `json:"usage_out"`
	OK            bool   `json:"ok"`
}

// Result is one repeat of one cell against one target.
type Result struct {
	Target       Target           `json:"target"`
	Cell         Cell             `json:"cell"`
	Repeat       int              `json:"repeat"`
	StartUnix    int64            `json:"start_unix"`
	PromptTokens int              `json:"prompt_tokens"`
	BodyBytes    int              `json:"body_bytes"`
	Scheduled    int              `json:"scheduled"`
	Sent         int              `json:"sent"`
	OK           int              `json:"ok"`
	Errors       map[string]int   `json:"errors"`
	OfferedRPS   float64          `json:"offered_rps"`
	SuccessRPS   float64          `json:"success_rps"`
	MaxInFlight  int64            `json:"max_in_flight"`
	Total        *stats.Histogram `json:"total"`
	TTFB         *stats.Histogram `json:"ttfb"`
	TTFT         *stats.Histogram `json:"ttft"`
	Gap          *stats.Histogram `json:"gap"`
	Skew         *stats.Histogram `json:"skew"`
	DriverCPUSec float64          `json:"driver_cpu_sec"`
	DriverCPUPct float64          `json:"driver_cpu_pct_of_one_core"`
	HostCores    int              `json:"host_cores"`
	ClosedLoop   bool             `json:"closed_loop"`
	Valid        bool             `json:"valid"`
	Invalid      []string         `json:"invalid,omitempty"`
	Deviations   []string         `json:"methodology_deviations,omitempty"`
	RawFile      string           `json:"raw_file,omitempty"`
}

// Options are per-run knobs that are not part of the cell's identity.
type Options struct {
	Repeat int
	Nonce  uint32
	// RawPath, when set, receives every record as gzipped JSON lines.
	RawPath string
	// OnRecord, when set, sees every record (warm-up included) as it lands.
	OnRecord func(Record)
	// Now is injectable for tests.
	Now func() time.Time
	// sendDelay simulates a saturated generator in tests: the request
	// goroutine starts this late after its scheduled time.
	sendDelay time.Duration
}

// NewClient builds the HTTP client for a cell: keep-alive per the cell, a
// pool sized to the offered concurrency, no compression, no redirects.
func NewClient(c Cell, t Target) *http.Client {
	conns := c.Conns
	if conns <= 0 {
		conns = 256
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        conns,
		MaxIdleConnsPerHost: conns,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   !c.KeepAlive,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: t.InsecureTLS}, //nolint:gosec // benchmark TLS cells use a throwaway self-signed cert
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Run executes one repeat of cell against target.
func Run(ctx context.Context, t Target, c Cell, o Options) (*Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	fx, err := fixture.Load()
	if err != nil {
		return nil, err
	}
	p, err := fx.Prompt(c.Prompt)
	if err != nil {
		return nil, err
	}
	body, err := NewBody(t.Dialect, t.Model, p.Text, c.MaxTokens, c.Stream)
	if err != nil {
		return nil, err
	}
	if len(t.Identities) == 0 {
		t.Identities = []Identity{{}}
	}
	if c.Timeout <= 0 {
		c.Timeout = 120 * time.Second
	}
	res := &Result{
		Target: t, Cell: c, Repeat: o.Repeat, PromptTokens: p.Tokens + 10, BodyBytes: body.Len(),
		Errors: map[string]int{}, Total: stats.NewHistogram(), TTFB: stats.NewHistogram(), TTFT: stats.NewHistogram(),
		Gap: stats.NewHistogram(), Skew: stats.NewHistogram(), HostCores: runtime.NumCPU(), ClosedLoop: c.Concurrency > 0,
		Deviations: c.Methodology(),
	}

	var sink *rawSink
	if o.RawPath != "" {
		if sink, err = newRawSink(o.RawPath); err != nil {
			return nil, err
		}
		res.RawFile = o.RawPath
	}
	client := NewClient(c, t)
	defer client.CloseIdleConnections()

	recs := make(chan Record, 4096)
	var agg sync.WaitGroup
	agg.Add(1)
	go func() {
		defer agg.Done()
		for r := range recs {
			res.add(r)
			if o.OnRecord != nil {
				o.OnRecord(r)
			}
			if sink != nil {
				sink.write(r)
			}
		}
	}()

	cpu0 := processCPU()
	start := o.Now().Add(20 * time.Millisecond)
	res.StartUnix = start.Unix()
	var inFlight, maxInFlight atomic.Int64
	do := func(seq int, sched time.Time, warm bool) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		defer inFlight.Add(-1)
		if o.sendDelay > 0 {
			time.Sleep(o.sendDelay)
		}
		id := RequestID(o.Nonce, seq)
		r := one(ctx, client, t, t.Identities[seq%len(t.Identities)], body.For(id), c, sched, o.Now)
		r.Seq, r.ID, r.Warmup = seq, id, warm
		r.SchedNs = sched.Sub(start).Nanoseconds()
		recs <- r
	}

	var wg sync.WaitGroup
	if c.Concurrency > 0 {
		runClosed(ctx, c, start, o.Now, do, &wg, res)
	} else {
		runOpen(ctx, c, start, o.Now, do, &wg, res)
	}
	wg.Wait()
	close(recs)
	agg.Wait()
	wall := o.Now().Sub(start)
	cpu := processCPU() - cpu0
	res.DriverCPUSec = cpu.Seconds()
	if wall > 0 {
		res.DriverCPUPct = 100 * cpu.Seconds() / wall.Seconds()
	}
	res.MaxInFlight = maxInFlight.Load()
	if c.Duration > 0 {
		res.OfferedRPS = float64(res.Scheduled) / c.Duration.Seconds()
		res.SuccessRPS = float64(res.OK) / c.Duration.Seconds()
	}
	res.judge()
	if sink != nil {
		if err := sink.close(); err != nil {
			return res, err
		}
	}
	return res, ctx.Err()
}

// runOpen sends every scheduled arrival at its time, each on its own
// goroutine, never waiting for a response.
func runOpen(ctx context.Context, c Cell, start time.Time, now func() time.Time, do func(int, time.Time, bool), wg *sync.WaitGroup, res *Result) {
	warm := Schedule(c.Arrival, c.Rate, c.Warmup, c.Seed^0xA5A5)
	meas := Schedule(c.Arrival, c.Rate, c.Duration, c.Seed)
	res.Scheduled = len(meas)
	all := make([]time.Duration, 0, len(warm)+len(meas))
	all = append(all, warm...)
	for _, m := range meas {
		all = append(all, c.Warmup+m)
	}
	for i, off := range all {
		at := start.Add(off)
		if !sleepUntil(ctx, at, now) {
			return
		}
		isWarm := i < len(warm)
		wg.Add(1)
		go func(seq int, at time.Time) {
			defer wg.Done()
			do(seq, at, isWarm)
		}(i, at)
	}
}

// runClosed runs c.Concurrency workers that each send, wait, and send again
// for warm-up plus duration. Each request's "schedule" is its own send time.
func runClosed(ctx context.Context, c Cell, start time.Time, now func() time.Time, do func(int, time.Time, bool), wg *sync.WaitGroup, res *Result) {
	if !sleepUntil(ctx, start, now) {
		return
	}
	measFrom := start.Add(c.Warmup)
	end := measFrom.Add(c.Duration)
	var seq, measured atomic.Int64
	for w := 0; w < c.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				t := now()
				if !t.Before(end) {
					return
				}
				warm := t.Before(measFrom)
				if !warm {
					measured.Add(1)
				}
				do(int(seq.Add(1)-1), t, warm)
			}
		}()
	}
	wg.Wait()
	res.Scheduled = int(measured.Load())
}

// spinWindow is how long before an arrival the scheduler stops sleeping and
// yields in a loop: Go timer wake-ups overshoot by up to about a millisecond
// on Linux, which alone would put the skew p99 at the 1 ms bound. The cost
// is at most one core spent yielding between arrivals; the driver's CPU is
// reported with every run.
const spinWindow = 2 * time.Millisecond

// sleepUntil waits for at: a timer sleep to within spinWindow, then a yield
// loop.
func sleepUntil(ctx context.Context, at time.Time, now func() time.Time) bool {
	for {
		d := at.Sub(now())
		if d <= 0 {
			return ctx.Err() == nil
		}
		if ctx.Err() != nil {
			return false
		}
		if d > spinWindow {
			time.Sleep(d - spinWindow)
			continue
		}
		runtime.Gosched()
	}
}

// one sends one request and reads its whole response.
func one(ctx context.Context, client *http.Client, t Target, idn Identity, body []byte, c Cell, sched time.Time, now func() time.Time) Record {
	var r Record
	sent := now()
	r.SkewNs = sent.Sub(sched).Nanoseconds()
	off := func() int64 { return now().Sub(sched).Nanoseconds() }
	rctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var firstByte atomic.Int64
	rctx = httptrace.WithClientTrace(rctx, &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte.Store(off()) }})
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, t.URL, strings.NewReader(string(body)))
	if err != nil {
		r.Err = "build"
		return r
	}
	req.Header.Set("Content-Type", "application/json")
	if idn.Key != "" {
		switch strings.ToLower(t.KeyHeader) {
		case "", "authorization":
			req.Header.Set("Authorization", "Bearer "+idn.Key)
		default:
			req.Header.Set(t.KeyHeader, idn.Key)
		}
	}
	if t.Dialect == timeline.Anthropic {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	if idn.Host != "" {
		req.Host = idn.Host
	}
	resp, err := client.Do(req)
	if err != nil {
		r.Err = classifyErr(err)
		r.EndNs = off()
		return r
	}
	defer resp.Body.Close()
	r.HeadersNs = off()
	r.Status = resp.StatusCode
	p := timeline.NewParser(t.Dialect)
	buf := make([]byte, 32*1024)
	var whole []byte
	stream := strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream")
	var readErr error
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			at := off()
			r.BytesIn += int64(n)
			if stream {
				p.Feed(buf[:n], at)
			} else if len(whole) < 1<<20 {
				whole = append(whole, buf[:n]...)
			}
			if c.ReadDelay > 0 {
				time.Sleep(c.ReadDelay)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}
	end := off()
	tl := p.Close(end)
	if !stream {
		tl.End = end
		u, has := timeline.WholeUsage(whole)
		tl.Usage = u
		if has {
			tl.FirstToken = end
			tl.ContentEvents = 1
		}
	}
	r.FirstByteNs = firstByte.Load()
	if r.FirstByteNs == 0 {
		r.FirstByteNs = r.HeadersNs
	}
	r.FirstTokenNs, r.EndNs = tl.FirstToken, end
	r.ContentEvents, r.Heartbeats, r.MaxGapNs = tl.ContentEvents, tl.Heartbeats, tl.MaxGap
	r.UsageIn, r.UsageOut = tl.Usage.Input, tl.Usage.Output
	switch {
	case readErr != nil:
		r.Err = "read_" + classifyErr(readErr)
	case resp.StatusCode == http.StatusTooManyRequests:
		r.Err = "http_429"
	case resp.StatusCode >= 500:
		r.Err = fmt.Sprintf("http_%d", resp.StatusCode)
	case resp.StatusCode >= 400:
		r.Err = fmt.Sprintf("http_%d", resp.StatusCode)
	case tl.StreamError:
		r.Err = "stream_error"
	case tl.ContentEvents == 0:
		r.Err = "no_content"
	default:
		r.OK = true
	}
	return r
}

// classifyErr buckets a transport error.
func classifyErr(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET) || strings.Contains(err.Error(), "connection reset"):
		return "reset"
	case errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "EOF"):
		return "eof"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "transport"
}

// add folds one record into the result (warm-up records are counted apart).
func (res *Result) add(r Record) {
	if r.Warmup {
		return
	}
	res.Sent++
	res.Skew.Record(r.SkewNs)
	if !r.OK {
		res.Errors[r.Err]++
		return
	}
	res.OK++
	res.Total.Record(r.EndNs)
	res.TTFB.Record(r.FirstByteNs)
	res.TTFT.Record(r.FirstTokenNs)
	if r.MaxGapNs > 0 {
		res.Gap.Record(r.MaxGapNs)
	}
}

// judge sets Valid from the saturation rules.
func (res *Result) judge() {
	if !res.ClosedLoop && time.Duration(res.Skew.Percentile(99)) > MaxSkewP99 {
		res.Invalid = append(res.Invalid, fmt.Sprintf("send skew p99 %v > %v (generator saturated)", time.Duration(res.Skew.Percentile(99)), MaxSkewP99))
	}
	if res.Sent < res.Scheduled {
		res.Invalid = append(res.Invalid, fmt.Sprintf("sent %d of %d scheduled (run interrupted)", res.Sent, res.Scheduled))
	}
	res.Valid = len(res.Invalid) == 0
}

// rawSink writes records as gzipped JSON lines.
type rawSink struct {
	f  *os.File
	gz *gzip.Writer
	bw *bufio.Writer
	en *json.Encoder
}

func newRawSink(path string) (*rawSink, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(f)
	bw := bufio.NewWriterSize(gz, 64*1024)
	return &rawSink{f: f, gz: gz, bw: bw, en: json.NewEncoder(bw)}, nil
}

func (s *rawSink) write(r Record) { _ = s.en.Encode(r) }

func (s *rawSink) close() error {
	err := s.bw.Flush()
	if e := s.gz.Close(); err == nil {
		err = e
	}
	if e := s.f.Close(); err == nil {
		err = e
	}
	return err
}
