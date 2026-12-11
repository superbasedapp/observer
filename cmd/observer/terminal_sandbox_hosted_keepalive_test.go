//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// keepAliveClient is a wire client that can extend a box (Extender), with
// the answers a test gives.
type keepAliveClient struct {
	sandboxremote.Client
	now     func() time.Time
	refuse  error
	asks    []int
	ignored bool
	// errs are answered first, one a call (then refuse, then a grant).
	errs []error
	// told is what RecheckNetwork was given, per box.
	told map[string][]string
}

func (c *keepAliveClient) RecheckNetwork(id string, hosts []string) {
	if c.told == nil {
		c.told = map[string][]string{}
	}
	c.told[id] = hosts
}

func (c *keepAliveClient) Extend(_ context.Context, _ string, seconds int) (time.Time, error) {
	c.asks = append(c.asks, seconds)
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return time.Time{}, err
	}
	if c.refuse != nil {
		return time.Time{}, c.refuse
	}
	if c.ignored {
		return time.Time{}, nil
	}
	return c.now().Add(time.Duration(seconds) * time.Second), nil
}

// TestHostedKeepAlive is the host helper's keep-alive table: a box is
// extended a step at a time up to max_lifetime_seconds and then says so; a
// definite refusal (the vendor's, with the key redacted, a box that is
// gone, or the daily box-minute cap) is printed and stops the loop at the
// last granted time; an extension that may pass is retried with backoff
// until the box's stop time (lead review 2026-12-07, item 4); a plan with
// no daily cap (a kept-alive row whose daily_box_minutes nobody set) is
// never stopped by one (item 3); each granted stop time is written into
// the saved record (item 9); a client with no Extender says the box stops
// at its create lifetime.
func TestHostedKeepAlive(t *testing.T) {
	created := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		noExtender bool
		refuse     error
		errs       []error
		dailyCap   int
		maxLife    int
		wantAsks   []int
		wantStop   time.Time
		wantSay    string
		wantNotSay string
	}{
		{
			name: "extends_to_the_cap", maxLife: 1800, dailyCap: 240,
			// stop 10:15, extended at 10:13 for 900s (10:28), then at 10:26
			// for the 240s left to the 10:30 cap.
			wantAsks: []int{900, 240}, wantStop: created.Add(30 * time.Minute), wantSay: "reached its longest life",
		},
		{
			name: "vendor_refuses", maxLife: 86400, dailyCap: 240, refuse: fmt.Errorf("%w: 409 sbk_FAKEKEY_keepalive over the node maximum", sandboxremote.ErrRefused),
			wantAsks: []int{900}, wantStop: created.Add(15 * time.Minute), wantSay: "did not extend box box1", wantNotSay: "FAKEKEY",
		},
		{
			name: "box_gone", maxLife: 86400, refuse: fmt.Errorf("%w: 404", sandboxremote.ErrNotFound),
			wantAsks: []int{900}, wantStop: created.Add(15 * time.Minute), wantSay: "did not extend box box1",
		},
		{
			// 10:13 and 10:13:05 fail (one may have passed); 10:13:15
			// passes for 900 s (10:28:15); 10:26:15 asks the 225 s left to
			// the 10:30 cap.
			name: "retries_a_lost_answer", maxLife: 1800,
			errs:     []error{errors.New("connection reset"), errors.New("502 bad gateway")},
			wantAsks: []int{900, 900, 900, 225}, wantStop: created.Add(30 * time.Minute), wantSay: "reached its longest life",
		},
		{
			// Every try may pass but none does: retried until the 10:15
			// stop time, then said.
			name: "retries_until_the_stop", maxLife: 86400, refuse: errors.New("connection reset"),
			wantStop: created.Add(15 * time.Minute), wantSay: "no try passed before the box's stop time",
		},
		{
			// No daily cap: a day's box is never stopped at 240 minutes.
			name: "no_daily_cap", maxLife: 6 * 3600,
			wantStop: created.Add(6 * time.Hour), wantSay: "reached its longest life", wantNotSay: sandboxremote.VerdictDailyCapReached,
		},
		{
			name: "daily_cap", maxLife: 86400, dailyCap: 20,
			wantAsks: nil, wantStop: created.Add(15 * time.Minute), wantSay: sandboxremote.VerdictDailyCapReached,
		},
		{
			name: "no_extender", noExtender: true, maxLife: 86400, dailyCap: 240,
			wantStop: created.Add(15 * time.Minute), wantSay: "cannot extend box box1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := created
			now := func() time.Time { return clock }
			old := hostedKeepAliveAfter
			hostedKeepAliveAfter = func(d time.Duration) <-chan time.Time {
				clock = clock.Add(d)
				ch := make(chan time.Time, 1)
				ch <- clock
				return ch
			}
			t.Cleanup(func() { hostedKeepAliveAfter = old })
			c := &keepAliveClient{now: now, refuse: tc.refuse, errs: tc.errs}
			out := &hostedSyncBuf{}
			dir := t.TempDir()
			rec := sandboxremote.Record{RunID: "run-k1", VendorID: "box1", CreatedAt: created, Deadline: created.Add(15 * time.Minute)}
			if err := hostedSaveRecord(dir, rec); err != nil {
				t.Fatal(err)
			}
			r := &hostedRun{
				plan: hostedPlanFile{
					RunID: "run-k1", Provider: sandboxremote.VendorSandHold, ObserverDir: dir,
					KeepAliveSeconds: 900, MaxLifetimeSeconds: tc.maxLife, DailyBoxMinutes: tc.dailyCap,
				},
				t:      hostedTerm{out: out},
				now:    now,
				vendor: sandboxremote.Vendor{Name: "SandHold"},
				rec:    rec,
				cred:   sandboxremote.Credential{Fields: map[string]string{"SANDHOLD_API_KEY": "sbk_FAKEKEY_keepalive"}},
				client: c,
			}
			if tc.noExtender {
				r.client = c.Client
			}
			stop := r.keepAlive(context.Background())
			if !stop.Equal(tc.wantStop) {
				t.Errorf("stop %s, want %s", stop, tc.wantStop)
			}
			if tc.wantAsks != nil && !slices.Equal(c.asks, tc.wantAsks) {
				t.Errorf("asks %v, want %v", c.asks, tc.wantAsks)
			}
			// The saved record holds the last granted stop time, and a save
			// of the run's own (older) copy does not lower it.
			for _, when := range []string{"after the loop", "after the run saves its own copy"} {
				var saved sandboxremote.Record
				for _, x := range hostedLoadRecords(dir) {
					if x.RunID == "run-k1" {
						saved = x
					}
				}
				if !saved.Deadline.Equal(tc.wantStop) {
					t.Errorf("%s: the saved record stops at %s, want %s", when, saved.Deadline, tc.wantStop)
				}
				if err := hostedSaveRecord(dir, rec); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(out.String(), tc.wantSay) {
				t.Errorf("output %q, want %q", out.String(), tc.wantSay)
			}
			if tc.wantNotSay != "" && strings.Contains(out.String(), tc.wantNotSay) {
				t.Errorf("output %q holds %q", out.String(), tc.wantNotSay)
			}
		})
	}
}

// TestHostedKeepAliveStopsWithTheRun: a run that ends before the next
// extension sends none.
func TestHostedKeepAliveStopsWithTheRun(t *testing.T) {
	created := time.Now()
	old := hostedKeepAliveAfter
	hostedKeepAliveAfter = func(time.Duration) <-chan time.Time { return make(chan time.Time) }
	t.Cleanup(func() { hostedKeepAliveAfter = old })
	c := &keepAliveClient{now: time.Now}
	r := &hostedRun{
		plan:   hostedPlanFile{RunID: "run-k2", ObserverDir: t.TempDir(), KeepAliveSeconds: 900, MaxLifetimeSeconds: 86400, DailyBoxMinutes: 240},
		t:      hostedTerm{out: &hostedSyncBuf{}},
		now:    time.Now,
		rec:    sandboxremote.Record{VendorID: "box1", CreatedAt: created, Deadline: created.Add(15 * time.Minute)},
		client: c,
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if stop := r.keepAlive(ctx); !stop.Equal(created.Add(15*time.Minute)) || len(c.asks) != 0 {
		t.Errorf("stop %s asks %v", stop, c.asks)
	}
}

// TestHostedKeepAliveEndsAWidenedBox pins SH3 re-review S-B on the run's
// side: a run with a host list tells a NetworkRechecker client the list (an
// adopted run as well, since the plan carries it), a run without one tells
// nothing, and a box the client ended for a network wider than asked is
// said plainly as ended, never as "it stops by itself". A widened box the
// client could not delete (round 4 SHOULD 3: ErrRefused alone) is never
// said as ended: the line gives the box's stop time and how to remove it.
func TestHostedKeepAliveEndsAWidenedBox(t *testing.T) {
	created := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		listed   bool
		refuse   error
		wantTold bool
		wantSay  []string
		wantNot  string
	}{
		{
			name: "widened", listed: true, refuse: fmt.Errorf("%w (%w): the node says sandbox box1 can now reach evil.example.com, more than the hosts pypi.org it was asked for; the sandbox was ended", sandboxremote.ErrRefused, sandboxremote.ErrNetworkWider),
			wantTold: true, wantSay: []string{"SandHold box box1 was ended: "}, wantNot: "stops by itself",
		},
		{
			name: "widened, the delete failed", listed: true, refuse: fmt.Errorf("%w: the node says sandbox box1 can now reach evil.example.com, more than the hosts pypi.org it was asked for, and it could not be ended (engine busy): remove it with `sandhold rm box1` or in the node's portal", sandboxremote.ErrRefused),
			wantTold: true, wantSay: []string{"SandHold did not extend box box1", "sandhold rm box1", "it stops by itself at 2026-12-07T10:15:00Z"}, wantNot: "was ended:",
		},
		{name: "no list", refuse: fmt.Errorf("%w: 404", sandboxremote.ErrNotFound), wantSay: []string{"did not extend box box1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := created
			now := func() time.Time { return clock }
			old := hostedKeepAliveAfter
			hostedKeepAliveAfter = func(d time.Duration) <-chan time.Time {
				clock = clock.Add(d)
				ch := make(chan time.Time, 1)
				ch <- clock
				return ch
			}
			t.Cleanup(func() { hostedKeepAliveAfter = old })
			c := &keepAliveClient{now: now, refuse: tc.refuse}
			out := &hostedSyncBuf{}
			dir := t.TempDir()
			rec := sandboxremote.Record{RunID: "run-k3", VendorID: "box1", CreatedAt: created, Deadline: created.Add(15 * time.Minute)}
			r := &hostedRun{
				plan: hostedPlanFile{
					RunID: "run-k3", Provider: sandboxremote.VendorSandHold, ObserverDir: dir,
					KeepAliveSeconds: 900, MaxLifetimeSeconds: 86400,
				},
				t: hostedTerm{out: out}, now: now, vendor: sandboxremote.Vendor{Name: "SandHold"}, rec: rec, client: c,
			}
			if tc.listed {
				r.plan.AllowHosts, r.plan.AllowHostsSet = []string{"pypi.org"}, true
			}
			r.keepAlive(context.Background())
			if got, ok := c.told["box1"]; ok != tc.wantTold || (ok && !slices.Equal(got, []string{"pypi.org"})) {
				t.Errorf("told %v (%v), want told %v", got, ok, tc.wantTold)
			}
			for _, w := range tc.wantSay {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output %q, want %q", out.String(), w)
				}
			}
			if tc.wantNot != "" && strings.Contains(out.String(), tc.wantNot) {
				t.Errorf("output %q holds %q", out.String(), tc.wantNot)
			}
		})
	}
}

// TestHostedKeepAliveRechecksTheRunsOneList: the recheck before each
// extension is told the same host list the create asked for
// (hostedRunNetwork): the plan's, with a gateway run's host added, whether
// this process minted the route or adopted the run from its record. A
// gateway run whose host this process cannot name is not rechecked (its
// gateway host would read as a widening), and a run with no list is not.
// withBoxHosts adds the create's recorded host list to a record's Extra.
func withBoxHosts(m map[string]string, hosts string) map[string]string {
	out := maps.Clone(m)
	if out == nil {
		out = map[string]string{}
	}
	out[hostedRecordBoxHosts] = hosts
	return out
}

func TestHostedKeepAliveRechecksTheRunsOneList(t *testing.T) {
	const gw = "gw.acme.example"
	created := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	gatewayRec := func(host string) map[string]string {
		m := map[string]string{hostedRecordModelRoute: "gateway", hostedRecordGatewayKey: "vk-sbx-1"}
		if host != "" {
			m[hostedRecordGatewayHost] = host
		}
		return m
	}
	for _, tc := range []struct {
		name    string
		list    []string
		gateway bool
		gw      *hostedGatewayRun
		extra   map[string]string
		want    []string
	}{
		{name: "no list, no gateway"},
		{name: "a list", list: []string{"pypi.org"}, want: []string{"pypi.org"}},
		{name: "a gateway run minted here", gateway: true, gw: &hostedGatewayRun{host: gw}, extra: gatewayRec(gw), want: []string{gw}},
		{name: "a gateway run with a list", list: []string{"pypi.org"}, gateway: true, gw: &hostedGatewayRun{host: gw}, extra: gatewayRec(gw), want: []string{"pypi.org", gw}},
		{name: "an adopted gateway run", list: []string{"pypi.org"}, gw: &hostedGatewayRun{keyID: "vk-sbx-1"}, extra: gatewayRec(gw), want: []string{"pypi.org", gw}},
		{name: "an adopted gateway run, the enrolment unreadable", extra: gatewayRec(gw), want: []string{gw}},
		{name: "a gateway run whose host is not known", list: []string{"pypi.org"}, extra: gatewayRec("")},
		// A box from a profile on the gateway route with no list in force
		// was made with the profile's hosts beside the gateway's: the
		// recheck uses that recorded list, never the gateway's host alone
		// (which would end the box at its first extension).
		{name: "a gateway run from a profile, the create's list recorded", gateway: true, gw: &hostedGatewayRun{host: gw}, extra: withBoxHosts(gatewayRec(gw), "github.com,"+gw+",pypi.org"), want: []string{"github.com", gw, "pypi.org"}},
		{name: "an adopted gateway run from a profile", gw: &hostedGatewayRun{keyID: "vk-sbx-1"}, extra: withBoxHosts(gatewayRec(gw), "github.com,"+gw), want: []string{"github.com", gw}},
		{name: "an adopted gateway run from a profile, host not recorded", extra: withBoxHosts(gatewayRec(""), "github.com,"+gw), want: []string{"github.com", gw}},
		{name: "a list from a profile narrowed at the create", list: []string{"pypi.org", "npmjs.org"}, extra: withBoxHosts(nil, "pypi.org"), want: []string{"pypi.org"}},
		{name: "an empty list recorded", extra: withBoxHosts(nil, ""), want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := created
			now := func() time.Time { return clock }
			old := hostedKeepAliveAfter
			hostedKeepAliveAfter = func(d time.Duration) <-chan time.Time {
				clock = clock.Add(d)
				ch := make(chan time.Time, 1)
				ch <- clock
				return ch
			}
			t.Cleanup(func() { hostedKeepAliveAfter = old })
			c := &keepAliveClient{now: now, refuse: fmt.Errorf("%w: 404", sandboxremote.ErrNotFound)}
			rec := sandboxremote.Record{RunID: "run-k4", VendorID: "box1", CreatedAt: created, Deadline: created.Add(15 * time.Minute), Extra: tc.extra}
			r := &hostedRun{
				plan: hostedPlanFile{
					RunID: "run-k4", Provider: sandboxremote.VendorSandHold, ObserverDir: t.TempDir(),
					KeepAliveSeconds: 900, MaxLifetimeSeconds: 86400,
					AllowHosts: tc.list, AllowHostsSet: tc.list != nil,
				},
				t: hostedTerm{out: &hostedSyncBuf{}}, now: now, vendor: sandboxremote.Vendor{Name: "SandHold"}, rec: rec, client: c, gw: tc.gw,
			}
			if tc.gateway {
				r.plan.Gateway = &hostedGatewayPlan{Provider: "anthropic"}
			}
			r.keepAlive(context.Background())
			got, told := c.told["box1"]
			if told != (tc.want != nil) || !slices.Equal(got, tc.want) {
				t.Errorf("told %v (%v), want %v", got, told, tc.want)
			}
		})
	}
}
