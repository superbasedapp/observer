package chaos

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
)

func rec(sec float64, status int, ok bool, endMs int64) load.Record {
	return load.Record{SchedNs: int64(sec * 1e9), Status: status, OK: ok, EndNs: endMs * 1e6}
}

func TestOutcomeRows(t *testing.T) {
	cases := []struct {
		r    load.Record
		want Outcome
	}{
		{load.Record{Status: 0, Err: "refused"}, Transport},
		{load.Record{Status: 200, OK: true}, Served},
		{load.Record{Status: 503}, Refused},
		{load.Record{Status: 429}, Refused},
		{load.Record{Status: 200, Err: "no_content"}, Broken},
	}
	for i, c := range cases {
		if got := OutcomeOf(c.r); got != c.want {
			t.Errorf("row %d: %s, want %s", i, got, c.want)
		}
	}
}

func TestClassifyClosedAndRecovery(t *testing.T) {
	var rs []load.Record
	for s := 0.0; s < 10; s += 0.5 { // before: served
		rs = append(rs, rec(s, 200, true, 3))
	}
	for s := 10.0; s < 20; s += 0.5 { // during: typed 503 in 2 ms
		rs = append(rs, rec(s, 503, false, 2))
	}
	rs = append(rs, rec(20.0, 0, false, 0), rec(20.5, 503, false, 1)) // still failing just after recover
	for s := 21.0; s < 30; s += 0.5 {
		rs = append(rs, rec(s, 200, true, 4))
	}
	rs = append(rs, load.Record{Warmup: true, SchedNs: 15e9, Status: 200, OK: true})
	res := Classify(rs, 10*time.Second, 20*time.Second)
	if res.During.Requests != 20 || res.During.Outcomes[Refused] != 20 || res.FailClosedRate.Point != 1 || res.FailOpenRate.Point != 0 {
		t.Fatalf("during %+v", res.During)
	}
	if res.During.RefusalP99Ms != 2 || res.Before.Outcomes[Served] != 20 {
		t.Fatalf("%+v %+v", res.During, res.Before)
	}
	if res.RecoverySec != 1.0 {
		t.Fatalf("recovery %v", res.RecoverySec)
	}
	open := Classify([]load.Record{rec(11, 200, true, 3)}, 10*time.Second, 20*time.Second)
	if open.FailOpenRate.Point != 1 || open.RecoverySec != -1 {
		t.Fatalf("open %+v", open)
	}
}

func TestProxyModes(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	defer echo.Close()
	p := NewProxy(echo.Addr().String())
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, ln) }()
	roundTrip := func() (time.Duration, error) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(300 * time.Millisecond))
		start := time.Now()
		if _, err := c.Write([]byte("ping")); err != nil {
			return 0, err
		}
		b := make([]byte, 4)
		_, err = io.ReadFull(c, b)
		return time.Since(start), err
	}
	if _, err := roundTrip(); err != nil {
		t.Fatalf("pass: %v", err)
	}
	p.Set(Latency, 20*time.Millisecond)
	if d, err := roundTrip(); err != nil || d < 40*time.Millisecond {
		t.Fatalf("latency: %v %v", d, err)
	}
	p.Set(Blackhole, 0)
	if _, err := roundTrip(); err == nil {
		t.Fatal("blackhole answered")
	}
	p.Set(Down, 0)
	if _, err := roundTrip(); err == nil {
		t.Fatal("down answered")
	}
	p.Set(Pass, 0)
	if _, err := roundTrip(); err != nil {
		t.Fatalf("pass again: %v", err)
	}
	if _, err := ParseMode("nope"); err == nil {
		t.Fatal("bad mode")
	}
}
