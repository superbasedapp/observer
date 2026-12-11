package sandboxremote

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestKeepAlive(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	k := KeepAlive{Step: 15 * time.Minute, MaxLife: time.Hour, Created: t0}
	if k.Lead() != 2*time.Minute {
		t.Fatalf("lead %v", k.Lead())
	}
	short := KeepAlive{Step: 3 * time.Minute, MaxLife: time.Hour, Created: t0}
	if short.Lead() != time.Minute {
		t.Fatalf("short lead %v", short.Lead())
	}
	cases := []struct {
		name          string
		now, deadline time.Time
		wantWait      time.Duration
		wantOK        bool
		extendAt      time.Time
		wantSeconds   int
		wantExtendOK  bool
	}{
		{"first extension", t0, t0.Add(15 * time.Minute), 13 * time.Minute, true, t0.Add(13 * time.Minute), 900, true},
		{"late wakeup waits zero", t0.Add(14 * time.Minute), t0.Add(15 * time.Minute), 0, true, t0.Add(14 * time.Minute), 900, true},
		{"cut at the limit", t0.Add(50 * time.Minute), t0.Add(55 * time.Minute), 3 * time.Minute, true, t0.Add(53 * time.Minute), 420, true},
		{"at the limit", t0.Add(59 * time.Minute), t0.Add(time.Hour), 0, false, t0.Add(time.Hour), 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, ok := k.Wait(c.now, c.deadline)
			if ok != c.wantOK || (ok && w != c.wantWait) {
				t.Fatalf("Wait = %v %v, want %v %v", w, ok, c.wantWait, c.wantOK)
			}
			s, ok := k.Extend(c.extendAt)
			if ok != c.wantExtendOK || s != c.wantSeconds {
				t.Fatalf("Extend = %d %v, want %d %v", s, ok, c.wantSeconds, c.wantExtendOK)
			}
		})
	}
	if _, ok := (KeepAlive{}).Wait(t0, t0); ok {
		t.Fatal("a zero step must never extend")
	}
	line := KeepAliveRefusal("SandHold", "sbx-1", t0, errors.New("over the node's maximum"))
	if !strings.Contains(line, "did not extend box sbx-1") || !strings.Contains(line, "2026-12-07T10:00:00Z") {
		t.Fatal(line)
	}
}

func TestLedgerReserved(t *testing.T) {
	var l Ledger
	l.Reserve("sandhold", "2026-12-07", "run-a", 15)
	l.Reserve("sandhold", "2026-12-07", "run-b", 5)
	if l.Reserved("run-a") != 15 || l.Reserved("run-c") != 0 {
		t.Fatal(l.Reserved("run-a"), l.Reserved("run-c"))
	}
	l.Reserve("sandhold", "2026-12-07", "run-a", 30)
	if l.Reserved("run-a") != 30 || l.Used("sandhold", "2026-12-07") != 35 {
		t.Fatal(l.Reserved("run-a"), l.Used("sandhold", "2026-12-07"))
	}
}
