package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestListenInUseErrorRows pins L-495's port-taken message: it names the
// likely holder (another Observer daemon with its pid when a lock says so),
// the restart command and the flag that moves this listener; any other
// error passes through untouched.
func TestListenInUseErrorRows(t *testing.T) {
	inUse := &net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}
	other := errors.New("permission denied")
	cases := []struct {
		name    string
		which   string
		goos    string
		err     error
		others  func() []int
		want    []string
		wantNot []string
		same    bool
	}{
		{
			name: "linux names the service stop", which: "proxy", goos: "linux", err: inUse,
			want: []string{"to stop it, `observer service stop`"},
		},
		{
			name: "native Windows has no service: it names what stops it there", which: "proxy", goos: "windows", err: inUse,
			want:    []string{"Ctrl+C in the window it runs in", "SuperBased: Stop Daemon", "`observer restart`"},
			wantNot: []string{"service stop"},
		},
		{
			name: "dashboard taken by another daemon", which: "dashboard", err: inUse, others: func() []int { return []int{4242} },
			want: []string{"127.0.0.1:9", "another Observer daemon (pid 4242)", "`observer restart`", "another address with --dashboard-addr"},
		},
		{
			name: "proxy taken by two daemons", which: "proxy", err: inUse, others: func() []int { return []int{7, 8} },
			want: []string{"pid 7, 8", "another port with --port"},
		},
		{
			name: "no lock names a daemon", which: "dashboard", err: inUse, others: func() []int { return nil },
			want: []string{"another program", "`observer restart`"}, wantNot: []string{"pid"},
		},
		{name: "no lookup at all", which: "proxy", err: inUse, want: []string{"another program"}},
		{
			name: "a Windows bind error reads the same", which: "dashboard", err: &net.OpError{Op: "listen", Net: "tcp", Err: wsaAddrInUse},
			others: func() []int { return []int{9} }, want: []string{"pid 9", "--dashboard-addr"},
		},
		{name: "any other error is left alone", which: "proxy", err: other, same: true},
		{name: "nil stays nil", which: "proxy", err: nil, same: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goos := tc.goos
			if goos == "" {
				goos = "linux"
			}
			saved := listenInUseGOOS
			listenInUseGOOS = goos
			t.Cleanup(func() { listenInUseGOOS = saved })
			got := listenInUseError(tc.which, "127.0.0.1:9", tc.err, tc.others)
			if tc.same {
				if got != tc.err { //nolint:errorlint // identity is the point
					t.Fatalf("got %v, want the error unchanged (%v)", got, tc.err)
				}
				return
			}
			if !isAddrInUse(got) {
				t.Errorf("the cause is lost: %v", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got.Error(), w) {
					t.Errorf("message lacks %q:\n%s", w, got)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(got.Error(), w) {
					t.Errorf("message has %q:\n%s", w, got)
				}
			}
			if strings.Contains(got.Error(), "\u2014") {
				t.Errorf("message has an em dash:\n%s", got)
			}
		})
	}
}

// fakeDaemonDashboard serves nothing; it records whether ServeListener ran.
type fakeDaemonDashboard struct {
	served chan net.Listener
	refuse error
}

func (f *fakeDaemonDashboard) ListenAndServe(context.Context, string) error { return nil }

func (f *fakeDaemonDashboard) ServeListener(ctx context.Context, _ string, ln net.Listener) error {
	f.served <- ln
	<-ctx.Done()
	return ln.Close()
}

func (f *fakeDaemonDashboard) AllowsListen(string) error { return f.refuse }

func (f *fakeDaemonDashboard) ListenAndServeTailnetBackend(context.Context, string) error { return nil }
func (f *fakeDaemonDashboard) OnStandingLocalTakeover(string, string)                     {}
func (f *fakeDaemonDashboard) TailnetBackendAllowed(string) error                         { return nil }
func (f *fakeDaemonDashboard) EndKeepAlives()                                             {}

func (f *fakeDaemonDashboard) ServeTailnetBackend(_ context.Context, _ string, ln net.Listener) error {
	return ln.Close()
}

// TestServeDashboardSaysBoundOnlyForItsOwnSocket pins L-495: the "ready"
// signal fires only once this process holds the port. With the port taken
// (another daemon), bound never fires and the error names the holder; with
// an address the remote-exposure rule refuses, nothing is bound at all.
func TestServeDashboardSaysBoundOnlyForItsOwnSocket(t *testing.T) {
	t.Run("port taken", func(t *testing.T) {
		holder, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		bound := false
		err = serveDashboard(context.Background(), &fakeDaemonDashboard{served: make(chan net.Listener, 1)},
			holder.Addr().String(), func() { bound = true }, func() []int { return []int{4242} })
		if err == nil || bound {
			t.Fatalf("err=%v bound=%v, want an error and no bound signal", err, bound)
		}
		if !strings.Contains(err.Error(), "pid 4242") || !strings.Contains(err.Error(), "observer restart") {
			t.Errorf("message does not name the daemon and the restart: %v", err)
		}
	})
	t.Run("refused address", func(t *testing.T) {
		bound := false
		refusal := errors.New("remote exposure refused")
		err := serveDashboard(context.Background(), &fakeDaemonDashboard{refuse: refusal}, "127.0.0.1:0",
			func() { bound = true }, nil)
		if !errors.Is(err, refusal) || bound {
			t.Fatalf("err=%v bound=%v, want the refusal and no bound signal", err, bound)
		}
	})
	t.Run("free port", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		fake := &fakeDaemonDashboard{served: make(chan net.Listener, 1)}
		bound := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- serveDashboard(ctx, fake, "127.0.0.1:0", func() { close(bound) }, nil)
		}()
		select {
		case <-bound:
		case <-time.After(5 * time.Second):
			t.Fatal("bound never fired on a free port")
		}
		<-fake.served
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serveDashboard: %v", err)
		}
	})
}

// TestAnnounceDashboardReadyWaitsForTheBind pins that the ready line is
// printed after the bind, and never by a daemon that shuts down first.
func TestAnnounceDashboardReadyWaitsForTheBind(t *testing.T) {
	cases := []struct {
		name      string
		bind      bool
		cancel    bool
		wantLines int
	}{
		{name: "bound", bind: true, wantLines: 1},
		{name: "never bound, shutting down", cancel: true, wantLines: 0},
		{name: "bound but already shutting down", bind: true, cancel: true, wantLines: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			bound := make(chan struct{})
			if tc.cancel {
				cancel()
			}
			if tc.bind {
				close(bound)
			}
			var out bytes.Buffer
			done := make(chan struct{})
			go func() {
				announceDashboardReady(ctx, &out, bound, "http://127.0.0.1:9")
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("announceDashboardReady did not return")
			}
			if got := strings.Count(out.String(), "dashboard ready"); got != tc.wantLines {
				t.Errorf("ready lines = %d, want %d (%q)", got, tc.wantLines, out.String())
			}
		})
	}
}
