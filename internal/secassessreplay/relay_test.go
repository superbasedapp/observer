package secassessreplay

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestBoxMainRefusesOutsideTheBox: the relay starts the program a spec names, so
// the hidden argument runs only with the shared folder at the one path the box
// mounts it on. A spec in any other folder is not read, and nothing is started.
func TestBoxMainRefusesOutsideTheBox(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "started")
	spec := `{"dir":"` + dir + `","argv":["touch","` + marker + `"],"port":3000,"env":[]}`
	if err := os.WriteFile(filepath.Join(dir, SpecFile), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--dir", dir}, {"--dir", dir + "/"}, {"--dir"}, {}, {"--other", boxShareDir}} {
		if code := BoxMain(args); code != 2 {
			t.Errorf("BoxMain(%v) = %d, want 2", args, code)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the relay started the spec's program outside the box")
	}
}

// TestDialLoopbackOrder: the app's port is tried on 127.0.0.1 first and on ::1
// only when that does not answer; the first address that answers ends the
// search; and when neither answers the error names both. A stand-in for the
// network is used because the kernel may have IPv6 off.
func TestDialLoopbackOrder(t *testing.T) {
	t.Parallel()
	refused := errors.New("connection refused")
	rows := []struct {
		name      string
		answers   map[string]bool // address -> answers
		wantTried []string
		wantAddr  string // "" means every address failed
	}{
		{"ipv4 answers", map[string]bool{"127.0.0.1:3000": true, "[::1]:3000": true}, []string{"127.0.0.1:3000"}, "127.0.0.1:3000"},
		{"only ipv6 answers", map[string]bool{"[::1]:3000": true}, []string{"127.0.0.1:3000", "[::1]:3000"}, "[::1]:3000"},
		{"neither answers", map[string]bool{}, []string{"127.0.0.1:3000", "[::1]:3000"}, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var tried []string
			var gotConn net.Conn
			dial := func(network, address string, _ time.Duration) (net.Conn, error) {
				tried = append(tried, address)
				if network != "tcp" {
					t.Errorf("network %q, want tcp", network)
				}
				if !r.answers[address] {
					return nil, fmt.Errorf("dial %s: %w", address, refused)
				}
				a, b := net.Pipe()
				_ = b.Close()
				gotConn = a
				return a, nil
			}
			c, err := dialLoopback(3000, time.Second, dial)
			if !reflect.DeepEqual(tried, r.wantTried) {
				t.Errorf("tried %v, want %v", tried, r.wantTried)
			}
			if r.wantAddr == "" {
				if err == nil || c != nil {
					t.Fatalf("got %v, %v; want an error and no connection", c, err)
				}
				for _, a := range r.wantTried {
					if !strings.Contains(err.Error(), a) {
						t.Errorf("the error %q does not name %s", err, a)
					}
				}
				return
			}
			if err != nil || c == nil || c != gotConn {
				t.Fatalf("got %v, %v; want the connection to %s", c, err, r.wantAddr)
			}
			_ = c.Close()
		})
	}
}

// TestLoopbackAddrsAreTheTwoLoopbacks pins the address list, so a change to the
// order or to what is tried is a deliberate edit.
func TestLoopbackAddrsAreTheTwoLoopbacks(t *testing.T) {
	t.Parallel()
	want := []string{"127.0.0.1:8080", "[::1]:8080"}
	if got := loopbackAddrs(8080); !reflect.DeepEqual(got, want) {
		t.Errorf("loopbackAddrs(8080) = %v, want %v", got, want)
	}
}

// TestBoxSpecSeveralApps: a spec of several apps needs a command and its own
// port for every app, and names each app's socket by its port (the first keeps
// the one name a single app always had).
func TestBoxSpecSeveralApps(t *testing.T) {
	app := func(port int) boxApp { return boxApp{Dir: "/w", Argv: []string{"serve"}, Port: port} }
	good := boxSpec{Dir: "/w", Argv: []string{"serve"}, Port: 3000, More: []boxApp{app(4000), app(5000)}}
	if !validBoxSpec(good) || len(good.apps()) != 3 {
		t.Fatalf("a spec of three apps was refused: %+v", good)
	}
	for name, bad := range map[string]boxSpec{
		"a port twice":        {Dir: "/w", Argv: []string{"serve"}, Port: 3000, More: []boxApp{app(3000)}},
		"no command":          {Dir: "/w", Argv: []string{"serve"}, Port: 3000, More: []boxApp{{Dir: "/w", Port: 4000}}},
		"four apps":           {Dir: "/w", Argv: []string{"serve"}, Port: 3000, More: []boxApp{app(4000), app(5000), app(6000)}},
		"a port out of range": {Dir: "/w", Argv: []string{"serve"}, Port: 3000, More: []boxApp{app(70000)}},
	} {
		if validBoxSpec(bad) {
			t.Errorf("%s: the spec was accepted", name)
		}
	}
	if SocketName(true, 3000) != SocketFile || SocketName(false, 4000) != "box-4000.sock" {
		t.Errorf("socket names: %q %q", SocketName(true, 3000), SocketName(false, 4000))
	}
}
