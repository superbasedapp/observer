package sandbox

import (
	"reflect"
	"strings"
	"testing"
)

func recReq(mode Egress) Request {
	r := netReq(mode)
	r.ObserverDir = "/home/u/.observer"
	r.Relay = RelayRequest{RunID: "run1", HostObserverDir: "/home/u/.observer"}
	r.Net.Record = &RecordRequest{File: "/home/u/.observer/secassess-data/run1/recording.jsonl", LogFile: "/home/u/.observer/secassess-data/run1/recording.holder.log", Run: "run1", Ports: []int{8080, 8443}, CapBytes: 1 << 20}
	return r
}

// TestRecordPlan checks that a recorded box leaves bwrap's own network
// namespace out (the holder's is used), that the host helper carries the record
// flags, and that its command line parses back to the same request.
func TestRecordPlan(t *testing.T) {
	t.Parallel()
	for _, mode := range []Egress{EgressProxyOnly, EgressInternet, EgressNone} {
		plan, err := BuildPlan(recReq(mode))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if argv := plan.Argv([]string{"x"}); indexOf(argv, flagUnshareNet) >= 0 {
			t.Errorf("%s: a recorded box still unshares the network: %v", mode, argv)
		}
		if argv := plan.Argv([]string{"x"}); indexOf(argv, flagCapDrop) < 0 {
			t.Errorf("%s: a recorded box keeps its capabilities: %v", mode, argv)
		}
		host, err := plan.HostArgv("/usr/bin/observer")
		if err != nil || len(host) == 0 {
			t.Fatalf("%s: no host helper: %v %v", mode, host, err)
		}
		h, err := ParseHostArgs(append(host[2:], "bwrap", "--version"))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if h.Record == nil || !reflect.DeepEqual(*h.Record, *recReq(mode).Net.Record) || !h.PrivateNet {
			t.Errorf("%s: parsed %+v private=%v", mode, h.Record, h.PrivateNet)
		}
	}
	// The same plan without a record request is unchanged.
	plan, err := BuildPlan(netReq(EgressProxyOnly))
	if err != nil {
		t.Fatal(err)
	}
	if indexOf(plan.Argv([]string{"x"}), flagUnshareNet) < 0 {
		t.Error("an unrecorded box lost --unshare-net")
	}
}

// TestRecordRefusals is the table of requests that are refused, each with
// the plain reason.
func TestRecordRefusals(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name string
		edit func(*Request)
		want string
	}{
		{"host tier", func(r *Request) { r.Net.Egress = EgressHost }, "shares this machine's network"},
		{"no ports", func(r *Request) { r.Net.Record.Ports = nil }, "1 to 8 ports"},
		{"port out of range", func(r *Request) { r.Net.Record.Ports = []int{70000} }, "out of range"},
		{"same port twice", func(r *Request) { r.Net.Record.Ports = []int{80, 80} }, "twice"},
		{"relative file", func(r *Request) { r.Net.Record.File = "rec.jsonl" }, "recording file"},
		{"unclean file", func(r *Request) { r.Net.Record.File = "/a/../b/rec.jsonl" }, "'..'"},
		{"bad run id", func(r *Request) { r.Net.Record.Run = "a b" }, "run id"},
		{"negative cap", func(r *Request) { r.Net.Record.CapBytes = -1 }, "size cap"},
		{"outside the observer dir", func(r *Request) { r.Net.Record.File = "/var/tmp/rec.jsonl" }, "not under the observer directory"},
		{"in the workspaces tree", func(r *Request) { r.Net.Record.LogFile = "/home/u/.observer/workspaces/x/holder.log" }, "inside a folder the box mounts"},
		{"in an extra bind", func(r *Request) { r.ExtraRW = []string{"/home/u/.observer/secassess-data"} }, "inside a folder the box mounts"},
		{"no relay", func(r *Request) { r.Relay = RelayRequest{} }, "needs the capture relay"},
	}
	for _, row := range rows {
		r := recReq(EgressProxyOnly)
		row.edit(&r)
		_, err := BuildPlan(r)
		if err == nil || !strings.Contains(err.Error(), row.want) {
			t.Errorf("%s: %v, want an error with %q", row.name, err, row.want)
		}
	}
}

// TestHolderArgs checks the holder's command line round trip and the probe.
func TestHolderArgs(t *testing.T) {
	t.Parallel()
	rec := *recReq(EgressProxyOnly).Net.Record
	argv, err := HolderArgv("/usr/bin/observer", rec, 3, 6, []string{"/usr/bin/bwrap", "--block-fd", "4", "--", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if argv[1] != HolderVerb {
		t.Fatalf("verb %q", argv[1])
	}
	h, err := ParseHolderArgs(argv[2:])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.Record, rec) || h.PassFDs != 3 || h.LogFD != 6 || h.Probe || h.Command[0] != "/usr/bin/bwrap" || len(h.Command) != 5 {
		t.Fatalf("parsed %+v", h)
	}
	probe, err := HolderProbeArgv("/usr/bin/observer", []int{8080})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := ParseHolderArgs(probe[2:])
	if err != nil || !hp.Probe || len(hp.Record.Ports) != 1 || len(hp.Command) != 0 {
		t.Fatalf("probe %+v %v", hp, err)
	}
	for _, bad := range [][]string{{"--probe"}, {"--probe", "--record-port", "0"}, {"--record-port", "80"}, {"--bogus", "--"}} {
		if _, err := ParseHolderArgs(bad); err == nil {
			t.Errorf("%v parsed", bad)
		}
	}
}

// TestRecordWithNoModelProxy: a recorded box with no way to the model proxy (an
// upgrade trial run that is recorded) keeps both rules: the box has no proxy
// socket, forward flags or proxy port, the egress gateway stays, and the box
// still runs in the holder's network space.
func TestRecordWithNoModelProxy(t *testing.T) {
	t.Parallel()
	r := recReq(EgressInternet)
	r.Net.NoModelProxy = true
	plan, err := BuildPlan(r)
	if err != nil {
		t.Fatal(err)
	}
	argv := plan.Argv([]string{"x"})
	if indexOf(argv, flagUnshareNet) >= 0 {
		t.Errorf("a recorded box unshares the network: %v", argv)
	}
	if indexOf(argv, flagCapDrop) < 0 {
		t.Errorf("a recorded box keeps its capabilities: %v", argv)
	}
	host, err := plan.HostArgv("/usr/bin/observer")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{flagProxyAddr, flagProxyPort, flagProxySock} {
		if indexOf(host, f) >= 0 {
			t.Errorf("the model proxy is forwarded (%s): %v", f, host)
		}
	}
	if indexOf(host, flagGateway) < 0 || indexOf(host, flagRecordRun) < 0 {
		t.Errorf("the gateway or the record flags are missing: %v", host)
	}
}
