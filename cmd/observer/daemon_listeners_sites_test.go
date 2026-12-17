package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// daemon_listeners_sites_test.go: every place cmd/observer opens a listener
// is named here, so a new one cannot miss the daemon's listener seam
// (daemon_listeners.go; lead review of L-495, 2026-12-15). A site is either
// a daemon listener (it binds through the seam, checked below) or not one
// (it belongs to another command, or binds a per-run or ephemeral address
// no other daemon holds), with the reason.

// daemonListenerSites are the listeners `observer start` opens, keyed by
// file and enclosing function, with how each reaches the seam.
var daemonListenerSites = map[string]string{
	// The two primary listeners have their own hand-over and are on the
	// new daemon's "ready" condition.
	"restart_respawn.go:serveDashboard": "the dashboard: processRespawnChild.bind, then a Resumable (restart_respawn.go)",
	"proxy_handover.go:listen":          "the proxy: the handed-over socket, or processRespawnChild.bind (proxy_handover.go)",
	// Everything else goes through processDaemonListeners.
	"start.go:newStartCmd":                                            "the session-attach channel, the tailnet backend and the browser listener",
	"obs_wire_receiver.go:runOTLPReceiver":                            "the OTLP receiver, gRPC and HTTP (Options.Listen)",
	"process_bridge_listen.go:newProcessBridgeListener":               "the process bridge's accept listener (Options.Listen)",
	"security_module.go:startSecurityModule":                          "the security quick-scan endpoint",
	"security_deps_daemon.go:serveAsk":                                "the package check endpoint",
	"planeb_admission_hookserve.go:servePromptJudge":                  "the prompt judge's hook ask endpoint",
	"mcprelay_wire.go:serveMCPRelayLoopback":                          "the MCP relay's loopback listener",
	"sandbox_relay.go:serveSandboxRelay":                              "the sandbox relay endpoint",
	"pprof.go:maybeServePprof":                                        "pprof (OBSERVER_PPROF_ADDR)",
	"terminal_sandbox_openshell_egress.go:openShellStartOCSFReceiver": "the OpenShell OCSF receiver on its fixed port (Options.Listen)",
	"daemon_listeners.go:listenFunc":                                  "the seam itself, in the Options.Listen shape",
}

// notDaemonListenerSites open a listener the seam does not cover, and why.
// Another command's listener is not the daemon's; a per-run endpoint is
// named by its run (and the restart's preflight refuses while a sandboxed
// run is live, service_saferestart.go); an ephemeral port is new each time;
// a bind check closes at once.
var notDaemonListenerSites = map[string]string{
	// Other commands and processes.
	"appscmd.go:appsProbeBind":                                      "`observer apps`: a bind check, closed at once",
	"benchmark_ephemeral.go:startEphemeralDaemon":                   "`observer benchmark`: its own ephemeral daemon on a free port",
	"cloud_login.go:runWorkOSLogin":                                 "`observer cloud login`: the sign-in callback",
	"cloudsession_otelloop_serve.go:runOTelLoopbackServe":           "a cloud session's own process",
	"cloudsession_worker.go:newWorkerServeCmd":                      "the cloud worker's own process",
	"cloudsession_worker.go:startProxy":                             "the cloud worker's own process",
	"cloudsession_worker.go:workerFreeLoopbackPort":                 "the cloud worker: an ephemeral port check",
	"dashboard.go:newDashboardCmd":                                  "the standalone `observer dashboard`",
	"metrics.go:newMetricsCmd":                                      "`observer metrics`",
	"proxy.go:newProxyStartCmd":                                     "the standalone `observer proxy start`",
	"freeport.go:freeTCPPort":                                       "an ephemeral port, closed at once",
	"launch_autostart.go:launchPortHeld":                            "a launcher's bind check, closed at once",
	"terminal_sandbox_openshell_gateway_linux.go:openShellPortFree": "a bind check, closed at once",
	// Per-run sandbox endpoints (a guest's, or the host side of one run).
	"sandbox_guest_attach_linux.go:listenAttach":                       "inside a sandbox guest",
	"sandbox_guest_relaystdio_linux.go:guestServeSocketsFor":           "inside a sandbox guest",
	"sandbox_helpers_linux.go:startGuestForwards":                      "a run's guest forwards",
	"sandbox_helpers_linux.go:startHostServices":                       "a run's host services, in its own run dir",
	"sandbox_readopt_helper_linux.go:readoptHostServices":              "a run's host services, in its own run dir",
	"sandbox_relay_serve_unix.go:serveRelay":                           "a run's relay socket, in its own socket dir",
	"terminal_sandbox_applecontainer_linux.go:appleServeGuestTunnelAt": "a run's guest tunnel",
	"terminal_sandbox_macdriver_darwin.go:startMacHostServices":        "a run's host services, in its own run dir",
	"terminal_sandbox_mxc.go:open":                                     "a run's endpoint, named by its run id",
	"terminal_sandbox_mxc_windows.go:newMXCHostRun":                    "a run's ephemeral port (127.0.0.1:0)",
	"terminal_sandbox_oci_install_linux.go:ociStartInstallGateway":     "a guided install's own gateway on an ephemeral port",
	"terminal_sandbox_oci_install_linux.go:runOCIInstallGuest":         "a guided install's guest",
	"terminal_sandbox_oci_oob_linux.go:ociStartOOB":                    "a run's out-of-band channel",
}

// listenerOpeners are the calls that open a listener: package functions
// (package.name) and methods (.name on anything).
var (
	listenerOpenerFuncs = map[string]bool{
		"net.Listen": true, "net.ListenTCP": true, "net.ListenUnix": true,
		"localipc.ListenSocket": true, "secipc.Listen": true, "secask.Listen": true,
		"promptjudgeipc.Listen": true, "mcprelay.ListenIPC": true, "listenhandover.Listen": true,
		"otlpingest.New": true, "otlp.New": true, "browseringest.New": true, "bridge.NewListener": true,
	}
	// listenerConstructors bind inside a package; they reach the seam
	// through their Options.Listen.
	listenerConstructors = map[string]bool{
		"otlpingest.New": true, "otlp.New": true, "browseringest.New": true, "bridge.NewListener": true,
	}
	listenerOpenerMethods = map[string]bool{
		"ListenAndServe": true, "ListenAndServeTailnetBackend": true,
	}
)

// listenerSite is one call that opens a listener.
type listenerSite struct {
	key, call string
	pos       token.Position
	// throughSeam: a bind is inside a function literal passed to the seam
	// (processDaemonListeners.listen, processRespawnChild.bind); a package
	// constructor's enclosing function sets an Options.Listen to
	// processDaemonListeners.listenFunc.
	throughSeam bool
}

func TestEveryDaemonListenerGoesThroughTheSeam(t *testing.T) {
	sites := scanListenerSites(t, ".")
	found := map[string][]listenerSite{}
	for _, s := range sites {
		found[s.key] = append(found[s.key], s)
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, daemon := daemonListenerSites[k]
		_, other := notDaemonListenerSites[k]
		switch {
		case daemon && other:
			t.Errorf("%s is in both tables", k)
		case !daemon && !other:
			for _, s := range found[k] {
				t.Errorf("%s (%s at %s) opens a listener nobody classified: a daemon listener binds through processDaemonListeners (daemon_listeners.go) and goes in daemonListenerSites; anything else goes in notDaemonListenerSites with why", k, s.call, s.pos)
			}
		case daemon:
			for _, s := range found[k] {
				if !s.throughSeam {
					t.Errorf("%s: %s at %s does not bind through the daemon's listener seam", k, s.call, s.pos)
				}
			}
		}
	}
	for k := range daemonListenerSites {
		if _, ok := found[k]; !ok {
			t.Errorf("daemonListenerSites names %s, which opens no listener any more", k)
		}
	}
	for k := range notDaemonListenerSites {
		if _, ok := found[k]; !ok {
			t.Errorf("notDaemonListenerSites names %s, which opens no listener any more", k)
		}
	}
}

// TestPackageListenersHonourOptionsListen pins the packages the daemon
// hands its seam to: their only net.Listen is the fallback in their
// Options' listen method.
func TestPackageListenersHonourOptionsListen(t *testing.T) {
	for _, dir := range []string{"../../internal/ingest/otlp", "../../internal/ingest/browser", "../../internal/processobs/bridge"} {
		for _, s := range scanListenerSites(t, dir) {
			if s.call == "net.Listen" && strings.HasSuffix(s.key, ":listen") {
				continue
			}
			if strings.HasPrefix(s.call, "net.") {
				t.Errorf("%s: %s at %s binds without Options.Listen", dir, s.call, s.pos)
			}
		}
	}
}

// scanListenerSites parses every non-test Go file in dir, whatever its build
// tags, and returns the calls that open a listener.
func scanListenerSites(t *testing.T, dir string) []listenerSite {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var out []listenerSite
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := name + ":" + fd.Name.Name
			setsListen := setsSeamListen(fd)
			var stack []ast.Node
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := listenerOpener(call)
				if name == "" {
					return true
				}
				through := insideSeamArgument(stack)
				if listenerConstructors[name] {
					through = setsListen
				}
				out = append(out, listenerSite{key: key, call: name, pos: fset.Position(call.Pos()), throughSeam: through})
				return true
			})
		}
	}
	return out
}

// listenerOpener names the call when it opens a listener.
func listenerOpener(call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if id, ok := sel.X.(*ast.Ident); ok && listenerOpenerFuncs[id.Name+"."+sel.Sel.Name] {
		return id.Name + "." + sel.Sel.Name
	}
	if listenerOpenerMethods[sel.Sel.Name] {
		return "." + sel.Sel.Name
	}
	// localipc.DefaultTransport().Listen(ep)
	if sel.Sel.Name == "Listen" {
		if inner, ok := sel.X.(*ast.CallExpr); ok {
			if isel, ok := inner.Fun.(*ast.SelectorExpr); ok && isel.Sel.Name == "DefaultTransport" {
				return "localipc.DefaultTransport().Listen"
			}
		}
	}
	return ""
}

// seamCalls are the calls a bind closure is handed to.
var seamCalls = map[string]bool{
	"processDaemonListeners.listen": true,
	"processRespawnChild.bind":      true,
	"d.listen":                      true, // listenFunc, the seam's own method
}

// insideSeamArgument reports whether the innermost function literal around
// the node is an argument of a seam call.
func insideSeamArgument(stack []ast.Node) bool {
	for i := len(stack) - 1; i > 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		call, ok := stack[i-1].(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || !seamCalls[id.Name+"."+sel.Sel.Name] {
			return false
		}
		for _, a := range call.Args {
			if a == lit {
				return true
			}
		}
		return false
	}
	return false
}

// setsSeamListen reports whether fd sets an Options field Listen to
// processDaemonListeners.listenFunc(...).
func setsSeamListen(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Listen" {
			return true
		}
		call, ok := kv.Value.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "listenFunc" {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "processDaemonListeners" {
				found = true
			}
		}
		return true
	})
	return found
}
