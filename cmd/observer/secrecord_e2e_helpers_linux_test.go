//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals && !sbo_omit_security

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
	"github.com/marmutapp/superbased-observer/internal/termsvc"
)

// The live recording's end-to-end check (lane A3 of the security gap closure
// plan): every case goes through the product's own box build path
// (sandboxRuntime.Prepare -> host helper -> holder -> bwrap -> guest helper)
// with real bubblewrap, and the files this file holds are its harness. The
// cases are in secrecord_e2e_linux_test.go. Opt in with
// OBSERVER_SECASSESS_RECORD_E2E=1.

const recordE2EEnv = "OBSERVER_SECASSESS_RECORD_E2E"

// recordE2E skips unless the opt-in is set and a bwrap runs here.
func recordE2E(t *testing.T) {
	t.Helper()
	if os.Getenv(recordE2EEnv) != "1" {
		t.Skipf("set %s=1 to run the live recording end-to-end checks", recordE2EEnv)
	}
	bwrapUsableForTest(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not on PATH")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
}

// recOpts is what one recorded box is built with.
type recOpts struct {
	egress    string // the network tier, default proxy_only
	ports     []int  // the target ports
	proxyPort int    // the model-proxy stand-in's port (0: none)
	extraRO   []string
	capBytes  int64
	noRecord  bool
}

// recBox is one prepared box.
type recBox struct {
	rt          *sandboxRuntime
	wrap        []string
	home        string
	workspace   string
	observerDir string
	run         string
	file        string
	logFile     string
}

var recRunCounter int

// recSpec is the recording request the assessments launch would make.
func recSpec(t *testing.T, observerDir string, ports []int, capBytes int64) (*termsvc.RecordSpec, string) {
	t.Helper()
	recRunCounter++
	run := "rec" + strconv.Itoa(os.Getpid()) + "x" + strconv.Itoa(recRunCounter)
	dir := filepath.Join(observerDir, "secassess-data", run)
	return &termsvc.RecordSpec{Run: run, File: filepath.Join(dir, "recording.jsonl"), LogFile: filepath.Join(dir, "recording.holder.log"), Ports: ports, CapBytes: capBytes}, run
}

// prepRecorded builds a recorded box through the product's launch path.
func prepRecorded(t *testing.T, o recOpts) *recBox {
	t.Helper()
	if o.egress == "" {
		o.egress = "proxy_only"
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	observerDir := t.TempDir()
	workspace := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.TerminalSandboxConfig{Enabled: true, HomeMode: "tmpfs", Egress: o.egress, ExtraROBinds: o.extraRO}
	rt, err := newSandboxRuntime(cfg, nil, observerDir, exe, nil)
	if err != nil {
		t.Fatalf("newSandboxRuntime: %v", err)
	}
	b := &recBox{rt: rt, home: home, workspace: workspace, observerDir: rt.observerDir}
	if o.proxyPort > 0 {
		rt.proxyPort = o.proxyPort
		rt.proxyServing = true
	}
	req := termsvc.PrepareRequest{Tool: "claude-code", ProjectRoot: workspace, WorkspaceSource: "live"}
	if !o.noRecord {
		spec, run := recSpec(t, rt.observerDir, o.ports, o.capBytes)
		req.Record = spec
		b.run, b.file, b.logFile = run, spec.File, spec.LogFile
	}
	res, err := rt.Prepare(context.Background(), req)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	b.wrap = res.WrapArgv
	return b
}

// runBox runs a bash script in the box and returns its output and error.
func (b *recBox) runBox(t *testing.T, script string, timeout time.Duration) (string, error) {
	t.Helper()
	fd3 := filepath.Join(t.TempDir(), "fd3")
	if err := os.WriteFile(fd3, []byte("FD3_MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(fd3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	argv := append(append([]string(nil), b.wrap...), "bash", "-c", script)
	//nolint:gosec // argv is the Prepare-composed wrapper plus the test's fixed script
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "HOME="+b.home)
	cmd.ExtraFiles = []*os.File{f}
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// recording reads and parses the run's recording and labels it.
func (b *recBox) recording(t *testing.T) (*secrecord.Parsed, secrecord.Label, []byte) {
	t.Helper()
	data, err := os.ReadFile(b.file)
	if err != nil {
		t.Fatalf("the recording is missing: %v", err)
	}
	p := secrecord.Parse(data, b.run)
	return p, secrecord.LabelFor(secrecord.ModeOn, "", p), data
}

// writeWS writes a file into the box's workspace.
func (b *recBox) writeWS(t *testing.T, name, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(b.workspace, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// holderPID finds the holder of the box's recording on this machine (the host
// side of /proc), 0 when it is not running.
func holderPID(run string) int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(raw), "\x00")
		if len(args) > 2 && args[1] == "sandbox-holder" && strings.Contains(string(raw), run) {
			return pid
		}
	}
	return 0
}

// stopHolder and contHolder freeze and thaw the holder (a slow recorder).
func stopHolder(pid int) error { return syscall.Kill(pid, syscall.SIGSTOP) }
func contHolder(pid int) error { return syscall.Kill(pid, syscall.SIGCONT) }

// selfSignedCert writes a throwaway certificate and key for the TLS case.
func selfSignedCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "recording-e2e"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
