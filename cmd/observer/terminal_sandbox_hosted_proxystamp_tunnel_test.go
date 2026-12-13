//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/tunnelpipe"
)

// TestHostedStampedConnectIdleCloses (fork review ZEN-2): a CONNECT relayed
// from a hosted box reaches the proxy socket with the run named, the tunnel
// carries bytes both ways, and an idle tunnel is closed on the relay too, so
// it cannot outlive the proxy's own idle bound.
func TestHostedStampedConnectIdleCloses(t *testing.T) {
	old := hostedTunnelLimits
	hostedTunnelLimits = tunnelpipe.Limits{Idle: 200 * time.Millisecond, Tick: 10 * time.Millisecond}
	t.Cleanup(func() { hostedTunnelLimits = old })

	sock := filepath.Join(t.TempDir(), "proxy.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotRun := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		gotRun <- req.Header.Get(sandboxremote.RelayRunHeader)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		// Echo one read, then hold the connection open and idle.
		b := make([]byte, 16)
		n, _ := br.Read(b)
		_, _ = c.Write([]byte(strings.ToUpper(string(b[:n]))))
		_, _ = io.Copy(io.Discard, br)
	}()

	box, err := dialHostedProxyStamped(sock, "run-9")
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	bc := box.(net.Conn)
	_ = bc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(bc, "CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\n"+sandboxremote.RelayRunHeader+": forged\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(bc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v, %v", resp, err)
	}
	if run := <-gotRun; run != "run-9" {
		t.Fatalf("the proxy saw run %q, want run-9", run)
	}
	if _, err := io.WriteString(bc, "zen"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 3)
	if _, err := io.ReadFull(br, b); err != nil || string(b) != "ZEN" {
		t.Fatalf("tunnel read %q, %v", b, err)
	}
	// Idle now: the relay closes its side within the bound.
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("the relayed tunnel is still open")
	} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the relayed tunnel outlived its idle bound")
	}
}
