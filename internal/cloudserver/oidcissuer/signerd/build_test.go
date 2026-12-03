package signerd_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer/oidctest"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer/signerd"
	"github.com/marmutapp/superbased-observer/internal/platformcontract"
)

var testBuild = signerd.Build{Version: "1.48.0", SHA256: strings.Repeat("ab", 32)}

// lockedBuffer is a log sink the server's goroutines write to.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// listen starts serve over a loopback listener and stops it at cleanup.
func listen(t *testing.T, serve func(context.Context, net.Listener) error) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

func serveDocsWith(t *testing.T, build signerd.Build, log *slog.Logger) *signerd.DocumentClient {
	t.Helper()
	v, _ := newVersions(t)
	srv := &signerd.DocumentServer{
		Signer: newDocSigner(t, v), AllowUID: workerUID, Logger: log, Build: build,
		PeerUID: func(net.Conn) (int, error) { return workerUID, nil },
	}
	return &signerd.DocumentClient{Network: "tcp", Address: listen(t, srv.Serve)}
}

// oldSigner answers every request as a signer before v1.48.0 answers an op
// it does not know.
func oldSigner(t *testing.T) string {
	t.Helper()
	return listen(t, func(ctx context.Context, ln net.Listener) error {
		go func() {
			<-ctx.Done()
			_ = ln.Close()
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			_, _ = bufio.NewReader(c).ReadString('\n')
			_, _ = c.Write([]byte(`{"v":1,"error":"bad_request"}` + "\n"))
			_ = c.Close()
		}
	})
}

func TestDocumentSignerReportsItsBuild(t *testing.T) {
	t.Parallel()
	c := serveDocsWith(t, testBuild, quiet())
	got, err := c.Build(context.Background())
	if err != nil || got != testBuild {
		t.Fatalf("Build = %+v, %v; want %+v", got, err, testBuild)
	}
	// A malformed digest never leaves the signer as one.
	c = serveDocsWith(t, signerd.Build{Version: "dev\n<x>", SHA256: "not-a-digest"}, quiet())
	got, err = c.Build(context.Background())
	if err != nil || got.SHA256 != "" || got.Version != "devx" || got.Known() {
		t.Fatalf("Build = %+v, %v; want version devx and no digest", got, err)
	}
}

func TestOIDCSignerReportsItsBuild(t *testing.T) {
	t.Parallel()
	clock := oidctest.NewClock(time.Now().UTC())
	local, err := oidcissuer.NewLocalSigner(testIssuer, []*rsa.PrivateKey{oidctest.NewKey(t)}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := &signerd.Server{
		Signer: local, AllowUID: serveUID, Logger: quiet(), Build: testBuild,
		PeerUID: func(net.Conn) (int, error) { return serveUID, nil },
	}
	c := &signerd.Client{Network: "tcp", Address: listen(t, srv.Serve)}
	got, err := c.Build(context.Background())
	if err != nil || got != testBuild {
		t.Fatalf("Build = %+v, %v; want %+v", got, err, testBuild)
	}
}

func TestOldSignerBuildIsUnreported(t *testing.T) {
	t.Parallel()
	addr := oldSigner(t)
	if _, err := (&signerd.DocumentClient{Network: "tcp", Address: addr}).Build(context.Background()); !errors.Is(err, signerd.ErrBuildUnreported) {
		t.Errorf("document client: %v, want ErrBuildUnreported", err)
	}
	if _, err := (&signerd.Client{Network: "tcp", Address: addr}).Build(context.Background()); !errors.Is(err, signerd.ErrBuildUnreported) {
		t.Errorf("oidc client: %v, want ErrBuildUnreported", err)
	}
}

func TestBuildSameAndString(t *testing.T) {
	t.Parallel()
	other := signerd.Build{Version: "1.48.0", SHA256: strings.Repeat("cd", 32)}
	cases := []struct {
		name string
		a, b signerd.Build
		same bool
	}{
		{"one digest", testBuild, testBuild, true},
		{"same version, another digest", testBuild, other, false},
		{"unknown digest", signerd.Build{Version: "1.48.0"}, signerd.Build{Version: "1.48.0"}, false},
		{"upper-case digest", signerd.Build{SHA256: strings.ToUpper(testBuild.SHA256)}, signerd.Build{SHA256: strings.ToUpper(testBuild.SHA256)}, false},
	}
	for _, tc := range cases {
		if got := tc.a.Same(tc.b); got != tc.same {
			t.Errorf("%s: Same = %v, want %v", tc.name, got, tc.same)
		}
	}
	if got := testBuild.String(); got != "1.48.0 (abababababab)" {
		t.Errorf("String = %q", got)
	}
	if got := (signerd.Build{}).String(); got != "unknown (digest unknown)" {
		t.Errorf("empty String = %q", got)
	}
}

func TestSelfBuildHashesTheExecutable(t *testing.T) {
	t.Parallel()
	b, err := signerd.SelfBuild("dev")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := signerd.FileSHA256(exe)
	if err != nil || b.SHA256 != want || !b.Known() || b.Version != "dev" {
		t.Fatalf("SelfBuild = %+v (%v); want the digest %s", b, err, want)
	}
}

// TestRefusalReasonReachesTheWorkerAndTheLog pins fix 1 (c): a body the
// signer cannot decode is refused with its reason, which the client returns
// as a RefusedError and the signer logs beside outcome=refused. The reason
// names the field; no value from the body is in either.
func TestRefusalReasonReachesTheWorkerAndTheLog(t *testing.T) {
	t.Parallel()
	var logs lockedBuffer
	c := serveDocsWith(t, testBuild, slog.New(slog.NewTextHandler(&logs, nil)))
	// "widen" stands for a section this build does not know (the live
	// incident: a 2026-11-16 signer and the "assistant" section).
	body := []byte(`{"issued_at":"2026-11-13T12:00:00Z","widen":{"note":"zz-content-zz"}}`)
	_, err := c.SignDocument(context.Background(), platformcontract.KindAvailability, platformcontract.AvailabilityScope, 1, body)
	var r *signerd.RefusedError
	if !errors.As(err, &r) || !errors.Is(err, signerd.ErrDocumentRefused) {
		t.Fatalf("SignDocument = %v, want a RefusedError", err)
	}
	if want := `availability body: unknown field widen`; r.Reason != want {
		t.Errorf("reason %q, want %q", r.Reason, want)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "outcome=refused") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	line := logs.String()
	if !strings.Contains(line, "outcome=refused") || !strings.Contains(line, `reason="availability body: unknown field widen"`) {
		t.Errorf("log %q lacks the refusal and its reason", line)
	}
	if strings.Contains(line, "zz-content-zz") || strings.Contains(err.Error(), "zz-content-zz") {
		t.Errorf("document content leaked: log %q, error %v", line, err)
	}
}

// TestRefusalReasonTable pins the reason's shape per cause.
func TestRefusalReasonTable(t *testing.T) {
	t.Parallel()
	var syntax error
	if err := json.Unmarshal([]byte(`{"a":`), new(map[string]any)); err != nil {
		syntax = err
	}
	var typeErr error
	if err := json.Unmarshal([]byte(`{"issued_at":7}`), new(platformcontract.AvailabilityBody)); err != nil {
		typeErr = fmt.Errorf("availability body: %w", err)
	}
	cases := []struct {
		name  string
		cause error
		want  string
	}{
		{
			"validation", fmt.Errorf("x: %w", &platformcontract.ValidationError{Field: "components.code-security.orgs", Reason: "required for named reach and except reach, and only then"}),
			"invalid components.code-security.orgs: required for named reach and except reach, and only then",
		},
		{"unknown field", errors.New(`availability body: json: unknown field "assistant"`), "availability body: unknown field assistant"},
		{"unknown field, odd name", errors.New(`availability body: json: unknown field "a<b>\n c"`), "availability body: unknown field abnc"},
		{"wrong type", typeErr, "availability body: field issued_at is not string"},
		{"not json", syntax, "not JSON (offset 5)"},
		{"fixed text", errors.New("entitlements body is not one JSON object"), "entitlements body is not one JSON object"},
		{"control characters", errors.New("bad\x00\x1b[31m thing\n"), "bad31m thing"},
		{"long", errors.New(strings.Repeat("a", 500)), strings.Repeat("a", 200)},
	}
	for _, tc := range cases {
		if got := signerd.RefusalReason(tc.cause); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
