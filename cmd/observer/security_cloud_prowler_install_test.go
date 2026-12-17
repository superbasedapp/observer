//go:build !sbo_omit_security && !sbo_omit_security_cloud

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/prowlerget"
	"github.com/marmutapp/superbased-observer/internal/prowlerinstall"
)

// TestProwlerDownloadKeepsOnlyThePin: a file is kept only when its sha256
// is the pinned one; anything else is removed and the install stops.
func TestProwlerDownloadKeepsOnlyThePin(t *testing.T) {
	body := "the pinned wheel"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	get := prowlerget.New(prowlerget.Options{
		Transport: srv.Client().Transport,
		Endpoints: map[string]string{prowlerget.PyPIFilesHost: srv.URL},
	})
	sum := sha256.Sum256([]byte(body))
	good := prowlerinstall.File{URL: "https://" + prowlerget.PyPIFilesHost + "/packages/x/pip.whl", SHA256: hex.EncodeToString(sum[:]), Max: 1 << 20, Name: "pip.whl"}
	dir := t.TempDir()
	dest := filepath.Join(dir, good.Name)
	if err := prowlerDownload(context.Background(), get, good, dest); err != nil {
		t.Fatalf("the pinned file: %v", err)
	}
	if b, _ := os.ReadFile(dest); string(b) != body {
		t.Fatalf("kept %q", b)
	}

	bad := good
	bad.SHA256 = strings.Repeat("0", 64)
	if err := prowlerDownload(context.Background(), get, bad, dest); err == nil || !strings.Contains(err.Error(), "pinned sha256") {
		t.Fatalf("a different file: %v, want the pin refusal", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("a file that is not the pin was kept")
	}

	other := good
	other.URL = "https://example.com/pip.whl"
	if err := prowlerDownload(context.Background(), get, other, dest); err == nil {
		t.Fatal("a host off the lane was fetched")
	}
}
