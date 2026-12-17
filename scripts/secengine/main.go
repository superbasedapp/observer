package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/seciac"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// cosignSHA256 is the cosign v2.6.5 linux-amd64 release binary the release
// pipeline installs (npm-release.yml COSIGN_SHA256). Another cosign is
// refused unless -cosign-sha256 names it explicitly.
const cosignSHA256 = "c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644"

// trustRoots are the pre-check's trust anchors: the embedded Fulcio pair
// (a variable so the tests can stand in their own certificate authority).
var trustRoots = secengine.FulcioRoots

// maxAssetBytes caps the asset read (the v2.1.0 assets are 44 to 176 MB).
const maxAssetBytes = 512 << 20

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, execCosign, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const usage = `usage:
  secengine verify [-engine opengrep] -asset FILE -sig FILE -cert FILE -cosign PATH [-version V] [-os linux] [-arch amd64] [-where release_pipeline] [-cosign-sha256 HEX]
  secengine verify -engine trivy -asset FILE -bundle FILE -cosign PATH [-version V] [-os linux] [-arch amd64] [-where release_pipeline] [-cosign-sha256 HEX]
  secengine fetch -out DIR -cosign PATH [-engines opengrep,trivy] [-from DIR] [-where release_pipeline] [-cosign-sha256 HEX]`

// cosignFunc starts cosign with args and returns its combined output and
// whether it exited 0. Tests replace it.
type cosignFunc func(ctx context.Context, path string, args []string) (out []byte, ok bool, err error)

func execCosign(ctx context.Context, path string, args []string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: the binary's sha256 was checked against the pin first; the arguments are fixed flags and files the operator named.
	// cosign gets a scratch HOME (its TUF cache) and the proxy and CA
	// settings an online verification may need, nothing else.
	cmd.Env = []string{"HOME=" + os.TempDir(), "PATH=/usr/bin:/bin"}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return out, true, nil
	case errors.As(err, &exit):
		return out, false, nil
	}
	return out, false, err
}

func run(ctx context.Context, args []string, out io.Writer, cosign cosignFunc, now func() time.Time) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "verify":
		return runVerify(ctx, args[1:], out, cosign, now)
	case "fetch":
		return runFetch(ctx, args[1:], out, cosign, now, httpGet)
	}
	return errors.New(usage)
}

func runVerify(ctx context.Context, args []string, out io.Writer, cosign cosignFunc, now func() time.Time) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	engine := fs.String("engine", engineOpengrep, "opengrep or trivy")
	asset := fs.String("asset", "", "the release asset")
	sigPath := fs.String("sig", "", "the asset's .sig file (Opengrep)")
	certPath := fs.String("cert", "", "the asset's .cert file (Opengrep)")
	bundlePath := fs.String("bundle", "", "the asset's .sigstore.json bundle (Trivy)")
	cosignPath := fs.String("cosign", "", "the cosign binary")
	cosignPin := fs.String("cosign-sha256", cosignSHA256, "the cosign binary's expected sha256")
	version := fs.String("version", "", "the engine version (default: the version this tree pins)")
	goos := fs.String("os", "linux", "the asset's GOOS")
	goarch := fs.String("arch", "amd64", "the asset's GOARCH")
	where := fs.String("where", "release_pipeline", "release_pipeline or org_mirror_import")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, usage)
	}
	if *asset == "" || *cosignPath == "" {
		return errors.New(usage)
	}
	v := *version
	if v == "" {
		v = pinnedVersion(*engine)
	}
	e, err := verifyAsset(ctx, verifyInput{
		Engine: *engine, Version: v, OS: *goos, Arch: *goarch, Where: *where,
		Asset: *asset, Sig: *sigPath, Cert: *certPath, Bundle: *bundlePath,
		Cosign: *cosignPath, CosignPin: *cosignPin,
	}, cosign, now)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(e)
}

// The engines this tool verifies.
const (
	engineOpengrep = "opengrep"
	engineTrivy    = "trivy"
)

// pinnedVersion is the version this tree pins for engine (read from the
// pin tables, never copied here).
func pinnedVersion(engine string) string {
	if engine == engineTrivy {
		if e, ok := seciac.Lookup(seciac.Trivy); ok {
			return e.TestedVersion
		}
	}
	return secengine.TestedVersion
}

// verifyInput is one asset's verification.
type verifyInput struct {
	Engine, Version, OS, Arch, Where string
	// Asset is the asset file; Sig and Cert its Opengrep signature files,
	// Bundle its Trivy sigstore bundle.
	Asset, Sig, Cert, Bundle string
	Cosign, CosignPin        string
	// PinSHA256 is the compiled pin's digest, when the tree records one: an
	// asset with another digest is refused before anything goes online.
	PinSHA256 string
}

// verifyAsset hashes the asset, runs the offline pre-check, checks the
// cosign binary against its pin, runs cosign verify-blob online with the
// pinned identity and issuer, and returns the unsigned manifest entry.
func verifyAsset(ctx context.Context, in verifyInput, cosign cosignFunc, now func() time.Time) (content.Entry, error) {
	if in.Where != "release_pipeline" && in.Where != "org_mirror_import" {
		return content.Entry{}, fmt.Errorf("-where %q: want release_pipeline or org_mirror_import", in.Where)
	}
	if secengine.ParseVersion(in.Version) == nil {
		return content.Entry{}, fmt.Errorf("-version %q is not MAJOR.MINOR.PATCH", in.Version)
	}
	digest, size, err := hashFile(in.Asset, maxAssetBytes)
	if err != nil {
		return content.Entry{}, fmt.Errorf("asset: %w", err)
	}
	if in.PinSHA256 != "" && !strings.EqualFold(in.PinSHA256, digest) {
		return content.Entry{}, fmt.Errorf("%s has sha256 %s, not the %s this tree pins", filepath.Base(in.Asset), digest, in.PinSHA256)
	}
	root, inter := trustRoots()
	var identity, issuer, source, license string
	var cargs []string
	switch in.Engine {
	case engineOpengrep:
		if in.Sig == "" || in.Cert == "" {
			return content.Entry{}, errors.New("an Opengrep asset needs -sig and -cert")
		}
		sig, err := readSmall(in.Sig)
		if err != nil {
			return content.Entry{}, fmt.Errorf("sig: %w", err)
		}
		cert, err := readSmall(in.Cert)
		if err != nil {
			return content.Entry{}, fmt.Errorf("cert: %w", err)
		}
		identity, issuer = secengine.Identity(in.Version), secengine.Issuer
		if _, err := secengine.Precheck(secengine.PrecheckInput{
			Digest: digest, SigB64: sig, CertB64: cert, Identity: identity, Issuer: issuer,
			RootPEM: root, IntermediatePEM: inter,
		}); err != nil {
			return content.Entry{}, fmt.Errorf("refused before going online: %w", err)
		}
		cargs = []string{"verify-blob", in.Asset, "--signature", in.Sig, "--certificate", in.Cert}
		source, license = "github.com/opengrep/opengrep", "LGPL-2.1-only"
	case engineTrivy:
		if in.Bundle == "" {
			return content.Entry{}, errors.New("a Trivy asset needs -bundle (its .sigstore.json)")
		}
		bundle, err := readSmall(in.Bundle)
		if err != nil {
			return content.Entry{}, fmt.Errorf("bundle: %w", err)
		}
		e, _ := seciac.Lookup(seciac.Trivy)
		identity, issuer = e.Identity(in.Version), e.Issuer
		if _, err := seciac.PrecheckBundle(seciac.BundleInput{
			Engine: seciac.Trivy, Version: in.Version, Digest: digest, Bundle: bundle, RootPEM: root, IntermediatePEM: inter,
		}); err != nil {
			return content.Entry{}, fmt.Errorf("refused before going online: %w", err)
		}
		cargs = []string{"verify-blob", in.Asset, "--bundle", in.Bundle}
		source, license = "github.com/aquasecurity/trivy", "Apache-2.0"
	default:
		return content.Entry{}, fmt.Errorf("-engine %q: want opengrep or trivy", in.Engine)
	}
	got, _, err := hashFile(in.Cosign, 1<<30)
	if err != nil {
		return content.Entry{}, fmt.Errorf("cosign: %w", err)
	}
	if !strings.EqualFold(got, in.CosignPin) {
		return content.Entry{}, fmt.Errorf("cosign %s has sha256 %s, not the pinned %s", in.Cosign, got, in.CosignPin)
	}
	cargs = append(cargs, "--certificate-identity", identity, "--certificate-oidc-issuer", issuer)
	cout, ok, err := cosign(ctx, in.Cosign, cargs)
	if err != nil {
		return content.Entry{}, fmt.Errorf("cosign did not run: %w", err)
	}
	if !ok || !bytes.Contains(cout, []byte("Verified OK")) {
		return content.Entry{}, fmt.Errorf("cosign verify-blob did not verify %s (online, against Rekor):\n%s", filepath.Base(in.Asset), strings.TrimSpace(string(cout)))
	}
	return content.Entry{
		Name: filepath.Base(in.Asset), Version: in.Version, OS: in.OS, Arch: in.Arch, SizeBytes: size, SHA256: digest,
		Source: source, License: license,
		Upstream: content.UpstreamCheck{
			Method: content.UpstreamCosignKeylessOnline, Identity: identity, Issuer: issuer,
			VerifiedAt: now().UTC().Format(time.RFC3339), VerifiedWhere: in.Where,
		},
	}, nil
}

// hashFile returns a regular file's sha256 and size, refusing one over limit.
func hashFile(path string, limit int64) (string, int64, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !fi.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > limit {
		return "", 0, fmt.Errorf("%s is over %d bytes", path, limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func readSmall(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return nil, fmt.Errorf("%s is not a small regular file", path)
	}
	return os.ReadFile(path)
}
