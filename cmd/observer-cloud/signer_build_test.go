package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/availwork"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer/signerd"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

var (
	buildNew = signerd.Build{Version: "1.48.0", SHA256: strings.Repeat("3f", 32)}
	buildOld = signerd.Build{Version: "1.47.0", SHA256: strings.Repeat("f0", 32)}
)

// fakeDocSigner is a docSignerClient with a fixed key list. It lives here,
// not in hostapiworker_test.go, because that file is private-only and this
// one ships on the public tree.
type fakeDocSigner struct{ keys []signerd.PublishedKey }

func (f fakeDocSigner) PublicKeys(context.Context) ([]signerd.PublishedKey, error) {
	return f.keys, nil
}

func (fakeDocSigner) SignDocument(context.Context, pc.DocumentKind, string, int64, []byte) (signerd.SignedDocument, error) {
	return signerd.SignedDocument{}, errors.New("unused")
}

func (fakeDocSigner) SignRequest(context.Context, string, string, string, string, int64) (pc.Envelope, error) {
	return pc.Envelope{}, errors.New("unused")
}

// buildSigner is a docSignerClient that also answers the build op, and
// refuses every document with refuseWith (when set).
type buildSigner struct {
	fakeDocSigner
	build      signerd.Build
	buildErr   error
	refuseWith error
}

func (b buildSigner) Build(context.Context) (signerd.Build, error) { return b.build, b.buildErr }

func (b buildSigner) SignDocument(context.Context, pc.DocumentKind, string, int64, []byte) (signerd.SignedDocument, error) {
	return signerd.SignedDocument{}, b.refuseWith
}

// TestWriteSignerBuild pins the lines the cloud kit reads (cloud-app.sh
// signer-check): the signer's build, this binary's, and match.
func TestWriteSignerBuild(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		signer  buildSigner
		want    []string
		wantErr bool
	}{
		{"same build", buildSigner{build: buildNew}, []string{"signer=document", "signer_version=1.48.0", "signer_sha256=" + buildNew.SHA256, "image_sha256=" + buildNew.SHA256, "match=yes"}, false},
		{"another build", buildSigner{build: buildOld}, []string{"signer_version=1.47.0", "signer_sha256=" + buildOld.SHA256, "match=no"}, false},
		{"same version, another digest", buildSigner{build: signerd.Build{Version: "1.48.0", SHA256: buildOld.SHA256}}, []string{"match=no"}, false},
		{"a signer before build reporting", buildSigner{buildErr: signerd.ErrBuildUnreported}, []string{"signer_version=unreported", "signer_sha256=\n", "match=no"}, false},
		{"unreachable", buildSigner{buildErr: errors.New("dial unix: no such file")}, nil, true},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		err := writeSignerBuild(context.Background(), &out, "document", tc.signer, buildNew)
		if tc.wantErr {
			if err == nil || out.Len() != 0 {
				t.Errorf("%s: err=%v out=%q; want an error and no lines (never match=no)", tc.name, err, out.String())
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: output %q lacks %q", tc.name, out.String(), w)
			}
		}
	}
}

// TestSignerBuildCheck pins the worker's per-pass comparison (v1.48.0 fix 1).
func TestSignerBuildCheck(t *testing.T) {
	t.Parallel()
	if signerBuildCheck(buildSigner{build: buildNew}, signerd.Build{Version: "dev"}) != nil {
		t.Error("a worker without a digest compares builds")
	}
	if signerBuildCheck(fakeDocSigner{}, buildNew) != nil {
		t.Error("a client that cannot ask compares builds")
	}
	cases := []struct {
		name    string
		signer  buildSigner
		want    availwork.BuildCheck
		wantErr bool
	}{
		{"current", buildSigner{build: buildNew}, availwork.BuildCheck{Signer: "1.48.0 (3f3f3f3f3f3f)", Worker: "1.48.0 (3f3f3f3f3f3f)", Current: true}, false},
		{"out of date", buildSigner{build: buildOld}, availwork.BuildCheck{Signer: "1.47.0 (f0f0f0f0f0f0)", Worker: "1.48.0 (3f3f3f3f3f3f)"}, false},
		{"predates build reporting", buildSigner{buildErr: signerd.ErrBuildUnreported}, availwork.BuildCheck{Signer: "unreported (it predates build reporting)", Worker: "1.48.0 (3f3f3f3f3f3f)"}, false},
		{"unreachable", buildSigner{buildErr: errors.New("dial")}, availwork.BuildCheck{}, true},
	}
	for _, tc := range cases {
		got, err := signerBuildCheck(tc.signer, buildNew)(context.Background())
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v (error %v)", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestAvailabilitySignerAdapterKeepsTheRefusalReason: the worker's signer
// adapter turns the signer's RefusedError into availwork's, reason intact,
// so the issuer fails the request at once and stores the reason; other
// errors pass through unchanged (version_not_newer keeps its meaning).
func TestAvailabilitySignerAdapterKeepsTheRefusalReason(t *testing.T) {
	t.Parallel()
	refusal := &signerd.RefusedError{Reason: "availability body: unknown field assistant"}
	_, _, err := availabilitySigner(buildSigner{refuseWith: fmt.Errorf("signerd.DocumentClient: %w", refusal)})(context.Background(), 7, []byte(`{}`))
	var r *availwork.SignRefusedError
	if !errors.As(err, &r) || r.Reason != refusal.Reason {
		t.Fatalf("refusal = %v, want availwork.SignRefusedError with the reason", err)
	}
	// Any other failure carries signerd.ClientErrorCode as its code and
	// still unwraps to itself (the issuer bumps the version on
	// version_not_newer).
	var f *availwork.SignFailedError
	_, _, err = availabilitySigner(buildSigner{refuseWith: pc.ErrVersionNotNewer})(context.Background(), 7, []byte(`{}`))
	if !errors.Is(err, pc.ErrVersionNotNewer) || errors.As(err, &r) || !errors.As(err, &f) || f.Code != signerd.ErrVersionNotNewerCode {
		t.Fatalf("version_not_newer = %v, want a SignFailedError coded version_not_newer that unwraps to it", err)
	}
	_, _, err = availabilitySigner(buildSigner{refuseWith: errors.New("dial unix /run/x: no such file")})(context.Background(), 7, []byte(`{}`))
	if !errors.As(err, &f) || f.Code != signerd.NoAnswerCode {
		t.Fatalf("an unreachable signer = %v, want a SignFailedError coded %s", err, signerd.NoAnswerCode)
	}
	_, _, err = availabilitySigner(buildSigner{})(context.Background(), 7, []byte(`{}`))
	if err != nil {
		t.Fatalf("a signature = %v, want no error", err)
	}
}
