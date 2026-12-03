package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/availwork"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/oidcissuer/signerd"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// signer_build.go: which build each signer runs (release v1.48.0 fix 1,
// decision L-452). The signers run a binary extracted from the image by hand
// at a roll; a forgotten step left a 2026-11-16 document signer refusing the
// worker's availability bodies. Each signer answers {"op":"build"}
// (signerd build.go); `signer document build` and `signer oidc build` ask it
// and compare its build with this binary's, and the cloud kit runs them from
// the image being rolled (cloud-app.sh signer-check, platform-check, up).
//
// Output, one key=value per line, for the kit to read:
//
//	signer=document|oidc
//	signer_version=<version> | unreported (a signer before build reporting)
//	signer_sha256=<hex> (empty when unknown)
//	image_version=<this binary's version>
//	image_sha256=<hex of this binary>
//	match=yes|no
//
// A signer that cannot be reached is an error (exit 1), never "match=no".

// selfBuild is this binary's build; a digest that cannot be read is logged
// and left empty (an unknown digest matches nothing).
func selfBuild(log *slog.Logger) signerd.Build {
	b, err := signerd.SelfBuild(version)
	if err != nil {
		log.Warn("observer-cloud: cannot hash this binary; its build is reported without a digest", "err", err)
	}
	return b
}

// docSignerClient, availabilitySigner and signerBuildCheck are the host-API
// worker's (hostapiworker.go) but live here: that file imports a private
// org-server package and is not in the public tree, while this file and its
// test are.

// docSignerClient is what the worker asks the document signer
// (*signerd.DocumentClient).
type docSignerClient interface {
	PublicKeys(ctx context.Context) ([]signerd.PublishedKey, error)
	SignDocument(ctx context.Context, kind pc.DocumentKind, scope string, version int64, body []byte) (signerd.SignedDocument, error)
	SignRequest(ctx context.Context, method, target, nonce, bodyDigest string, timestamp int64) (pc.Envelope, error)
}

// availabilitySigner is the availability issuer's Signer: the document
// signer's sign_document for the availability envelope. A refusal becomes
// availwork's SignRefusedError with the signer's reason, which the issuer
// treats as final and stores on the request (v1.48.0 fix 1); any other
// failure becomes a SignFailedError carrying signerd.ClientErrorCode, the
// only part of it a request stores.
func availabilitySigner(sc docSignerClient) availwork.SignerFunc {
	return func(ctx context.Context, version int64, body []byte) ([]byte, string, error) {
		sd, err := sc.SignDocument(ctx, pc.KindAvailability, pc.AvailabilityScope, version, body)
		var r *signerd.RefusedError
		switch {
		case err == nil:
		case errors.As(err, &r):
			err = &availwork.SignRefusedError{Reason: r.Reason}
		default:
			err = &availwork.SignFailedError{Code: signerd.ClientErrorCode(err), Err: err}
		}
		return sd.Signature, sd.KeyID, err
	}
}

// signerBuildCheck is the availability issuer's SignerBuild (v1.48.0 fix 1,
// decision L-452): the document signer's build against this worker's. nil
// (no check) when this worker's build has no digest or the client cannot ask.
// A signer that predates build reporting is out of date by definition.
func signerBuildCheck(sc docSignerClient, self signerd.Build) func(context.Context) (availwork.BuildCheck, error) {
	asker, ok := sc.(buildAsker)
	if !ok || !self.Known() {
		return nil
	}
	return func(ctx context.Context) (availwork.BuildCheck, error) {
		b, err := asker.Build(ctx)
		switch {
		case errors.Is(err, signerd.ErrBuildUnreported):
			return availwork.BuildCheck{Signer: "unreported (it predates build reporting)", Worker: self.String()}, nil
		case err != nil:
			return availwork.BuildCheck{}, err
		}
		return availwork.BuildCheck{Signer: b.String(), Worker: self.String(), Current: b.Same(self)}, nil
	}
}

// buildAsker is a signer client's build request.
type buildAsker interface {
	Build(ctx context.Context) (signerd.Build, error)
}

// writeSignerBuild asks the signer and writes the comparison.
func writeSignerBuild(ctx context.Context, w io.Writer, kind string, signer buildAsker, self signerd.Build) error {
	got, err := signer.Build(ctx)
	sv := got.Version
	switch {
	case errors.Is(err, signerd.ErrBuildUnreported):
		sv = "unreported"
	case err != nil:
		return fmt.Errorf("signer %s build: %w", kind, err)
	}
	match := "no"
	if err == nil && got.Same(self) {
		match = "yes"
	}
	_, werr := fmt.Fprintf(w, "signer=%s\nsigner_version=%s\nsigner_sha256=%s\nimage_version=%s\nimage_sha256=%s\nmatch=%s\n",
		kind, oneLine(sv), got.SHA256, oneLine(self.Version), self.SHA256, match)
	return werr
}

// oneLine keeps a value on its line.
func oneLine(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }

// newSignerBuildCmd is `signer document build` (kind "document") or `signer
// oidc build` (kind "oidc"). It runs as the signer's one peer uid (the kit
// runs it in the image as cloud-worker's or cloud-api's uid).
func newSignerBuildCmd(kind, defaultSocket, envSocket string, client func(path string) buildAsker) *cobra.Command {
	var socket string
	cmd := &cobra.Command{
		Use:   "build",
		Short: "ask the running " + kind + " signer which build it runs and compare it with this binary",
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := strings.TrimSpace(socket)
			if path == "" {
				path = strings.TrimSpace(os.Getenv(envSocket))
			}
			if path == "" {
				path = defaultSocket
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()
			log := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			return writeSignerBuild(ctx, cmd.OutOrStdout(), kind, client(path), selfBuild(log))
		},
	}
	cmd.Flags().StringVar(&socket, "socket", "", "the signer's unix socket (env "+envSocket+"; default "+defaultSocket+")")
	return cmd
}

func newSignerDocumentBuildCmd() *cobra.Command {
	return newSignerBuildCmd("document", defaultDocSignerSocket, envDocSignerSocket,
		func(p string) buildAsker { return signerd.NewDocumentUnixClient(p) })
}

func newSignerOIDCBuildCmd() *cobra.Command {
	return newSignerBuildCmd("oidc", defaultOIDCSignerSocket, "SBCI_OIDC_SIGNER_SOCKET",
		func(p string) buildAsker { return signerd.NewUnixClient(p) })
}
