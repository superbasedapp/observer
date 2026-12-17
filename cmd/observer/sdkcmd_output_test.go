package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sdkcredsvc"
)

// TestSDKStatusShowsTheWorkspaceAndCaptureLevel pins review L-23: `observer
// sdk status` names the key's workspace and that workspace's capture level.
func TestSDKStatusShowsTheWorkspaceAndCaptureLevel(t *testing.T) {
	var out bytes.Buffer
	printSDKStatus(&out, sdkcredsvc.Discovery{
		Destination: "both", Source: "default_signed_in", SignedIn: true,
		Online: sdkcredsvc.DiscoveryOnline{CredentialPresent: true, KeyID: "ik_1", WorkspaceID: "default", CaptureLevel: sdkcredsvc.CaptureMetadataOnly},
	})
	if !strings.Contains(out.String(), "workspace:   default, capture level L0, metadata only") {
		t.Fatalf("status output:\n%s", out.String())
	}
	out.Reset()
	printSDKWorkspace(&out, "the key sends to workspace ", "", "")
	if got := out.String(); !strings.Contains(got, "(not reported), capture level not reported") {
		t.Fatalf("unknown workspace and level: %q", got)
	}
}

// TestSDKStatusNamesTheKeysApp (finding AE-2): `observer sdk status` names
// the app a sign-in key is bound to, and for an unbound one the command that
// binds it.
func TestSDKStatusNamesTheKeysApp(t *testing.T) {
	var out bytes.Buffer
	printSDKStatus(&out, sdkcredsvc.Discovery{
		SignedIn: true,
		Online:   sdkcredsvc.DiscoveryOnline{CredentialPresent: true, KeyID: "ik_1", KeyOrigin: sdkcredsvc.KeyOriginSignIn, BoundService: "checkout"},
	})
	if !strings.Contains(out.String(), "app:         checkout") {
		t.Fatalf("bound status output:\n%s", out.String())
	}
	out.Reset()
	printSDKStatus(&out, sdkcredsvc.Discovery{
		SignedIn: true,
		Online:   sdkcredsvc.DiscoveryOnline{CredentialPresent: true, KeyID: "ik_1", KeyOrigin: sdkcredsvc.KeyOriginSignIn},
	})
	if !strings.Contains(out.String(), "app:         none (bind it: observer sdk sign-in --app <service.name>)") {
		t.Fatalf("unbound status output:\n%s", out.String())
	}
}
