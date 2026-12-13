//go:build !sbo_omit_security && !sbo_omit_security_deps && !sbo_omit_security_scan_osv && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"io"

	"github.com/marmutapp/superbased-observer/internal/sandboxsetupnet"
)

// security_scan_osv_net.go is the guided osv-scanner install's download: sandbox
// setup's egress lane (sandbox.setup.net), the same client the nuclei download uses.
// A build without the sandbox module links security_scan_osv_nonet.go instead.

// osvFetch downloads the pinned asset (tests replace it with a fake).
var osvFetch osvFetchFunc = func(ctx context.Context, url string, limit int64, w io.Writer) (int64, string, error) {
	return sandboxsetupnet.New(sandboxsetupnet.Options{}).Download(ctx, url, limit, w)
}
