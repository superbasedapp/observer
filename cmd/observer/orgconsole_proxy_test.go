package main

import (
	"errors"
	"net/http"
	"testing"
)

// TestOrgConsoleClientTakesNoEnvironmentProxy pins fork-merge review round
// 2, R2-2: the org-console client's transport has no proxy function, so a
// line that sets HTTPS_PROXY (with a CA of its own in SSL_CERT_FILE) cannot
// route the member's stored session or token through a proxy it chose, and
// it follows no redirect.
func TestOrgConsoleClientTakesNoEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.2:9")
	t.Setenv("HTTP_PROXY", "http://127.0.0.2:9")
	c := orgConsoleHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("org-console transport has a proxy function; it must take none from the environment")
	}
	if c.CheckRedirect == nil || !errors.Is(c.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatalf("org-console client must not follow redirects")
	}
}
