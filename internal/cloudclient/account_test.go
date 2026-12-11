package cloudclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

// TestAccountMethodPathTable pins every op of the closed account table to its
// route, and the refusals of a request the table does not allow.
func TestAccountMethodPathTable(t *testing.T) {
	cases := []struct {
		req          AccountRequest
		method, path string
	}{
		{AccountRequest{Op: AccountDevices}, "GET", "/v1/devices"},
		{AccountRequest{Op: AccountDeviceSignOut, ID: "d1"}, "DELETE", "/v1/devices/d1"},
		{AccountRequest{Op: AccountOrgCreate, Body: []byte(`{}`)}, "POST", "/v1/orgs"},
		{AccountRequest{Op: AccountOrgSlugCheck, Query: map[string]string{"slug": "a b"}}, "GET", "/v1/orgs/slug-availability?slug=a+b"},
		{AccountRequest{Op: AccountOrgShow, ID: "o1"}, "GET", "/v1/orgs/o1"},
		{AccountRequest{Op: AccountOrgRename, ID: "o1", Body: []byte(`{}`)}, "PATCH", "/v1/orgs/o1"},
		{AccountRequest{Op: AccountOrgBilling, ID: "o1"}, "GET", "/v1/orgs/o1/billing"},
		{AccountRequest{Op: AccountOrgDeletion, ID: "o1"}, "GET", "/v1/orgs/o1/deletion"},
		{AccountRequest{Op: AccountOrgDeletionOpen, ID: "o1", Body: []byte(`{}`)}, "POST", "/v1/orgs/o1/deletion"},
		{AccountRequest{Op: AccountOrgDeletionStop, ID: "o1"}, "DELETE", "/v1/orgs/o1/deletion"},
		{AccountRequest{Op: AccountOrgSigninPolicy, ID: "o1"}, "GET", "/v1/orgs/o1/signin-policy"},
		{AccountRequest{Op: AccountOrgSetSignin, ID: "o1", Body: []byte(`{}`)}, "PUT", "/v1/orgs/o1/signin-policy"},
		{AccountRequest{Op: AccountBilling}, "GET", "/v1/billing"},
		{AccountRequest{Op: AccountDeletionPrecheck}, "GET", "/v1/account/deletion-precheck"},
		{AccountRequest{Op: AccountExportCreate, Body: []byte(`{}`)}, "POST", "/v1/export"},
		{AccountRequest{Op: AccountExports}, "GET", "/v1/exports"},
		{AccountRequest{Op: AccountExportDownload, ID: "e1"}, "GET", "/v1/exports/e1"},
		{AccountRequest{Op: AccountMachines}, "GET", "/v1/connect/machines"},
	}
	if len(cases) != len(AccountOps()) {
		t.Fatalf("%d cases for %d ops", len(cases), len(AccountOps()))
	}
	for _, tc := range cases {
		m, p, err := AccountMethodPath(tc.req)
		if err != nil || m != tc.method || p != tc.path {
			t.Errorf("%s: %s %s %v, want %s %s", tc.req.Op, m, p, err, tc.method, tc.path)
		}
	}
	for name, req := range map[string]AccountRequest{
		"unknown op":       {Op: "nope"},
		"id on a flat op":  {Op: AccountDevices, ID: "x"},
		"missing id":       {Op: AccountOrgShow},
		"path in id":       {Op: AccountOrgShow, ID: "../billing"},
		"slash in id":      {Op: AccountOrgShow, ID: "a/b"},
		"foreign query":    {Op: AccountOrgShow, ID: "o", Query: map[string]string{"x": "1"}},
		"body on a read":   {Op: AccountBilling, Body: []byte(`{}`)},
		"query on a write": {Op: AccountOrgCreate, Query: map[string]string{"slug": "a"}},
	} {
		if _, _, err := AccountMethodPath(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestAccountSignsAndSends: an account call is device-authenticated with a
// proof over its body, and a refusal surfaces as an *APIError with the body.
func TestAccountSignsAndSends(t *testing.T) {
	var gotBody string
	c := orgsTestClient(t, "PATCH /v1/orgs/{id}", func(fs *fakeServer, w http.ResponseWriter, r *http.Request) {
		if bearerOf(r) != fs.apiToken {
			http.Error(w, "bad bearer", http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		verifyProof(t, r, fs.thumbprint, fs.apiToken, b)
		if r.PathValue("id") == "forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"forbidden","error":"only an owner"}`))
			return
		}
		_, _ = w.Write([]byte(`{"org_id":"o1"}`))
	})
	raw, err := c.Account(context.Background(), AccountRequest{Op: AccountOrgRename, ID: "o1", Body: []byte(`{"display_name":"N"}`)})
	if err != nil || string(raw) != `{"org_id":"o1"}` || gotBody != `{"display_name":"N"}` {
		t.Fatalf("rename: %s %v body %q", raw, err, gotBody)
	}
	_, err = c.Account(context.Background(), AccountRequest{Op: AccountOrgRename, ID: "forbidden", Body: []byte(`{}`)})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Body != `{"code":"forbidden","error":"only an owner"}` {
		t.Fatalf("refusal: %v", err)
	}
}

// TestAccountWriteIsNotRepeated: a transport failure on a write is reported
// as ErrOutcomeUnknown after ONE send; a read is retried.
func TestAccountWriteIsNotRepeated(t *testing.T) {
	var writes, reads atomic.Int32
	hangUp := func(w http.ResponseWriter) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("no hijacker")
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	c := orgsTestClient(t, "/v1/", func(_ *fakeServer, w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			writes.Add(1)
		} else {
			reads.Add(1)
		}
		hangUp(w)
	})
	_, err := c.Account(context.Background(), AccountRequest{Op: AccountOrgCreate, Body: []byte(`{"display_name":"T","slug":"t"}`)})
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("write error = %v, want ErrOutcomeUnknown", err)
	}
	if writes.Load() != 1 {
		t.Fatalf("write sent %d times, want 1", writes.Load())
	}
	if _, err := c.Account(context.Background(), AccountRequest{Op: AccountDevices}); err == nil || errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("read through a hang-up: %v, want a transport error", err)
	}
	if reads.Load() != 4 {
		t.Fatalf("read sent %d times, want 4 (1 + MaxRetries 3)", reads.Load())
	}
}
