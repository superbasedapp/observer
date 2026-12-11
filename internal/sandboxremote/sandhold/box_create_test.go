package sandhold

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestBoxCreate5xxIsLost: a create the node answered with a server error
// (500, 502, 504, or a 503 that names no Retry-After) may have made the
// sandbox, so it is a lost create the driver keeps a record of and resolves
// by label, never a refusal that forgets the box (the E2B and Vercel rule,
// their TestCreate5xxIsLost).
func TestBoxCreate5xxIsLost(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"the node broke"}`)
			}))
			defer srv.Close()
			b, _ := NewBox(srv.URL, "k")
			_, err := b.Create(context.Background(), sandboxremote.BoxSpec{Tier: vocab.TierNone, TimeoutSeconds: 60})
			if !errors.Is(err, sandboxremote.ErrCreateUnknown) || errors.Is(err, sandboxremote.ErrRefused) {
				t.Fatalf("a %d create: %v, want a lost create", status, err)
			}
		})
	}
	// A client error stays a refusal: the node said no, so nothing was made.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"no such isolation"}`)
	}))
	defer srv.Close()
	b, _ := NewBox(srv.URL, "k")
	if _, err := b.Create(context.Background(), sandboxremote.BoxSpec{Tier: vocab.TierNone, TimeoutSeconds: 60}); err == nil || errors.Is(err, sandboxremote.ErrCreateUnknown) {
		t.Fatalf("a 400 create: %v, want a refusal", err)
	}
}

// TestBoxCreateGotLessUndeletableIsKept: a sandbox the node gave less than
// asked that could not be deleted still exists, so the refusal is also a
// lost create: the driver keeps the record (and its charge) and deletes the
// box by its label, instead of forgetting a running box.
func TestBoxCreateGotLessUndeletableIsKept(t *testing.T) {
	made := loadVector(t, "sandbox-create")
	deletes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(made.Status)
			_, _ = io.WriteString(w, fill(string(made.Response)))
		case http.MethodDelete:
			deletes++
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"the node broke"}`)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	b, _ := NewBox(srv.URL, "k")
	spec := sandboxremote.BoxSpec{Labels: map[string]string{sandboxremote.LabelKey: "run1"}, Tier: vocab.TierNone, TimeoutSeconds: 60}
	_, err := b.Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrRefused) || !errors.Is(err, sandboxremote.ErrCreateUnknown) || !strings.Contains(err.Error(), "could not be deleted") || deletes == 0 {
		t.Fatalf("got %v after %d deletes, want a refusal that is also a lost create", err, deletes)
	}
}

// TestBoxExtendSortsTheAnswer (lead review 2026-12-07, item 4): the
// keep-alive retries an extension that may pass and stops only on a
// definite answer, so Extend sorts the node's answer: 404 gone, another
// client error refused, a server error, a timeout or a rate limit neither.
func TestBoxExtendSortsTheAnswer(t *testing.T) {
	for _, tc := range []struct {
		status        int
		gone, refused bool
	}{
		{http.StatusNotFound, true, false},
		{http.StatusConflict, false, true},
		{http.StatusForbidden, false, true},
		{http.StatusRequestTimeout, false, false},
		{http.StatusTooManyRequests, false, false},
		{http.StatusInternalServerError, false, false},
		{http.StatusBadGateway, false, false},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"error":"no"}`)
			}))
			defer srv.Close()
			b, _ := NewBox(srv.URL, "k")
			_, err := b.Extend(context.Background(), contractID, 60)
			if err == nil || errors.Is(err, sandboxremote.ErrNotFound) != tc.gone || errors.Is(err, sandboxremote.ErrRefused) != tc.refused {
				t.Fatalf("a %d extend: %v, want gone=%v refused=%v", tc.status, err, tc.gone, tc.refused)
			}
		})
	}
}
