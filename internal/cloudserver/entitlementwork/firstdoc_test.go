package entitlementwork_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/entitlementwork"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/hostapi"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/hostapi/hostclient"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/entitlements"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// firstdoc_test.go pins NEWORG: a new org's create does not wait for the
// issuer's once-a-minute pass. When the create finds no stored document, the
// resolver has the issuer issue the org's first one (the issuer's own path:
// plan source, signer, key check, store seam) and the create goes out in the
// same dispatcher attempt.

func personal(org, status string) store.OrgEntitlementView {
	return store.OrgEntitlementView{OrgID: org, Kind: store.OrgPersonal, Status: status}
}

// wantRefusal checks err is a typed refusal with reason, marked RetrySoon
// exactly when soon.
func wantRefusal(t *testing.T, err error, reason string, soon bool) {
	t.Helper()
	var re *hostclient.ResolveError
	if !errors.As(err, &re) || re.Reason != reason || re.RetrySoon != soon {
		t.Fatalf("err = %v (%+v), want reason %s with RetrySoon %v", err, re, reason, soon)
	}
}

// TestCreateResolverIssuesTheFirstDocument: with no stored document the
// resolver issues it once, through the issuer, and returns it; the periodic
// pass then finds it current, and a second resolve signs nothing.
func TestCreateResolverIssuesTheFirstDocument(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := testNow
	st := newStore(personal(orgA, "provisioning"))
	sg := newMemSigner(entKey)
	iss := newIssuer(t, st, sg, keySet(entKey), nil, &now)
	r := entitlementwork.CreateResolver{
		Docs: st, Owners: fixedOwner{entitlementwork.Owner{Sub: "user_1", Email: "o@example.test"}}, Issue: iss,
	}
	x, err := r.ResolveCreate(ctx, orgA)
	if err != nil || x.Entitlements.Version != now.Unix() || x.OwnerSub != "user_1" {
		t.Fatalf("extras = %+v, %v", x, err)
	}
	if _, err := entitlements.Verify(x.Entitlements, entitlements.Binding{Org: orgA, Kind: entitlements.KindPersonal}, keySet(entKey), 0); err != nil {
		t.Fatalf("the on-demand document does not verify as a host verifies it: %v", err)
	}
	if sg.calls != 1 || len(st.docs[orgA]) != 1 || len(st.intents) != 1 || st.intents[0].Verb != store.OutboxSetEntitlements {
		t.Fatalf("signer calls %d, stored %d, intents %+v; want one of each", sg.calls, len(st.docs[orgA]), st.intents)
	}
	// Idempotent with the periodic pass and with a later attempt.
	if stats, err := iss.IssueOnce(ctx); err != nil || stats.Issued != 0 || stats.Current != 1 {
		t.Fatalf("issuer pass after the on-demand document = %+v, %v", stats, err)
	}
	if x2, err := r.ResolveCreate(ctx, orgA); err != nil || x2.Entitlements.Version != x.Entitlements.Version || sg.calls != 1 {
		t.Fatalf("second resolve = %+v, %v (signer calls %d)", x2, err, sg.calls)
	}
}

// failingIssuer is a FirstIssuer that always fails.
type failingIssuer struct{ err error }

func (f failingIssuer) EnsureOrg(context.Context, string) (entitlementwork.Outcome, error) {
	return "", f.err
}

// TestCreateResolverFirstDocumentRefusals: each way the first document can be
// missing is a typed refusal; only "not issued yet" is retried soon.
func TestCreateResolverFirstDocumentRefusals(t *testing.T) {
	t.Parallel()
	signerDown := errors.New("signer socket refused")
	cases := []struct {
		name   string
		org    *store.OrgEntitlementView
		issue  func(st *memStore, sg *memSigner, now *time.Time) entitlementwork.FirstIssuer
		reason string
		soon   bool
		calls  int
	}{
		{
			name: "no on-demand issuer: waits for the pass, soon", org: ptr(personal(orgA, "provisioning")),
			reason: entitlementwork.ReasonEntitlementsNotIssued, soon: true,
		},
		{
			name: "the signer is down: backs off", org: ptr(personal(orgA, "provisioning")),
			issue: func(st *memStore, sg *memSigner, now *time.Time) entitlementwork.FirstIssuer {
				sg.err = signerDown
				return newIssuer(t, st, sg, keySet(entKey), nil, now)
			},
			reason: entitlementwork.ReasonEntitlementsIssueFailed, calls: 1,
		},
		{
			name: "the issuer fails outright: backs off", org: ptr(personal(orgA, "provisioning")),
			issue: func(*memStore, *memSigner, *time.Time) entitlementwork.FirstIssuer {
				return failingIssuer{err: signerDown}
			},
			reason: entitlementwork.ReasonEntitlementsIssueFailed,
		},
		{
			name: "an org on its way out is skipped: nothing signed, backs off", org: ptr(personal(orgA, "pending_deletion")),
			issue: func(st *memStore, sg *memSigner, now *time.Time) entitlementwork.FirstIssuer {
				return newIssuer(t, st, sg, keySet(entKey), nil, now)
			},
			reason: entitlementwork.ReasonEntitlementsNotIssuable,
		},
		{
			name: "an org that is gone is skipped: nothing signed, backs off",
			issue: func(st *memStore, sg *memSigner, now *time.Time) entitlementwork.FirstIssuer {
				return newIssuer(t, st, sg, keySet(entKey), nil, now)
			},
			reason: entitlementwork.ReasonEntitlementsNotIssuable,
		},
		{
			name: "an org of a kind the issuer does not know is skipped: backs off",
			org:  &store.OrgEntitlementView{OrgID: orgA, Kind: "household", Status: "provisioning"},
			issue: func(st *memStore, sg *memSigner, now *time.Time) entitlementwork.FirstIssuer {
				return newIssuer(t, st, sg, keySet(entKey), nil, now)
			},
			reason: entitlementwork.ReasonEntitlementsNotIssuable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := testNow
			st := newStore()
			if tc.org != nil {
				st = newStore(*tc.org)
			}
			sg := newMemSigner(entKey)
			r := entitlementwork.CreateResolver{Docs: st, Owners: fixedOwner{entitlementwork.Owner{Sub: "user_1", Email: "o@example.test"}}}
			if tc.issue != nil {
				r.Issue = tc.issue(st, sg, &now)
			}
			_, err := r.ResolveCreate(context.Background(), orgA)
			wantRefusal(t, err, tc.reason, tc.soon)
			if tc.reason == entitlementwork.ReasonEntitlementsIssueFailed && !errors.Is(err, signerDown) {
				t.Fatalf("err = %v, want the issuer's cause kept", err)
			}
			if sg.calls != tc.calls || len(st.docs[orgA]) != 0 {
				t.Fatalf("signer calls %d (want %d), stored %d", sg.calls, tc.calls, len(st.docs[orgA]))
			}
		})
	}
}

// TestRefusalsRetrySoonOnlyWhenNotIssued: one case per typed refusal; only
// a missing first document with no on-demand issuer (the issuer's pass is
// about to store it) is expected to clear within seconds.
func TestRefusalsRetrySoonOnlyWhenNotIssued(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := testNow
	withDoc := newStore(team(orgA, "provisioning"))
	if _, err := newIssuer(t, withDoc, newMemSigner(entKey), keySet(entKey), nil, &now).IssueOnce(ctx); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		reason string
		r      entitlementwork.CreateResolver
		soon   bool
	}{
		{entitlementwork.ReasonEntitlementsNotIssued, entitlementwork.CreateResolver{Docs: newStore(), Owners: entitlementwork.NoOwnerSource{}}, true},
		{entitlementwork.ReasonEntitlementsIssueFailed, entitlementwork.CreateResolver{Docs: newStore(), Owners: entitlementwork.NoOwnerSource{}, Issue: failingIssuer{err: errors.New("x")}}, false},
		{entitlementwork.ReasonEntitlementsNotIssuable, entitlementwork.CreateResolver{Docs: newStore(), Owners: entitlementwork.NoOwnerSource{}, Issue: skippingIssuer{}}, false},
		{entitlementwork.ReasonOwnerIdentityUnavailable, entitlementwork.CreateResolver{Docs: withDoc, Owners: entitlementwork.NoOwnerSource{}}, false},
		{entitlementwork.ReasonOwnerEmailHintUnavailable, entitlementwork.CreateResolver{Docs: withDoc, Owners: entitlementwork.StoreOwners{Store: noEmailOwners{}}}, false},
		{entitlementwork.ReasonOrgUnavailable, entitlementwork.CreateResolver{Docs: withDoc, Owners: entitlementwork.NoOwnerSource{}, Facts: noFacts{}}, false},
	}
	for _, tc := range cases {
		_, err := tc.r.ResolveCreate(ctx, orgA)
		wantRefusal(t, err, tc.reason, tc.soon)
	}
}

// skippingIssuer is a FirstIssuer that issues nothing (the org is not
// issuable).
type skippingIssuer struct{}

func (skippingIssuer) EnsureOrg(context.Context, string) (entitlementwork.Outcome, error) {
	return entitlementwork.OutcomeSkipped, nil
}

// deadlineIssuer records the deadline of the context its EnsureOrg is
// given, and issues nothing.
type deadlineIssuer struct {
	deadline *time.Time
}

func (d deadlineIssuer) EnsureOrg(ctx context.Context, _ string) (entitlementwork.Outcome, error) {
	if dl, ok := ctx.Deadline(); ok {
		*d.deadline = dl
	}
	return entitlementwork.OutcomeSkipped, nil
}

// TestFirstDocumentHasItsOwnDeadline: the on-demand first document runs
// under FirstIssueTimeout even when the dispatcher's own context has no
// deadline, so a slow signer cannot hold the outbox row's lease (N3).
func TestFirstDocumentHasItsOwnDeadline(t *testing.T) {
	t.Parallel()
	var got time.Time
	r := entitlementwork.CreateResolver{Docs: newStore(), Owners: entitlementwork.NoOwnerSource{}, Issue: deadlineIssuer{deadline: &got}}
	start := time.Now()
	_, err := r.ResolveCreate(context.Background(), orgA)
	wantRefusal(t, err, entitlementwork.ReasonEntitlementsNotIssuable, false)
	if got.IsZero() || got.Before(start) || got.After(time.Now().Add(entitlementwork.FirstIssueTimeout)) {
		t.Fatalf("deadline = %v, want within %v of %v", got, entitlementwork.FirstIssueTimeout, start)
	}
}

// blockingSigner is memSigner behind a gate: each call first says it has
// entered (entries counts them), then waits until release is closed.
type blockingSigner struct {
	*memSigner
	mu      sync.Mutex
	entries int
	entered chan struct{}
	release chan struct{}
}

func newBlockingSigner() *blockingSigner {
	return &blockingSigner{memSigner: newMemSigner(entKey), entered: make(chan struct{}, 8), release: make(chan struct{})}
}

func (b *blockingSigner) SignEntitlements(ctx context.Context, org string, v int64, body []byte) ([]byte, string, error) {
	b.mu.Lock()
	b.entries++
	b.mu.Unlock()
	b.entered <- struct{}{}
	<-b.release
	return b.memSigner.SignEntitlements(ctx, org, v, body)
}

func (b *blockingSigner) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.entries
}

// TestFirstDocumentIsSignedOnceUnderARace: the periodic pass and a create
// reach a new org at the same moment (S4). While the pass is signing the
// org's first document, the create waits for the issuer's lock instead of
// signing a second one; it then reads the pass's document back and goes out
// with it. One signer call, one stored document, one set_entitlements
// intent. Without the lock the create signs too and this fails.
func TestFirstDocumentIsSignedOnceUnderARace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := testNow
	st := newStore(personal(orgA, "provisioning"))
	sg := newBlockingSigner()
	var once sync.Once
	release := func() { once.Do(func() { close(sg.release) }) }
	defer release()
	iss := newIssuer(t, st, sg, keySet(entKey), nil, &now)
	waiting := make(chan struct{}, 8)
	entitlementwork.SetWaitHook(iss, func() { waiting <- struct{}{} })
	r := entitlementwork.CreateResolver{
		Docs: st, Owners: fixedOwner{entitlementwork.Owner{Sub: "user_1", Email: "o@example.test"}}, Issue: iss,
	}

	passDone := make(chan error, 1)
	go func() {
		_, err := iss.IssueOnce(ctx)
		passDone <- err
	}()
	<-sg.entered // the pass holds the lock and is signing the first document
	type resolved struct {
		x   hostapi.CreateExtras
		err error
	}
	done := make(chan resolved, 1)
	go func() {
		x, err := r.ResolveCreate(ctx, orgA)
		done <- resolved{x, err}
	}()
	select {
	case <-waiting:
	case <-sg.entered:
		t.Fatal("the create signed a second first document while the pass was signing one")
	case <-time.After(10 * time.Second):
		t.Fatal("the create neither waited for the lock nor signed")
	}
	release()
	if err := <-passDone; err != nil {
		t.Fatalf("pass: %v", err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("create: %v", got.err)
	}
	st.mu.Lock()
	docs, intents := st.docs[orgA], st.intents
	st.mu.Unlock()
	if sg.count() != 1 || len(docs) != 1 || len(intents) != 1 || intents[0].Verb != store.OutboxSetEntitlements {
		t.Fatalf("signer calls %d, stored %d, intents %+v; want one of each", sg.count(), len(docs), intents)
	}
	if got.x.Entitlements.Version != docs[0].Version {
		t.Fatalf("the create carries version %d, want the pass's %d", got.x.Entitlements.Version, docs[0].Version)
	}
}

// TestEnsureStopsWaitingWhenItsContextEnds: a call waiting for the issuer's
// lock gives up when its context ends, and signs nothing (N3).
func TestEnsureStopsWaitingWhenItsContextEnds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := testNow
	st := newStore(personal(orgA, "provisioning"))
	sg := newBlockingSigner()
	var once sync.Once
	release := func() { once.Do(func() { close(sg.release) }) }
	defer release()
	iss := newIssuer(t, st, sg, keySet(entKey), nil, &now)
	waiting := make(chan struct{}, 8)
	entitlementwork.SetWaitHook(iss, func() { waiting <- struct{}{} })

	passDone := make(chan error, 1)
	go func() {
		_, err := iss.IssueOnce(ctx)
		passDone <- err
	}()
	<-sg.entered
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := iss.EnsureOrg(cctx, orgA)
		done <- err
	}()
	select {
	case <-waiting:
	case <-sg.entered:
		t.Fatal("the second call signed while the pass was signing")
	case <-time.After(10 * time.Second):
		t.Fatal("the second call neither waited for the lock nor signed")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled wait = %v, want context.Canceled", err)
	}
	release()
	if err := <-passDone; err != nil {
		t.Fatalf("pass: %v", err)
	}
	if sg.count() != 1 {
		t.Fatalf("signer calls %d, want the pass's one", sg.count())
	}
}

type noEmailOwners struct{}

func (noEmailOwners) OrgCreateOwnerSub(context.Context, string) (string, error) {
	return "user_1", nil
}

func (noEmailOwners) OrgCreateOwnerEmailHint(context.Context, string) (string, error) {
	return "", store.ErrNotFound
}

type noFacts struct{}

func (noFacts) OrgCreateFacts(context.Context, string) (store.OrgCreateFacts, error) {
	return store.OrgCreateFacts{}, store.ErrNotFound
}

// oneOrgOutbox is the dispatcher's outbox seam for one org's rows: per-row
// due time and attempts, nothing else (the SQL claim rule is the store's own
// test).
type oneOrgOutbox struct {
	mu     sync.Mutex
	rows   []*store.ClaimedOrgIntent
	due    map[string]time.Time
	state  map[string]string
	class  map[string]string
	hostID string
}

func newOutbox(intents ...hostapi.Intent) *oneOrgOutbox {
	o := &oneOrgOutbox{due: map[string]time.Time{}, state: map[string]string{}, class: map[string]string{}}
	for _, in := range intents {
		o.rows = append(o.rows, &store.ClaimedOrgIntent{
			OutboxID: in.IdempotencyKey, OrgID: in.OrgID, Verb: store.OrgOutboxVerb(in.Verb),
			IdempotencyKey: in.IdempotencyKey, LifecycleGen: in.LifecycleGen, Payload: in.Payload,
		})
		o.state[in.IdempotencyKey] = "pending"
	}
	return o
}

func (o *oneOrgOutbox) ClaimOrgOutbox(_ context.Context, c store.OrgOutboxClaim) ([]store.ClaimedOrgIntent, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []store.ClaimedOrgIntent
	for _, r := range o.rows {
		if o.state[r.OutboxID] != "pending" || o.due[r.OutboxID].After(c.Now) {
			continue
		}
		r.Attempts++
		r.LeaseToken, r.HostID = "lease", o.hostID
		o.state[r.OutboxID] = "sent"
		out = append(out, *r)
	}
	return out, nil
}

func (o *oneOrgOutbox) AssignOrgHost(_ context.Context, _ string, hostID string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hostID == "" {
		o.hostID = hostID
	}
	return o.hostID, nil
}

func (o *oneOrgOutbox) RecordOrgOutboxOutcome(_ context.Context, out store.OrgOutboxOutcome) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.class[out.OutboxID] = out.ErrorClass
	switch out.Result {
	case store.OutboxResultAcked:
		o.state[out.OutboxID] = "acked"
	case store.OutboxResultRetry:
		o.state[out.OutboxID], o.due[out.OutboxID] = "pending", out.NextAttemptAt
	default:
		o.state[out.OutboxID] = "failed"
	}
	return nil
}

// createHost is a Transport standing in for a verifying tenant host: it
// keeps each create request and answers it ready.
type createHost struct {
	mu   sync.Mutex
	sent []pc.CreateTenantRequest
}

func (h *createHost) Send(_ context.Context, _ hostclient.Host, r hostapi.Request) hostapi.Answer {
	var req pc.CreateTenantRequest
	if r.Path != pc.PathTenants || json.Unmarshal(r.Body, &req) != nil {
		return hostapi.Answer{Kind: hostapi.AnswerTransport, Reason: "unexpected"}
	}
	h.mu.Lock()
	h.sent = append(h.sent, req)
	h.mu.Unlock()
	body, _ := json.Marshal(pc.CreateTenantResponse{TenantID: req.TenantID, Outcome: pc.CreateReady, State: pc.StateActive, LifecycleGen: 1})
	return hostapi.Answer{Kind: hostapi.AnswerVerified, Body: body}
}

// TestNewOrgCreateGoesOutInOneDispatchPass is NEWORG end to end on a fake
// clock: a personal org signed up a moment ago, with no document yet, has its
// first document issued and its create sent and acked in the dispatcher's
// first pass, so its dashboard exists within one poll interval of sign-up
// rather than after the issuer's next pass. Without the on-demand issuer the
// same pass refuses it and asks again after hostapi.SoonRetryDelay.
func TestNewOrgCreateGoesOutInOneDispatchPass(t *testing.T) {
	t.Parallel()
	for _, onDemand := range []bool{true, false} {
		ctx := context.Background()
		now := testNow
		st := newStore(personal(orgA, "provisioning"))
		sg := newMemSigner(entKey)
		iss := newIssuer(t, st, sg, keySet(entKey), nil, &now)
		create, err := hostapi.CreateTenantIntent(orgA, "Personal")
		if err != nil {
			t.Fatal(err)
		}
		outbox, host := newOutbox(create), &createHost{}
		dir, err := hostclient.NewStaticDirectory([]hostclient.Host{{
			ID: "host-1", BaseURL: "https://10.0.0.1:8443",
			ResponseKeys: map[string]ed25519.PublicKey{"host-r1": edKey("host-response").Public().(ed25519.PublicKey)},
		}}, "host-1")
		if err != nil {
			t.Fatal(err)
		}
		r := entitlementwork.CreateResolver{Docs: st, Owners: fixedOwner{entitlementwork.Owner{Sub: "user_1", Email: "o@example.test"}}}
		if onDemand {
			r.Issue = iss
		}
		disp, err := hostclient.NewDispatcher(hostclient.DispatcherConfig{
			Store: outbox, Transport: host, Hosts: dir, Resolver: r,
			Now: func() time.Time { return now }, Jitter: func() float64 { return 0 },
		})
		if err != nil {
			t.Fatal(err)
		}
		stats, err := disp.DispatchOnce(ctx)
		if err != nil {
			t.Fatalf("on demand %v: DispatchOnce: %v", onDemand, err)
		}
		if !onDemand {
			if stats.Retried != 1 || len(host.sent) != 0 || outbox.class[orgA] != "not_sent:resolve:"+entitlementwork.ReasonEntitlementsNotIssued ||
				!outbox.due[orgA].Equal(now.Add(hostapi.SoonRetryDelay)) {
				t.Fatalf("without the on-demand issuer: stats %+v, sent %d, class %q, due in %s",
					stats, len(host.sent), outbox.class[orgA], outbox.due[orgA].Sub(now))
			}
			continue
		}
		if stats.Acked != 1 || outbox.state[orgA] != "acked" || len(host.sent) != 1 || sg.calls != 1 {
			t.Fatalf("one pass: stats %+v, row %q, creates sent %d, signer calls %d", stats, outbox.state[orgA], len(host.sent), sg.calls)
		}
		got := host.sent[0]
		if got.OwnerSub != "user_1" || got.Entitlements.Version != now.Unix() {
			t.Fatalf("create request = %+v", got)
		}
		if _, err := entitlements.Verify(got.Entitlements, entitlements.Binding{Org: orgA, Kind: entitlements.KindPersonal}, keySet(entKey), 0); err != nil {
			t.Fatalf("the create's document does not verify: %v", err)
		}
		// The issuer's next pass finds the document already current.
		if s, err := iss.IssueOnce(ctx); err != nil || s.Issued != 0 || s.Current != 1 {
			t.Fatalf("issuer pass after the create = %+v, %v", s, err)
		}
	}
}
