//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_setup.go is the box assessment's side of a row's saved profiles:
// the boxes that run the project's code (tests, the app scan), fetch a repository or
// run the model review are made from a saved profile (packages, the hosts the box may
// reach, for the review the model's key bound to the model's host), and a plan reads
// what profiles and keys the person's own sandbox account holds before it can say what
// those boxes would reach. A row that makes boxes this way registers a boxSetupRow
// here, from a file of its own outside the neutral files (the box assessment's code
// names no backend: TestBoxAssessmentCodeNamesNoBackend); a row that registers none
// reads as not offering saved profiles, and a plan that needs them refuses with a
// sentence that says so.
//
// What is read and written, and what is not:
//
//   - Facts reads names, hosts and bound states of profiles and secrets: never a
//     secret's value (a node does not send one) and never a project file. It is a read
//     of the person's own account, made only for a plan whose steps need a profile
//     box or that names a repository.
//   - OfferProfiles and OfferReviewProfile CREATE profiles on the person's account.
//     They are a person's action: the routes are under R-165 (an agent never takes
//     them), the review profile links a secret, and the run and fetch profiles reach
//     only package hosts and git hosts. Neither runs inside an assessment.

// boxNodeTimeout bounds one read or write of a row's profiles.
const boxNodeTimeout = 15 * time.Second

// boxSetup reads and offers one row's saved profiles over a connection the row opened.
type boxSetup interface {
	// Facts reads the run and fetch profiles, each review provider's key and review
	// profile.
	Facts(ctx context.Context) (dashapi.BoxSetup, error)
	// OfferProfiles creates the run and fetch profiles that do not exist yet; when
	// extraHosts is on it also adds the extra hosts a profile made before them lacks.
	OfferProfiles(ctx context.Context, extraHosts bool) ([]dashapi.BoxProfileResult, error)
	// OfferReviewProfile creates one provider's review profile when it does not
	// exist, and only when the provider's key is a secret bound to the provider's host.
	OfferReviewProfile(ctx context.Context, provider string) (dashapi.BoxProfileResult, error)
}

// boxSetupRow is what a row that makes boxes from saved profiles registers.
type boxSetupRow struct {
	// PlaceholderPrefix is what the row puts in a box's environment for a secret it
	// keeps bound to a host: the run checks the box holds one, and the report never
	// shows one.
	PlaceholderPrefix string
	// Open builds the setup over a connection; false when the connection's client is
	// not one this row's setup can use.
	Open func(conn boxConn) (boxSetup, bool)
}

// boxSetupRows are the registered rows by row id; each backend's own file registers
// itself, so a build without it has no entry.
var boxSetupRows = map[string]boxSetupRow{}

// readSetup reads the row's saved profiles for a plan. It makes no box and sends no
// file; a read that fails is carried as a sentence (the plan refuses with it), never
// as an empty setup that would read as "no profiles".
func (w *boxWire) readSetup(ctx context.Context, d boxRowDef) dashapi.BoxSetup {
	out := dashapi.BoxSetup{Offered: d.Setup.Open != nil, PlaceholderPrefix: d.Setup.PlaceholderPrefix}
	if !out.Offered || !d.Connected {
		return out
	}
	nctx, cancel := context.WithTimeout(ctx, boxNodeTimeout)
	defer cancel()
	setup, conn, err := w.openSetup(nctx, d)
	if err != nil {
		out.ReadErr = boxSetupWords(err, conn)
		return out
	}
	got, err := setup.Facts(nctx)
	if err != nil {
		out.ReadErr = boxSetupWords(err, conn)
		return out
	}
	got.Offered, got.PlaceholderPrefix = true, d.Setup.PlaceholderPrefix
	if got.ReviewErr != "" {
		// The setup's own words for a failed secret list: the credential comes out here.
		got.ReviewErr = boxSetupWords(errors.New(got.ReviewErr), conn)
	}
	return got
}

// openSetup opens the row's connection and its setup.
func (w *boxWire) openSetup(ctx context.Context, d boxRowDef) (boxSetup, boxConn, error) {
	if d.Setup.Open == nil {
		return nil, boxConn{}, errors.New("this sandbox does not make boxes from a saved profile")
	}
	conn, err := d.Open(ctx)
	if err != nil {
		return nil, boxConn{}, err
	}
	setup, ok := d.Setup.Open(conn)
	if !ok {
		return nil, conn, errors.New("this sandbox's client cannot read its saved profiles")
	}
	return setup, conn, nil
}

// boxSetupWords is one plain sentence for a failed read or write, with the row's
// credential (and anything shaped like one) removed.
func boxSetupWords(err error, conn boxConn) string {
	msg := secassess.CleanText(err.Error(), 240)
	if conn.Client != nil {
		msg = sandboxremote.Redact(msg, conn.Cred.Secrets())
	}
	return msg
}

// offerProfiles creates the run and fetch profiles that do not exist on the row the
// person named. It is a person's action (the route is under R-165).
func (w *boxWire) offerProfiles(ctx context.Context, rowID string) ([]dashapi.BoxProfileResult, error) {
	cfg := w.liveConfig()
	d, ok := w.rowByID(cfg, rowID)
	if !ok {
		return nil, fmt.Errorf("%q is not a sandbox this build offers", rowID)
	}
	nctx, cancel := context.WithTimeout(ctx, 2*boxNodeTimeout)
	defer cancel()
	setup, conn, err := w.openSetup(nctx, d)
	if err != nil {
		return nil, errors.New(boxSetupWords(err, conn))
	}
	res, err := setup.OfferProfiles(nctx, cfg.Security.Assessments.BoxExtraHosts)
	if err != nil {
		return nil, errors.New(boxSetupWords(err, conn))
	}
	return boxRedactResults(res, conn), nil
}

// offerReviewProfile creates one provider's review profile on the row the person
// named. It links a secret, so it is a person's action (the route is under R-165).
func (w *boxWire) offerReviewProfile(ctx context.Context, rowID, provider string) (dashapi.BoxProfileResult, error) {
	cfg := w.liveConfig()
	d, ok := w.rowByID(cfg, rowID)
	if !ok {
		return dashapi.BoxProfileResult{}, fmt.Errorf("%q is not a sandbox this build offers", rowID)
	}
	nctx, cancel := context.WithTimeout(ctx, 2*boxNodeTimeout)
	defer cancel()
	setup, conn, err := w.openSetup(nctx, d)
	if err != nil {
		return dashapi.BoxProfileResult{}, errors.New(boxSetupWords(err, conn))
	}
	res, err := setup.OfferReviewProfile(nctx, provider)
	if err != nil {
		return res, errors.New(boxSetupWords(err, conn))
	}
	return boxRedactResults([]dashapi.BoxProfileResult{res}, conn)[0], nil
}

// boxRedactResults removes the row's credential from the sentences of a result.
func boxRedactResults(res []dashapi.BoxProfileResult, conn boxConn) []dashapi.BoxProfileResult {
	if conn.Client == nil {
		return res
	}
	for i := range res {
		res[i].Problem = sandboxremote.Redact(res[i].Problem, conn.Cred.Secrets())
	}
	return res
}
