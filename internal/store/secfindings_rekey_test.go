//go:build !sbo_omit_security

package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
)

// rekeySeed is one finding stored before the move: an engine's sighting of
// Jinja2 2.10's CVE-2024-56326 under the name it spelled, under the key an
// older Observer gave it (legacy) or the folded one, optionally triaged.
type rekeySeed struct {
	driver, version, name string
	line                  int
	legacy                bool
	triage                secfinding.Status
}

func rekeyFinding(s rekeySeed) secfinding.Finding {
	fs, _ := depscan.Findings(depscan.FindingInput{
		Packages: []depscan.Package{{Ecosystem: "PyPI", Name: s.name, Version: "2.10", Path: "requirements.txt", Line: s.line}},
		Groups: []depscan.Group{{
			Index: 0, IDs: []string{"CVE-2024-56326", "GHSA-q2x7-8rv6-6q7h"}, Primary: "GHSA-q2x7-8rv6-6q7h",
			Severity: policy.FindingSeverityMedium,
		}},
		RootHash: "root-1", Scope: policy.FindingScopeManual, DriverID: s.driver,
		Engine: secscan.EngineIdentity{Version: s.version, Digest: "digest-" + s.driver},
	})
	f := fs[0]
	if s.legacy {
		f.LocalKey = secfinding.LocalKey(f.Project.RootHash, f.Rule.ID, secfinding.LegacyDependencyIdentity("PyPI", s.name, "2.10", f.Rule.ID))
		f.EvidenceHash = secfinding.EvidenceHash(f.EvidenceRedacted)
	}
	return f
}

// TestRekeyDependencyFindings: stored dependency findings move to the
// folded package key once, and two that now key the same advisory fold
// into one, keeping the older one's id, its line, a person's triage with
// its exception, both histories and both engines; the other is closed,
// never deleted. A later sighting under either spelling lands on the
// survivor.
func TestRekeyDependencyFindings(t *testing.T) {
	t.Parallel()
	const (
		scalibr = "scalibr"
		osv     = "osv"
	)
	cases := []struct {
		name                  string
		seeds                 []rekeySeed
		moved, folded         int
		survivor              int // index into seeds
		status                secfinding.Status
		line                  int
		engines               []string
		exceptionMovesToFront bool
	}{
		{
			name:  "one row moves to the folded key",
			seeds: []rekeySeed{{driver: scalibr, version: "0.5.3", name: "Jinja2", line: 3, legacy: true}},
			moved: 1, survivor: 0, status: policy.FindingStatusOpen, line: 3, engines: []string{"scalibr 0.5.3"},
		},
		{
			name: "a pair folds into the older row, which keeps its line",
			seeds: []rekeySeed{
				{driver: scalibr, version: "0.5.3", name: "Jinja2", line: 3, legacy: true},
				{driver: osv, version: "2.6.0", name: "jinja2"},
			},
			folded: 1, survivor: 0, status: policy.FindingStatusOpen, line: 3, engines: []string{"scalibr 0.5.3", "osv 2.6.0"},
		},
		{
			name: "a person's triage on either row is kept, with its exception",
			seeds: []rekeySeed{
				{driver: scalibr, version: "0.5.3", name: "Jinja2", line: 3, legacy: true},
				{driver: osv, version: "2.6.0", name: "jinja2", triage: policy.FindingStatusFalsePositive},
			},
			folded: 1, survivor: 0, status: policy.FindingStatusFalsePositive, line: 3, engines: []string{"scalibr 0.5.3", "osv 2.6.0"},
			exceptionMovesToFront: true,
		},
		{
			name: "the older row survives even when it is the folded spelling, and takes the known line",
			seeds: []rekeySeed{
				{driver: osv, version: "2.6.0", name: "jinja2"},
				{driver: scalibr, version: "0.5.3", name: "Jinja2", line: 3, legacy: true},
			},
			folded: 1, survivor: 0, status: policy.FindingStatusOpen, line: 3, engines: []string{"osv 2.6.0", "scalibr 0.5.3"},
		},
		{
			name:     "a name already in folded form moves nothing",
			seeds:    []rekeySeed{{driver: osv, version: "2.6.0", name: "jinja2", line: 3}},
			survivor: 0, status: policy.FindingStatusOpen, line: 3, engines: []string{"osv 2.6.0"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s, db := newTestStore(t)
			ctx := context.Background()
			t0 := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
			ids := make([]string, len(c.seeds))
			for i, seed := range c.seeds {
				id, _, err := s.UpsertSecFinding(ctx, rekeyFinding(seed), t0.Add(time.Duration(i)*time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				ids[i] = id
				if seed.triage != "" {
					if _, err := s.GrantSecException(ctx, SecException{
						FindingID: id, Reason: string(seed.triage), Expiry: "30d",
						GrantedBy: "cli", GrantedAt: t0.Add(time.Duration(i) * time.Hour),
					}, seed.triage); err != nil {
						t.Fatal(err)
					}
				}
			}
			rekey := func(root, rule, evidence string) (SecRekey, bool) {
				rk, ok := depscan.RekeyOf(root, rule, evidence)
				return SecRekey(rk), ok
			}
			now := t0.Add(24 * time.Hour)
			res, err := s.RekeyDependencyFindings(ctx, rekey, now)
			if err != nil {
				t.Fatal(err)
			}
			if res.Moved != c.moved || res.Folded != c.folded || res.Skipped != 0 || res.Done {
				t.Fatalf("result %+v, want moved %d folded %d", res, c.moved, c.folded)
			}
			if again, _ := s.RekeyDependencyFindings(ctx, rekey, now); !again.Done {
				t.Fatalf("second pass %+v, want done", again)
			}
			want := rekeyFinding(rekeySeed{driver: scalibr, version: "0.5.3", name: "Jinja2", line: 3})
			sid := ids[c.survivor]
			got, ok, err := s.SecFindingByID(ctx, sid)
			if err != nil || !ok {
				t.Fatalf("survivor %s: %v %v", sid, ok, err)
			}
			if got.LocalKey != want.LocalKey || got.Status != c.status || got.Location.StartLine != c.line {
				t.Fatalf("survivor key %v status %s line %d, want folded key, %s, line %d",
					got.LocalKey == want.LocalKey, got.Status, got.Location.StartLine, c.status, c.line)
			}
			var hash string
			if err := db.QueryRowContext(ctx, `SELECT evidence_hash FROM sec_findings WHERE id = ?`, sid).Scan(&hash); err != nil || hash != want.EvidenceHash {
				t.Fatalf("survivor evidence hash is not over the folded name (%v)", err)
			}
			engines, err := s.SecFindingEngines(ctx, sid)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range engines {
				names = append(names, e.Driver+" "+e.Version)
			}
			if strings.Join(names, ",") != strings.Join(c.engines, ",") {
				t.Fatalf("engines %v, want %v", names, c.engines)
			}
			for i, id := range ids {
				if i == c.survivor {
					continue
				}
				l, ok, _ := s.SecFindingByID(ctx, id)
				if !ok || l.Status != policy.FindingStatusNotReproduced || l.LocalKey == want.LocalKey {
					t.Fatalf("folded row %s: present %v status %s, want kept and closed under another key", id, ok, l.Status)
				}
				ev, _ := s.SecFindingEvents(ctx, id, 1)
				if len(ev) != 1 || ev[0].Detail != SecClosedMerged {
					t.Fatalf("folded row's last event %+v, want %s", ev, SecClosedMerged)
				}
				if fixed, _ := s.MarkSecFindingFixedVerified(ctx, id, "test", secfinding.FixObservations{}, now); fixed {
					t.Fatal("a folded row was marked fixed")
				}
			}
			if c.exceptionMovesToFront {
				var fid, key string
				if err := db.QueryRowContext(ctx, `SELECT finding_id, local_key FROM sec_finding_exceptions`).Scan(&fid, &key); err != nil {
					t.Fatal(err)
				}
				if fid != sid || key != want.LocalKey {
					t.Fatal("the exception did not move to the survivor under the folded key")
				}
				if got.ExceptionID == "" {
					t.Fatal("the survivor lost the exception id")
				}
			}
			// A later sighting under either spelling is the survivor.
			for _, name := range []string{"Jinja2", "jinja2"} {
				id, created, err := s.UpsertSecFinding(ctx, rekeyFinding(rekeySeed{driver: osv, version: "2.6.0", name: name}), now)
				if err != nil || created || id != sid {
					t.Fatalf("%s sighting: id %s created %v (%v), want the survivor", name, id, created, err)
				}
			}
			after, _, _ := s.SecFindingByID(ctx, sid)
			if after.Location.StartLine != c.line || after.Severity != policy.FindingSeverityMedium {
				t.Fatalf("a second engine's sighting changed line %d severity %s", after.Location.StartLine, after.Severity)
			}
		})
	}
}
