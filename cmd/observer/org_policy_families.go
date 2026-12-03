package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/dblease"
	"github.com/marmutapp/superbased-observer/internal/diag"
	"github.com/marmutapp/superbased-observer/internal/fsatomic"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/policyaccept"
	"github.com/marmutapp/superbased-observer/internal/policyfam"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// Policy-family acceptance (org-of-one fix, docs/policy-families.md).
//
// A node installs an organization's signed policy for a family only when its
// own [org_client.policy] lists accept that family (and, for an enforce-mode
// body, pre-authorize enforcement). The managed backfill (T-354) writes the
// families a grant's authority governs, but a personal organization's default
// grant carries no enforce.admission, so admission.input was never written and
// its owner saw "delivered, not accepted" for a policy they had published
// themselves, with a hand edit of config.toml as the only fix.
//
// This file is the cmd boundary of internal/policyaccept:
//
//   - the enrolment facts become policyaccept.ClassFacts: tenancy, the
//     accepted managed grant and, for the owner class, the grant's own
//     SIGNED owner_managed statement, read only from a stored grant that
//     re-verifies under the pinned org key (POLICY-OWNER-1). The unsigned
//     envelope / push copy can only lower the class;
//   - the families the verified grant's authority governs bound every
//     AUTOMATIC accept: enforcement is pre-authorized automatically only for
//     them (defence in depth);
//   - a node-local record beside the database (policyFamilyRecordName)
//     keeps, per enrolment identity, which families the organization
//     publishes (the poller writes it), the one-time answer, the owner
//     disclosure and each family's recorded decision, plus the declines per
//     organization id, which outlive a re-enrolment;
//   - the record and config.toml are read, decided and written under one
//     lock (withPolicyFamilyLock): the process-wide config write lock the
//     dashboard's config writers share, then a cross-process file lock, so
//     the CLI, the dashboard and the daemon's auto-acceptor never lose one
//     another's decisions;
//   - a record that cannot be read fails CLOSED: nothing is accepted
//     automatically and nothing is written until `observer org policy
//     repair` sets it aside;
//   - the families an automatic accept wrote (owner_auto, team_once) are
//     removed from the lists again when the enrolment they were written for
//     ends (leave, unenrol, tombstone, or a new enrolment identity), the
//     ReleaseManagedRoutes pattern;
//   - every change to the lists goes through writePolicyFamilyChanges, which
//     writes through config.PatchFile (the one config.toml writer, the same
//     one `observer config set` uses) and reads the file back;
//   - the running daemon's poller hot-reloads the lists (livePolicyLists), so
//     an accept takes effect without a restart.

// policyFamilyRecordName is the node-local record file, beside the database.
const policyFamilyRecordName = "policy-family-decisions.json"

// policyFamilyLockName names the cross-process lock file
// (policy-family-decisions.lock, beside the record; internal/dblease).
const policyFamilyLockName = "policy-family-decisions"

// policyFamilyRecordVersion is the record's shape version.
const policyFamilyRecordVersion = 2

// policyFamilyRepairCommand is the one command that recovers from a record
// that cannot be read.
const policyFamilyRepairCommand = "observer org policy repair"

// Who decided a family on this machine (the record's "by" vocabulary).
const (
	policyDecidedByOwnerAuto = "owner_auto"
	policyDecidedByTeamOnce  = "team_once"
	policyDecidedByOperator  = "operator"
	policyDecidedByEnrolment = "enrolment"
)

// policyDecidedAutomatically reports whether by is an automatic accept (an
// organization of one, or a team's one-time yes): those are the families
// released when the enrolment ends.
func policyDecidedAutomatically(by string) bool {
	return by == policyDecidedByOwnerAuto || by == policyDecidedByTeamOnce
}

// errPolicyFamilyRecordUnreadable marks a record file that exists but cannot
// be read or parsed. Every caller fails closed on it.
var errPolicyFamilyRecordUnreadable = errors.New("the policy family record cannot be read")

// policyFamilyIdentity is the enrolment identity a record belongs to: the
// org key and generation (the enrolment epoch) plus the org id, which keys
// the declines that outlive a re-enrolment.
type policyFamilyIdentity struct {
	OrgKey     string
	Generation int64
	OrgID      string
}

// policyFamilyRecord is the record file's shape. Its per-enrolment part
// belongs to one enrolment identity (org key and generation); OrgDeclines is
// kept across enrolments.
type policyFamilyRecord struct {
	Version    int                              `json:"version,omitempty"`
	OrgKey     string                           `json:"org_key,omitempty"`
	Generation int64                            `json:"generation,omitempty"`
	OrgID      string                           `json:"org_id,omitempty"`
	Team       policyaccept.TeamChoice          `json:"team,omitempty"`
	Families   map[string]policyFamilyDecision  `json:"families,omitempty"`
	Published  map[string]policyFamilyPublished `json:"published,omitempty"`
	// OwnerDisclosedAt is when the owner was told that this machine accepts
	// its organization's policy automatically (printed at enrolment). An
	// owner node that was never told asks once instead.
	OwnerDisclosedAt string `json:"owner_disclosed_at,omitempty"`
	// OrgDeclines is org id -> family -> the decline, kept across
	// re-enrolments into the same organization until the operator accepts
	// the family again.
	OrgDeclines map[string]map[string]policyFamilyDecision `json:"org_declines,omitempty"`
	UpdatedAt   string                                     `json:"updated_at,omitempty"`
}

// policyFamilyDecision is one family's recorded decision.
type policyFamilyDecision struct {
	Decision policyaccept.Decision `json:"decision"`
	By       string                `json:"by"`
	At       string                `json:"at"`
	// WasListed is true when an automatic accept found the family already in
	// the accept list (a hand edit): leaving then keeps it there.
	WasListed bool `json:"was_listed,omitempty"`
}

// policyFamilyPublished is one family the organization delivers.
type policyFamilyPublished struct {
	Version int64  `json:"version"`
	SeenAt  string `json:"seen_at"`
}

// policyFamilyRecordPath is the record beside the database.
func policyFamilyRecordPath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Observer.DBPath), policyFamilyRecordName)
}

// readPolicyFamilyFile reads the whole record. A missing file is an empty
// record. A file that exists but cannot be read, does not parse, or carries
// a value outside the closed vocabularies returns an error wrapping
// errPolicyFamilyRecordUnreadable: the fail direction is CLOSED (no
// automatic accept, no write), because a decline lives in this file and only
// an intact file can carry it.
func readPolicyFamilyFile(path string) (policyFamilyRecord, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return policyFamilyRecord{}, nil
	}
	if err != nil {
		return policyFamilyRecord{}, fmt.Errorf("readPolicyFamilyFile: %w: %s: %w", errPolicyFamilyRecordUnreadable, path, err)
	}
	var rec policyFamilyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return policyFamilyRecord{}, fmt.Errorf("readPolicyFamilyFile: %w: %s: %w", errPolicyFamilyRecordUnreadable, path, err)
	}
	if !policyaccept.ValidTeamChoice(rec.Team) {
		return policyFamilyRecord{}, fmt.Errorf("readPolicyFamilyFile: %w: %s: unknown answer %q", errPolicyFamilyRecordUnreadable, path, rec.Team)
	}
	check := func(m map[string]policyFamilyDecision) error {
		for f, d := range m {
			if !policyaccept.ValidDecision(d.Decision) {
				return fmt.Errorf("readPolicyFamilyFile: %w: %s: unknown decision %q for %s", errPolicyFamilyRecordUnreadable, path, d.Decision, f)
			}
		}
		return nil
	}
	if err := check(rec.Families); err != nil {
		return policyFamilyRecord{}, err
	}
	for _, m := range rec.OrgDeclines {
		if err := check(m); err != nil {
			return policyFamilyRecord{}, err
		}
	}
	return rec, nil
}

// forIdentity returns the record as it stands for id: the stored
// per-enrolment part when it belongs to id, an empty one otherwise, and in
// both cases the organization's kept declines folded in for every family
// with no decision of its own.
func (rec policyFamilyRecord) forIdentity(id policyFamilyIdentity) policyFamilyRecord {
	out := policyFamilyRecord{
		Version: policyFamilyRecordVersion, OrgKey: id.OrgKey, Generation: id.Generation, OrgID: id.OrgID,
		OrgDeclines: cloneOrgDeclines(rec.OrgDeclines),
	}
	if rec.OrgKey != "" && rec.OrgKey == id.OrgKey && rec.Generation == id.Generation {
		out.Team = rec.Team
		out.OwnerDisclosedAt = rec.OwnerDisclosedAt
		out.Families = cloneDecisions(rec.Families)
		if len(rec.Published) > 0 {
			out.Published = make(map[string]policyFamilyPublished, len(rec.Published))
			for f, p := range rec.Published {
				out.Published[f] = p
			}
		}
	}
	for f, d := range out.OrgDeclines[id.OrgID] {
		if _, ok := out.Families[f]; ok {
			continue
		}
		if out.Families == nil {
			out.Families = map[string]policyFamilyDecision{}
		}
		out.Families[f] = d
	}
	return out
}

func cloneDecisions(m map[string]policyFamilyDecision) map[string]policyFamilyDecision {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]policyFamilyDecision, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneOrgDeclines(m map[string]map[string]policyFamilyDecision) map[string]map[string]policyFamilyDecision {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]map[string]policyFamilyDecision, len(m))
	for k, v := range m {
		if c := cloneDecisions(v); c != nil {
			out[k] = c
		}
	}
	return out
}

// readPolicyFamilyRecord returns the record for id (readPolicyFamilyFile,
// then forIdentity). Its error is the fail-closed one.
func readPolicyFamilyRecord(path string, id policyFamilyIdentity) (policyFamilyRecord, error) {
	f, err := readPolicyFamilyFile(path)
	if err != nil {
		return policyFamilyRecord{}, err
	}
	return f.forIdentity(id), nil
}

// writePolicyFamilyFile writes rec atomically (0600). Callers hold
// withPolicyFamilyLock.
func writePolicyFamilyFile(path string, rec policyFamilyRecord, now time.Time) error {
	rec.Version = policyFamilyRecordVersion
	rec.UpdatedAt = now.UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("writePolicyFamilyFile: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("writePolicyFamilyFile: %w", err)
	}
	if err := fsatomic.WriteFile(path, append(raw, '\n'), fsatomic.Options{FilePerm: 0o600}); err != nil {
		return fmt.Errorf("writePolicyFamilyFile: %w", err)
	}
	return nil
}

// policyFamilyLockWait bounds how long a writer waits for another process to
// finish its read-modify-write.
const policyFamilyLockWait = 10 * time.Second

// withPolicyFamilyLock runs fn holding, in order, the process-wide config
// write lock (config.WithConfigLock, the lock the dashboard's config writers
// hold) and a cross-process file lock beside the record (internal/dblease:
// flock on unix, LockFileEx on Windows), so a CLI run, the dashboard and the
// daemon's auto-acceptor each read the record and config.toml fresh inside
// the lock, decide, and write both before the next one reads. Callers must
// not already hold config.WriteLock().
func withPolicyFamilyLock(recPath string, fn func() error) error {
	return config.WithConfigLock(func() error {
		release, err := acquirePolicyFamilyFileLock(filepath.Dir(recPath))
		if err != nil {
			return err
		}
		defer release()
		return fn()
	})
}

// acquirePolicyFamilyFileLock takes the cross-process lock, waiting at most
// policyFamilyLockWait.
func acquirePolicyFamilyFileLock(dir string) (func(), error) {
	deadline := time.Now().Add(policyFamilyLockWait)
	for {
		release, ok, err := dblease.TryAcquire(dir, policyFamilyLockName)
		if err != nil {
			return nil, fmt.Errorf("acquirePolicyFamilyFileLock: %w", err)
		}
		if ok {
			return release, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("acquirePolicyFamilyFileLock: another observer process is changing the policy family lists; try again")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// openPolicyFamilyRecordLocked reads the record under withPolicyFamilyLock
// and returns it for id. When the file belongs to another enrolment identity
// than id (or id is nil, no enrolment, and the file belongs to one), that
// enrolment has ended: the families its automatic accepts wrote are removed
// from the lists first (released), and the record is reset to the kept
// declines. A record that cannot be read is an error (fail closed).
func openPolicyFamilyRecordLocked(cfgPath, recPath string, id *policyFamilyIdentity, now time.Time) (policyFamilyRecord, []string, error) {
	file, err := readPolicyFamilyFile(recPath)
	if err != nil {
		return policyFamilyRecord{}, nil, err
	}
	stale := file.OrgKey != "" && (id == nil || file.OrgKey != id.OrgKey || file.Generation != id.Generation)
	var released []string
	if stale {
		released = file.releasable()
		if len(released) > 0 {
			changes := make([]policyFamilyChange, 0, len(released))
			for _, f := range released {
				changes = append(changes, policyFamilyChange{Family: f})
			}
			if _, err := writePolicyFamilyChanges(cfgPath, changes); err != nil {
				return policyFamilyRecord{}, nil, fmt.Errorf("openPolicyFamilyRecordLocked: release the families an ended enrolment accepted automatically: %w", err)
			}
		}
		file = policyFamilyRecord{OrgDeclines: file.OrgDeclines}
		if err := writePolicyFamilyFile(recPath, file, now); err != nil {
			return policyFamilyRecord{}, nil, err
		}
	}
	if id == nil {
		return file, released, nil
	}
	return file.forIdentity(*id), released, nil
}

// releasable lists the families this record's automatic accepts wrote into
// the lists (and that were not already listed by hand), sorted.
func (rec policyFamilyRecord) releasable() []string {
	var out []string
	for f, d := range rec.Families {
		if policyDecidedAutomatically(d.By) && d.Decision != policyaccept.DecisionDeclined && !d.WasListed {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// recordDecision sets one family's decision on rec and reports a change. A
// decline is also kept for the organization (OrgDeclines), so a re-enrolment
// into it does not undo it; an operator's accept clears that kept decline.
func (rec *policyFamilyRecord) recordDecision(family string, d policyaccept.Decision, by string, now time.Time, wasListed bool) bool {
	changed := false
	if rec.OrgID != "" {
		switch {
		case d == policyaccept.DecisionDeclined:
			if _, ok := rec.OrgDeclines[rec.OrgID][family]; !ok {
				if rec.OrgDeclines == nil {
					rec.OrgDeclines = map[string]map[string]policyFamilyDecision{}
				}
				if rec.OrgDeclines[rec.OrgID] == nil {
					rec.OrgDeclines[rec.OrgID] = map[string]policyFamilyDecision{}
				}
				rec.OrgDeclines[rec.OrgID][family] = policyFamilyDecision{Decision: d, By: by, At: now.UTC().Format(time.RFC3339)}
				changed = true
			}
		case !policyDecidedAutomatically(by):
			if _, ok := rec.OrgDeclines[rec.OrgID][family]; ok {
				delete(rec.OrgDeclines[rec.OrgID], family)
				if len(rec.OrgDeclines[rec.OrgID]) == 0 {
					delete(rec.OrgDeclines, rec.OrgID)
				}
				changed = true
			}
		}
	}
	if rec.Families == nil {
		rec.Families = map[string]policyFamilyDecision{}
	}
	if cur, ok := rec.Families[family]; ok && cur.Decision == d && cur.By == by {
		return changed
	}
	rec.Families[family] = policyFamilyDecision{Decision: d, By: by, At: now.UTC().Format(time.RFC3339), WasListed: wasListed}
	return true
}

// notePublished records that the organization delivers family at version.
func (rec *policyFamilyRecord) notePublished(family string, version int64, now time.Time) bool {
	if cur, ok := rec.Published[family]; ok && cur.Version == version {
		return false
	}
	if rec.Published == nil {
		rec.Published = map[string]policyFamilyPublished{}
	}
	rec.Published[family] = policyFamilyPublished{Version: version, SeenAt: now.UTC().Format(time.RFC3339)}
	return true
}

// declined lists the families rec records as declined, sorted.
func (rec policyFamilyRecord) declined() []string {
	var out []string
	for f, d := range rec.Families {
		if d.Decision == policyaccept.DecisionDeclined {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// ownerAcknowledged reports whether the owner was told (the enrolment
// disclosure) or answered accept --published.
func (rec policyFamilyRecord) ownerAcknowledged() bool {
	return rec.OwnerDisclosedAt != "" || rec.Team == policyaccept.TeamAcceptPublished
}

// policyFamilyNode is the enrolment side of the decision, resolved from the
// store at the boundary.
type policyFamilyNode struct {
	Class   policyaccept.NodeClass
	OrgName string
	ID      policyFamilyIdentity
	// HasIdentity is true when an active (not tombstoned) enrolment identity
	// exists to key the record by.
	HasIdentity bool
	// Governed is the families the VERIFIED grant's authority governs
	// (govern.ManagedGovernedFamilies of a stored grant for this enrolment
	// that re-verifies under the pinned org key). Empty otherwise.
	Governed map[string]bool
}

// loadPolicyFamilyNode resolves the node's class: tenancy (by enrolment or
// by the organization's switch to enterprise), the accepted managed-consent
// grant (present, managed consent, unexpired, the same test the managed
// backfill applies) and, for the owner class, the grant's SIGNED
// owner_managed statement, read only when the stored grant is for this
// enrolment and re-verifies (POLICY-OWNER-1). The enrolment row's unsigned
// copy (EnrollResponse / PushResponse.OwnerManaged) is the
// ClassFacts.OwnerStatement, which can only lower the class. A store with no
// enrolment is ClassUnenrolled.
func loadPolicyFamilyNode(ctx context.Context, st *store.Store, now time.Time) (policyFamilyNode, error) {
	var n policyFamilyNode
	if st == nil {
		n.Class = policyaccept.ClassUnenrolled
		return n, nil
	}
	enr, err := st.LoadEnrolment(ctx)
	if err != nil {
		return n, fmt.Errorf("loadPolicyFamilyNode: load enrolment: %w", err)
	}
	facts := policyaccept.ClassFacts{Enrolled: enr != nil}
	if enr != nil {
		n.OrgName = enr.OrgName
		facts.OwnerStatement = enr.OwnerManaged
		managed, merr := orgclient.NodeManagedFor(ctx, st, enr)
		if merr != nil {
			return n, fmt.Errorf("loadPolicyFamilyNode: tenancy: %w", merr)
		}
		facts.Managed = managed
		// The active identity, as orgclient.ActiveEnrolmentIdentity reads
		// it, except that a read error is an error here: "no identity" means
		// the enrolment ended and releases its automatic accepts, which a
		// transient database error must never do.
		key := orgclient.OrgKey(enr.OrgServerURL, enr.OrgID)
		gen, found, gerr := st.LoadEnrolmentGeneration(ctx, key)
		if gerr != nil {
			return n, fmt.Errorf("loadPolicyFamilyNode: enrolment generation: %w", gerr)
		}
		if found && !gen.Tombstoned {
			n.ID, n.HasIdentity = policyFamilyIdentity{OrgKey: key, Generation: gen.Generation, OrgID: enr.OrgID}, true
		}
		if managed {
			orgKey := orgclient.OrgKey(enr.OrgServerURL, enr.OrgID)
			row, ok, gerr := st.LoadEnrolmentGrant(ctx, orgKey)
			if gerr != nil {
				return n, fmt.Errorf("loadPolicyFamilyNode: grant: %w", gerr)
			}
			facts.ConsentedGrant = ok && govern.ManagedConsent(row.ConsentMode) &&
				(row.ExpiresAt.IsZero() || !now.After(row.ExpiresAt))
			if facts.ConsentedGrant && n.HasIdentity && row.Generation == n.ID.Generation {
				integrity, _ := orgclient.StoredGrantIntegrity(ctx, st, enr.OrgServerURL, enr.Tenancy, row)
				if integrity == govern.GrantIntegrityValid {
					facts.SignedOwnerManaged = row.OwnerManaged
					n.Governed = setOf(govern.ManagedGovernedFamilies(row.Authority))
				}
			}
		}
	}
	n.Class = policyaccept.Classify(facts)
	return n, nil
}

// familyFacts builds one family's policyaccept.FamilyFacts. cfgAccepted and
// cfgPreauth are the config lists. A family the lists carry with no decision
// recorded for this enrolment and no governing grant authority counts as NOT
// accepted: a leftover from an earlier enrolment (or a hand edit made before
// this one) is asked about again, never taken as already accepted.
func (n policyFamilyNode) familyFacts(rec policyFamilyRecord, family string, cfgAccepted, cfgPreauth, published bool) policyaccept.FamilyFacts {
	dec := rec.Families[family]
	accepted := cfgAccepted && ((dec.Decision != policyaccept.DecisionNone && dec.Decision != policyaccept.DecisionDeclined) || n.Governed[family])
	return policyaccept.FamilyFacts{
		Class: n.Class, Team: rec.Team, Linked: policyfam.IsFamilyLinked(family), Published: published,
		Accepted: accepted, Preauthorized: cfgPreauth,
		Recorded: dec.Decision, RecordedAuto: policyDecidedAutomatically(dec.By),
		GrantGoverns:      n.Governed[family],
		OwnerAcknowledged: rec.ownerAcknowledged(),
	}
}

// autoBy is who an automatic accept is recorded as for this node's class.
func (n policyFamilyNode) autoBy() string {
	if n.Class == policyaccept.ClassOwner {
		return policyDecidedByOwnerAuto
	}
	return policyDecidedByTeamOnce
}

// acceptablePolicyFamilies is every family this build can accept: the
// supported families whose compiler it links, sorted. A family it does not
// link is never written (audit SHR-KIT finding 1).
func acceptablePolicyFamilies() []string {
	var out []string
	for _, f := range policyfam.SupportedFamilies {
		if policyfam.IsFamilyLinked(f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// policyFamilyKeys names the [org_client.policy] keys a family is written
// under: the released keys for a family every released binary knows, the
// _module_ twins for any other (config.SplitPolicyFamilies, P-047).
func policyFamilyKeys(family string) (acceptKey, preauthKey string) {
	if config.IsReleasedPolicyFamily(family) {
		return "accept_families", "preauthorize_enforce"
	}
	return "accept_module_families", "preauthorize_module_enforce"
}

// policyFamilyChange is one family's new standing in the lists.
type policyFamilyChange struct {
	Family  string
	Accept  bool
	Enforce bool
	// Additive (automatic accepts only) adds the family to the lists it
	// is missing from and removes nothing, so an automatic accept without
	// enforcement never takes away a pre-authorization the operator wrote.
	Additive bool
}

// applyPolicyFamilyChanges returns p with each change applied. A
// non-additive change removes the family from all four lists, then adds it
// (keeping every other entry and its order) to the accept key and, for
// Enforce, the pre-authorize key that policyFamilyKeys names. An additive
// change only adds what is missing. Fresh slices are returned, so p is not
// aliased.
func applyPolicyFamilyChanges(p config.OrgClientPolicyConfig, changes []policyFamilyChange) config.OrgClientPolicyConfig {
	out := p
	out.AcceptFamilies = slices.Clone(p.AcceptFamilies)
	out.PreauthorizeEnforce = slices.Clone(p.PreauthorizeEnforce)
	out.AcceptModuleFamilies = slices.Clone(p.AcceptModuleFamilies)
	out.PreauthorizeModuleEnforce = slices.Clone(p.PreauthorizeModuleEnforce)
	drop := func(list []string, f string) []string {
		return slices.DeleteFunc(list, func(s string) bool { return s == f })
	}
	add := func(list []string, f string) []string {
		if slices.Contains(list, f) {
			return list
		}
		return append(list, f)
	}
	for _, c := range changes {
		if !c.Additive || !c.Accept {
			out.AcceptFamilies = drop(out.AcceptFamilies, c.Family)
			out.PreauthorizeEnforce = drop(out.PreauthorizeEnforce, c.Family)
			out.AcceptModuleFamilies = drop(out.AcceptModuleFamilies, c.Family)
			out.PreauthorizeModuleEnforce = drop(out.PreauthorizeModuleEnforce, c.Family)
		}
		if !c.Accept {
			continue
		}
		if config.IsReleasedPolicyFamily(c.Family) {
			out.AcceptFamilies = add(out.AcceptFamilies, c.Family)
			if c.Enforce {
				out.PreauthorizeEnforce = add(out.PreauthorizeEnforce, c.Family)
			}
		} else {
			out.AcceptModuleFamilies = add(out.AcceptModuleFamilies, c.Family)
			if c.Enforce {
				out.PreauthorizeModuleEnforce = add(out.PreauthorizeModuleEnforce, c.Family)
			}
		}
	}
	return out
}

// writePolicyFamilyChanges writes changes into the config file at cfgPath
// through config.PatchFile: only the [org_client.policy] keys that change are
// written (StructuralPatches, every other line and comment kept), the result
// is validated before it is written and read back after; a file that does not
// load is restored from the .bak PatchFile kept. A missing file gets only the
// edited keys. It reports whether the file changed. Callers hold
// withPolicyFamilyLock (it does not lock itself).
func writePolicyFamilyChanges(cfgPath string, changes []policyFamilyChange) (bool, error) {
	if cfgPath == "" {
		return false, errors.New("writePolicyFamilyChanges: no config path")
	}
	if len(changes) == 0 {
		return false, nil
	}
	prev, err := loadConfigForSetup(cfgPath)
	if err != nil {
		return false, fmt.Errorf("writePolicyFamilyChanges: load %s: %w", cfgPath, err)
	}
	next := prev
	next.OrgClient.Policy = applyPolicyFamilyChanges(prev.OrgClient.Policy, changes)
	if err := config.Validate(next); err != nil {
		return false, fmt.Errorf("writePolicyFamilyChanges: refusing to save: %w", err)
	}
	patches, err := config.StructuralPatches(prev, next)
	if err != nil {
		return false, fmt.Errorf("writePolicyFamilyChanges: %w", err)
	}
	if len(patches) == 0 {
		return false, nil
	}
	res, err := config.PatchFile(cfgPath, next, patches)
	if err != nil {
		return false, fmt.Errorf("writePolicyFamilyChanges: %w", err)
	}
	if !res.Wrote {
		return false, nil
	}
	if _, lerr := config.Load(config.LoadOptions{GlobalPath: cfgPath}); lerr != nil {
		if rerr := config.RestoreBackup(cfgPath); rerr != nil {
			return false, fmt.Errorf("writePolicyFamilyChanges: the written config did not load (%w) and the backup could not be restored: %w", lerr, rerr)
		}
		return false, fmt.Errorf("writePolicyFamilyChanges: the written config did not load, so it was restored: %w", lerr)
	}
	return true, nil
}

// policyFamilyEnv is what the shared status / decide functions read: the
// config path, the loaded config and the store.
type policyFamilyEnv struct {
	CfgPath string
	Cfg     config.Config
	Store   *store.Store
	Now     func() time.Time
	// DaemonRunning reports whether a daemon serves this machine's database
	// (its poller then re-reads the lists without a restart). Nil reads as
	// "a daemon runs", the dashboard's own case.
	DaemonRunning func() bool
}

func (e policyFamilyEnv) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// buildPolicyFamiliesStatus is the one status both `observer org policy list`
// and GET /api/enrolment/policy-families render. A record that cannot be
// read is reported (RecordError, with the repair command), and every row
// then shows nothing pending: nothing is accepted automatically until it is
// repaired.
func buildPolicyFamiliesStatus(ctx context.Context, e policyFamilyEnv) (dashapi.PolicyFamiliesStatus, error) {
	node, err := loadPolicyFamilyNode(ctx, e.Store, e.now())
	if err != nil {
		return dashapi.PolicyFamiliesStatus{}, err
	}
	var rec policyFamilyRecord
	recErr := ""
	if node.HasIdentity {
		r, rerr := readPolicyFamilyRecord(policyFamilyRecordPath(e.Cfg), node.ID)
		if rerr != nil {
			recErr = rerr.Error()
		} else {
			rec = r
		}
	}
	published := map[string]int64{}
	for f, p := range rec.Published {
		published[f] = p.Version
	}
	// A family this machine holds installed is published too.
	if node.HasIdentity && e.Store != nil {
		if states, serr := e.Store.ListPolicyResourceStates(ctx); serr == nil {
			for _, s := range states {
				if s.OrgKey == node.ID.OrgKey && s.Generation == node.ID.Generation && s.LastVersion > 0 && published[s.Family] < s.LastVersion {
					published[s.Family] = s.LastVersion
				}
			}
		}
	}
	accepted := setOf(e.Cfg.OrgClient.Policy.AcceptedFamilies())
	preauth := setOf(e.Cfg.OrgClient.Policy.PreauthorizedFamilies())
	st := dashapi.PolicyFamiliesStatus{
		Class:          string(node.Class),
		OrgName:        node.OrgName,
		ConfigPath:     e.CfgPath,
		PublishedKnown: len(rec.Published) > 0,
		RecordError:    recErr,
	}
	if recErr != "" {
		st.RepairCommand = policyFamilyRepairCommand
	}
	if node.Class == policyaccept.ClassTeam || node.Class == policyaccept.ClassOwner {
		st.TeamChoice = string(rec.Team)
	}
	st.OwnerDisclosure = recErr == "" && node.Class == policyaccept.ClassOwner && !rec.ownerAcknowledged() &&
		rec.Team != policyaccept.TeamDeclined
	for _, f := range acceptablePolicyFamilies() {
		dec := rec.Families[f]
		ver, pub := published[f]
		out := policyaccept.Decide(node.familyFacts(rec, f, accepted[f], preauth[f], pub))
		pending := string(out.Action)
		if recErr != "" {
			pending = string(policyaccept.ActionNone)
		}
		ak, pk := policyFamilyKeys(f)
		st.Families = append(st.Families, dashapi.PolicyFamilyRow{
			Family: f, Published: pub, PublishedVersion: ver,
			State:     string(policyaccept.StateOf(accepted[f], preauth[f], dec.Decision)),
			DecidedBy: dec.By, Pending: pending,
			AcceptKey: ak, PreauthKey: pk,
			GrantGoverns: node.Governed[f],
		})
		if policyDecidedAutomatically(dec.By) && dec.Decision != policyaccept.DecisionDeclined && accepted[f] {
			st.AutoAccepted = append(st.AutoAccepted, f)
		}
	}
	return st, nil
}

func setOf(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}

// errPolicyFamilyRequest marks a request the caller got wrong (an unknown
// family, an unknown action): the dashboard answers 400.
var errPolicyFamilyRequest = dashapi.ErrPolicyFamilyRequest

// decidePolicyFamily applies one request (a family accept / decline, or the
// one-time answer for every published family), records the decision for the
// enrolment, and returns the new status. by is who decided
// (policyDecidedByOperator from the CLI and the dashboard,
// policyDecidedByEnrolment from the enrolment prompt). The record and
// config.toml are read, decided and written inside withPolicyFamilyLock, and
// a record that cannot be read refuses the request (fail closed).
func decidePolicyFamily(ctx context.Context, e policyFamilyEnv, req dashapi.PolicyFamilyRequest, by string) (dashapi.PolicyFamilyResult, error) {
	var res dashapi.PolicyFamilyResult
	accept, err := validatePolicyFamilyRequest(req)
	if err != nil {
		return res, err
	}
	now := e.now()
	node, err := loadPolicyFamilyNode(ctx, e.Store, now)
	if err != nil {
		return res, err
	}
	if req.Published && !node.HasIdentity {
		return res, fmt.Errorf("%w: this machine is not enrolled, so no organization publishes to it", errPolicyFamilyRequest)
	}
	recPath := policyFamilyRecordPath(e.Cfg)
	var changes []policyFamilyChange
	err = withPolicyFamilyLock(recPath, func() error {
		var id *policyFamilyIdentity
		if node.HasIdentity {
			id = &node.ID
		}
		rec, released, oerr := openPolicyFamilyRecordLocked(e.CfgPath, recPath, id, now)
		if oerr != nil {
			if errors.Is(oerr, errPolicyFamilyRecordUnreadable) {
				return fmt.Errorf("decidePolicyFamily: nothing was changed: %w; run `%s` to set it aside (its recorded declines are lost and must be made again)", oerr, policyFamilyRepairCommand)
			}
			return oerr
		}
		res.Released = released
		// Read the lists inside the lock, right before writing them.
		cfg, lerr := loadConfigForSetup(e.CfgPath)
		if lerr != nil {
			return fmt.Errorf("decidePolicyFamily: load %s: %w", e.CfgPath, lerr)
		}
		inAccept := setOf(cfg.OrgClient.Policy.AcceptedFamilies())
		inPreauth := setOf(cfg.OrgClient.Policy.PreauthorizedFamilies())
		var recs []policyFamilyRecorded
		dirty := false
		if req.Published {
			var removals []policyFamilyChange
			recs, removals, dirty = planPublishedPolicyAnswer(node, &rec, accept, req.RemoveAutoAccepted, inAccept, inPreauth)
			changes = append(changes, removals...)
		} else {
			c := policyFamilyChange{Family: req.Family, Accept: accept, Enforce: accept && req.Enforce}
			recs = append(recs, policyFamilyRecorded{c, by})
		}
		for _, r := range recs {
			changes = append(changes, r.change)
		}
		changed, werr := writePolicyFamilyChanges(e.CfgPath, changes)
		if werr != nil {
			return werr
		}
		res.Changed = changed || len(released) > 0
		if node.HasIdentity {
			for _, r := range recs {
				dirty = rec.recordDecision(r.change.Family, decisionOf(r.change), r.by, now, r.change.Additive && inAccept[r.change.Family]) || dirty
			}
			if dirty {
				if err := writePolicyFamilyFile(recPath, rec, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	for _, c := range changes {
		res.Families = append(res.Families, c.Family)
	}
	res.AppliesLive = e.DaemonRunning == nil || e.DaemonRunning()
	// The status reads the lists as written.
	if cfg, lerr := loadConfigForSetup(e.CfgPath); lerr == nil {
		e.Cfg.OrgClient.Policy = cfg.OrgClient.Policy
	}
	res.Status, err = buildPolicyFamiliesStatus(ctx, e)
	return res, err
}

// validatePolicyFamilyRequest checks a request's shape before anything is
// read and reports whether it is an accept. A request the caller got wrong
// wraps errPolicyFamilyRequest (the dashboard answers 400).
func validatePolicyFamilyRequest(req dashapi.PolicyFamilyRequest) (bool, error) {
	accept := false
	switch req.Action {
	case "accept":
		accept = true
	case "decline":
	default:
		return false, fmt.Errorf("%w: action must be accept or decline, got %q", errPolicyFamilyRequest, req.Action)
	}
	if req.RemoveAutoAccepted && (accept || !req.Published) {
		return false, fmt.Errorf("%w: --remove-accepted goes with decline --published", errPolicyFamilyRequest)
	}
	switch {
	case req.Published && req.Family != "":
		return false, fmt.Errorf("%w: name a family or --published, not both", errPolicyFamilyRequest)
	case !req.Published && !slices.Contains(acceptablePolicyFamilies(), req.Family):
		return false, fmt.Errorf("%w: unknown policy family %q (this build accepts: %s)", errPolicyFamilyRequest, req.Family, strings.Join(acceptablePolicyFamilies(), ", "))
	}
	return accept, nil
}

// policyFamilyRecorded is one change decidePolicyFamily writes and records,
// with who decided it.
type policyFamilyRecorded struct {
	change policyFamilyChange
	by     string
}

// planPublishedPolicyAnswer plans the one-time answer for every published
// family (accept --published / decline --published [--remove-accepted]): it
// sets rec.Team to the answer and returns the accepts to write and record,
// the removals to write (a withdrawal records nothing) and whether rec
// changed. inAccept / inPreauth are the lists as read inside the lock.
func planPublishedPolicyAnswer(node policyFamilyNode, rec *policyFamilyRecord, accept, removeAuto bool, inAccept, inPreauth map[string]bool) ([]policyFamilyRecorded, []policyFamilyChange, bool) {
	choice := policyaccept.TeamDeclined
	if accept {
		choice = policyaccept.TeamAcceptPublished
	}
	dirty := false
	if rec.Team != choice {
		rec.Team, dirty = choice, true
	}
	var recs []policyFamilyRecorded
	var removals []policyFamilyChange
	switch {
	case accept:
		// The answer covers every family published now and later. Each
		// family goes through the table, so a declined family stays declined
		// and enforcement is pre-authorized only where the verified grant
		// governs the family.
		for _, f := range sortedPublished(*rec) {
			out := policyaccept.Decide(node.familyFacts(*rec, f, inAccept[f], inPreauth[f], true))
			if out.Action != policyaccept.ActionAcceptEnforce && out.Action != policyaccept.ActionAccept {
				continue
			}
			c := policyFamilyChange{Family: f, Accept: true, Enforce: out.Action == policyaccept.ActionAcceptEnforce, Additive: true}
			recs = append(recs, policyFamilyRecorded{c, node.autoBy()})
		}
	case removeAuto:
		// Withdraw what the automatic answer accepted: remove the families
		// it wrote (owner_auto / team_once) from the lists.
		for _, f := range rec.releasable() {
			if inAccept[f] {
				removals = append(removals, policyFamilyChange{Family: f})
			}
		}
	}
	return recs, removals, dirty
}

// sortedPublished lists the linked families rec says are published, sorted.
func sortedPublished(rec policyFamilyRecord) []string {
	var out []string
	for f := range rec.Published {
		if policyfam.IsFamilyLinked(f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// decisionOf is the decision a change records.
func decisionOf(c policyFamilyChange) policyaccept.Decision {
	switch {
	case !c.Accept:
		return policyaccept.DecisionDeclined
	case c.Enforce:
		return policyaccept.DecisionAcceptedEnforce
	default:
		return policyaccept.DecisionAccepted
	}
}

// recordOwnerDisclosure records that the owner was told, at enrolment, that
// this machine accepts its organization's policy automatically.
func recordOwnerDisclosure(ctx context.Context, e policyFamilyEnv) error {
	now := e.now()
	node, err := loadPolicyFamilyNode(ctx, e.Store, now)
	if err != nil || !node.HasIdentity || node.Class != policyaccept.ClassOwner {
		return err
	}
	recPath := policyFamilyRecordPath(e.Cfg)
	return withPolicyFamilyLock(recPath, func() error {
		rec, _, oerr := openPolicyFamilyRecordLocked(e.CfgPath, recPath, &node.ID, now)
		if oerr != nil {
			return oerr
		}
		if rec.OwnerDisclosedAt != "" {
			return nil
		}
		rec.OwnerDisclosedAt = now.UTC().Format(time.RFC3339)
		return writePolicyFamilyFile(recPath, rec, now)
	})
}

// repairPolicyFamilyRecord sets an unreadable record aside (renamed to
// <name>.corrupt-<UTC stamp>) so the next decision starts a fresh one. It
// returns the new name, or "" when the record reads fine (nothing to do).
func repairPolicyFamilyRecord(recPath string, now time.Time) (string, error) {
	moved := ""
	err := withPolicyFamilyLock(recPath, func() error {
		if _, rerr := readPolicyFamilyFile(recPath); rerr == nil {
			return nil
		}
		moved = recPath + ".corrupt-" + now.UTC().Format("20060102T150405Z")
		if err := os.Rename(recPath, moved); err != nil {
			moved = ""
			return fmt.Errorf("repairPolicyFamilyRecord: %w", err)
		}
		return nil
	})
	return moved, err
}

// releasePolicyFamiliesAfterLeave removes the families this machine's
// automatic accepts wrote for the enrolment that just ended (`observer
// unenroll`, the dashboard's Leave), the ReleaseManagedRoutes pattern. A
// family the operator accepted, or that was listed before, is kept; the
// organization's declines are kept for a later re-enrolment.
func releasePolicyFamiliesAfterLeave(cfgPath string, cfg config.Config, now time.Time) ([]string, error) {
	recPath := policyFamilyRecordPath(cfg)
	var released []string
	err := withPolicyFamilyLock(recPath, func() error {
		_, r, oerr := openPolicyFamilyRecordLocked(cfgPath, recPath, nil, now)
		released = r
		return oerr
	})
	return released, err
}

// releaseStalePolicyFamilies is the same release for an enrolment that ended
// some other way (a server tombstone, a re-enrolment): it compares the
// record's identity with the active one and releases when they differ. A
// record that already matches (or is empty) costs one file read.
func releaseStalePolicyFamilies(ctx context.Context, st *store.Store, cfgPath, recPath string, now time.Time) ([]string, error) {
	file, err := readPolicyFamilyFile(recPath)
	if err != nil || file.OrgKey == "" {
		return nil, err
	}
	node, err := loadPolicyFamilyNode(ctx, st, now)
	if err != nil {
		return nil, err
	}
	if node.HasIdentity && node.ID.OrgKey == file.OrgKey && node.ID.Generation == file.Generation {
		return nil, nil
	}
	var id *policyFamilyIdentity
	if node.HasIdentity {
		id = &node.ID
	}
	var released []string
	err = withPolicyFamilyLock(recPath, func() error {
		_, r, oerr := openPolicyFamilyRecordLocked(cfgPath, recPath, id, now)
		released = r
		return oerr
	})
	return released, err
}

// daemonRunningOn reports whether an observer daemon holds a live lock on the
// database at dbPath.
func daemonRunningOn(dbPath string) func() bool {
	return func() bool {
		locks, err := diag.LiveLocks(filepath.Dir(dbPath))
		if err != nil {
			return false
		}
		for _, l := range locks {
			if l.DBPath == "" || samePathOn(runtime.GOOS, l.DBPath, dbPath) {
				return true
			}
		}
		return false
	}
}

// policyFamilyAutoAcceptor is the daemon's live half: the policy-resource
// poller hands it every result. It releases the automatic accepts of an
// enrolment that has ended, records which families the organization
// publishes, and when a delivered family is not accepted (or an enforce-mode
// body installed inert for want of pre-authorization) and
// policyaccept.Decide says accept (an acknowledged organization of one, or a
// team that answered yes once), it writes the lists and kicks the poll,
// which re-reads them (livePolicyLists) and installs the body without a
// restart.
type policyFamilyAutoAcceptor struct {
	cfgPath string
	recPath string
	store   *store.Store
	kick    func()
	logger  *slog.Logger
	now     func() time.Time
	// tried remembers each (family, version) this daemon already acted on,
	// so a write that failed is not retried every poll.
	mu    sync.Mutex
	tried map[string]int64
	// warned is the last record error logged, so an unreadable record is
	// reported once rather than every poll; asked is the version each
	// family's open question was last logged for.
	warned string
	asked  map[string]int64
}

// newPolicyFamilyAutoAcceptor returns nil (a no-op) without a config path or
// a store.
func newPolicyFamilyAutoAcceptor(cfg config.Config, cfgPath string, st *store.Store, kick func(), logger *slog.Logger) *policyFamilyAutoAcceptor {
	if cfgPath == "" || st == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &policyFamilyAutoAcceptor{
		cfgPath: cfgPath, recPath: policyFamilyRecordPath(cfg), store: st,
		kick: kick, logger: logger, now: time.Now, tried: map[string]int64{}, asked: map[string]int64{},
	}
}

// deliveredPolicyStatus reports whether a poll result is a verified delivery
// of a published body (as opposed to nothing published, a withdrawal, a
// transport failure or a body that failed verification).
func deliveredPolicyStatus(r orgclient.PolicyResourceResult) bool {
	switch r.Status {
	case orgclient.PRApplied, orgclient.PRAppliedInert, orgclient.PRUnchanged, orgclient.PRDeliveredUnaccepted:
		return r.Version > 0
	}
	return false
}

// wantsAcceptance reports whether a delivered result is one an accept would
// change: the family was not accepted, or an enforce-mode body was installed
// inert because enforcement was not pre-authorized.
func wantsAcceptance(r orgclient.PolicyResourceResult) bool {
	return r.RejectCode == orgclient.PRRejectFamilyNotAccepted ||
		(r.Status == orgclient.PRAppliedInert && r.InertReason == "not_preauthorized")
}

// warnRecord logs a record problem once per distinct message.
func (a *policyFamilyAutoAcceptor) warnRecord(err error) {
	a.mu.Lock()
	seen := a.warned == err.Error()
	a.warned = err.Error()
	a.mu.Unlock()
	if !seen {
		a.logger.Warn("policy families: nothing is accepted automatically", "err", err, "repair", policyFamilyRepairCommand)
	}
}

// observe is the poller hook. It never fails the poll: every error is logged.
func (a *policyFamilyAutoAcceptor) observe(ctx context.Context, pr orgclient.PolicyResourcePollResult) {
	if a == nil {
		return
	}
	now := a.now()
	// An enrolment that ended (leave, tombstone, re-enrolment) gives back
	// the families its automatic accepts wrote.
	if released, err := releaseStalePolicyFamilies(ctx, a.store, a.cfgPath, a.recPath, now); err != nil {
		a.warnRecord(err)
		return
	} else if len(released) > 0 {
		a.logger.Info("policy families: the enrolment that accepted these automatically has ended; removed them from [org_client.policy]",
			"families", strings.Join(released, ","), "config", a.cfgPath)
		if a.kick != nil {
			a.kick()
		}
	}
	if pr.Err != nil || !deliveredPolicyStatus(pr.Result) || pr.Result.OrgKey == "" {
		return
	}
	res := pr.Result
	node, err := loadPolicyFamilyNode(ctx, a.store, now)
	if err != nil || !node.HasIdentity || node.ID.OrgKey != res.OrgKey || node.ID.Generation != res.Generation {
		return
	}
	a.mu.Lock()
	tried, seen := a.tried[pr.Family]
	a.mu.Unlock()
	act := wantsAcceptance(res) && (!seen || tried != res.Version)
	var (
		out     policyaccept.Outcome
		change  policyFamilyChange
		changed bool
	)
	err = withPolicyFamilyLock(a.recPath, func() error {
		rec, released, oerr := openPolicyFamilyRecordLocked(a.cfgPath, a.recPath, &node.ID, now)
		if oerr != nil {
			return oerr
		}
		changed = len(released) > 0
		dirty := rec.notePublished(pr.Family, res.Version, now)
		if act {
			// The lists are read inside the lock, right before writing.
			cfg, lerr := config.Load(config.LoadOptions{GlobalPath: a.cfgPath})
			if lerr != nil {
				return fmt.Errorf("policyFamilyAutoAcceptor.observe: config.toml did not load; not accepting %s: %w", pr.Family, lerr)
			}
			pol := cfg.OrgClient.Policy
			listed := slices.Contains(pol.AcceptedFamilies(), pr.Family)
			out = policyaccept.Decide(node.familyFacts(rec, pr.Family, listed, slices.Contains(pol.PreauthorizedFamilies(), pr.Family), true))
			if out.Action == policyaccept.ActionAcceptEnforce || out.Action == policyaccept.ActionAccept {
				// Remember the version only once a write is attempted: a
				// class or an answer that changes while the daemon runs is
				// evaluated again at the next poll.
				a.mu.Lock()
				a.tried[pr.Family] = res.Version
				a.mu.Unlock()
				change = policyFamilyChange{Family: pr.Family, Accept: true, Enforce: out.Action == policyaccept.ActionAcceptEnforce, Additive: true}
				c, werr := writePolicyFamilyChanges(a.cfgPath, []policyFamilyChange{change})
				if werr != nil {
					return fmt.Errorf("policyFamilyAutoAcceptor.observe: accept %s: %w", pr.Family, werr)
				}
				changed = changed || c
				dirty = rec.recordDecision(pr.Family, decisionOf(change), node.autoBy(), now, listed) || dirty
			}
		}
		if !dirty {
			return nil
		}
		return writePolicyFamilyFile(a.recPath, rec, now)
	})
	if err != nil {
		a.warnRecord(err)
		return
	}
	switch out.Action {
	case policyaccept.ActionAcceptEnforce, policyaccept.ActionAccept:
		ak, pk := policyFamilyKeys(pr.Family)
		keys := ak
		if change.Enforce {
			keys += ", " + pk
		}
		a.logger.Info("policy families: accepted a family your organization publishes",
			"family", pr.Family, "version", res.Version, "rule", out.Rule, "enforce", change.Enforce,
			"config", a.cfgPath, "keys", keys, "changed", changed)
	case policyaccept.ActionAsk:
		a.mu.Lock()
		logged := a.asked[pr.Family] == res.Version
		a.asked[pr.Family] = res.Version
		a.mu.Unlock()
		if logged {
			break
		}
		a.logger.Info("policy families: your organization publishes a family this machine has not accepted; see `observer org policy list`",
			"family", pr.Family, "version", res.Version, "rule", out.Rule)
	}
	if changed && a.kick != nil {
		a.kick()
	}
}

// declinedPolicyFamilies is the families the current enrolment's record
// declines, the organization's kept declines included (the managed backfill
// skips them). Empty without an enrolment. An unreadable record is an error:
// the backfill then adds nothing (fail closed).
func declinedPolicyFamilies(ctx context.Context, st *store.Store, cfg config.Config) ([]string, error) {
	node, err := loadPolicyFamilyNode(ctx, st, time.Now())
	if err != nil || !node.HasIdentity {
		return nil, err
	}
	rec, err := readPolicyFamilyRecord(policyFamilyRecordPath(cfg), node.ID)
	if err != nil {
		return nil, err
	}
	return rec.declined(), nil
}

// policyFamiliesService is the dashboard's dashapi.PolicyFamiliesService: the
// same status and decide functions the CLI runs, over config.toml re-read on
// every call (an edit made elsewhere shows at once). Decide takes
// withPolicyFamilyLock itself (the config write lock the dashboard's other
// config writers hold, then the cross-process lock), so the route must not
// hold the config write lock around it.
type policyFamiliesService struct {
	cfgPath string
	st      *store.Store
}

// newPolicyFamiliesService returns the service, or nil (the routes answer
// 501) without a config path or a store.
func newPolicyFamiliesService(cfgPath string, st *store.Store) dashapi.PolicyFamiliesService {
	if cfgPath == "" || st == nil {
		return nil
	}
	return policyFamiliesService{cfgPath: cfgPath, st: st}
}

func (p policyFamiliesService) env() (policyFamilyEnv, error) {
	cfg, err := loadConfigForSetup(p.cfgPath)
	if err != nil {
		return policyFamilyEnv{}, fmt.Errorf("policyFamiliesService.env: load %s: %w", p.cfgPath, err)
	}
	return policyFamilyEnv{CfgPath: p.cfgPath, Cfg: cfg, Store: p.st, DaemonRunning: daemonRunningOn(cfg.Observer.DBPath)}, nil
}

// Status implements dashapi.PolicyFamiliesService.
func (p policyFamiliesService) Status(ctx context.Context) (dashapi.PolicyFamiliesStatus, error) {
	e, err := p.env()
	if err != nil {
		return dashapi.PolicyFamiliesStatus{}, err
	}
	return buildPolicyFamiliesStatus(ctx, e)
}

// Decide implements dashapi.PolicyFamiliesService.
func (p policyFamiliesService) Decide(ctx context.Context, req dashapi.PolicyFamilyRequest) (dashapi.PolicyFamilyResult, error) {
	e, err := p.env()
	if err != nil {
		return dashapi.PolicyFamilyResult{}, err
	}
	return decidePolicyFamily(ctx, e, req, policyDecidedByOperator)
}
