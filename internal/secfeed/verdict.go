package secfeed

import (
	"strings"
	"time"
	"unicode"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// OnlineStatus is what the online check said about one package.
type OnlineStatus string

// The online statuses.
const (
	// OnlineNotAsked: no online check ran (online checks off, the
	// disclosure not yet shown, a private or invalid name, a managed node
	// with no relay, the hook with no daemon to ask and a cache miss).
	OnlineNotAsked OnlineStatus = "not_asked"
	// OnlineAnswered: the source answered and the package exists.
	OnlineAnswered OnlineStatus = "answered"
	// OnlineNotFound: the registry says the package does not exist.
	OnlineNotFound OnlineStatus = "not_found"
	// OnlineFailed: asked, and no usable answer within the budget
	// (timeout, rate limit, DNS or TLS failure, a bad answer, the daemon
	// or the relay down). S-748.
	OnlineFailed OnlineStatus = "failed"
)

// OnlineAnswer is one package's online facts. It is the cache's record,
// the ask channel's answer and the relay's row, so the three cannot drift.
type OnlineAnswer struct {
	Eco     Ecosystem    `json:"eco"`
	Name    string       `json:"name"`
	Version string       `json:"version,omitempty"`
	Status  OnlineStatus `json:"status"`
	// FirstPublished is the registry's first publish time (zero: unknown,
	// as in mirror mode).
	FirstPublished time.Time `json:"first_published,omitzero"`
	// MalIDs are the reports that the package (or the version asked) is
	// malicious: OSV MAL- reports, and advisories whose CWE list names
	// CWE-506, embedded malicious code (lane sec-install-gate, L-513: a
	// hijacked release), which the online client moves here only after it
	// read the record in full (MaliciousCodeRecord) and an org mirror only
	// from its signed hijacked-versions list. Other advisories are VulnIDs
	// (Phase D2's). A build before that lane reads only the MAL- ids here.
	MalIDs  []string `json:"mal_ids,omitempty"`
	VulnIDs []string `json:"vuln_ids,omitempty"`
	// MalAllVersions reports that one of MalIDs, read in full, covers every
	// version of the package (lane SEC-D1FIX2 milestone 2a): an unpinned
	// install of it is malicious (S-741), not "some versions" (S-749).
	MalAllVersions bool `json:"mal_all,omitempty"`
	// Provenance is the registry's build-provenance state of the version
	// installed (DecideProvenance; "" when not checked: provenance off, or
	// an ecosystem with no reader). It never changes the verdict; Decide
	// copies it onto the check only for an answered public name.
	Provenance policy.InstallProvenance `json:"provenance,omitempty"`
	// Attest names where the target version's attestations live and the
	// exact artifact digests they must cover (lane S8), set by the public
	// client with a present state so the verifier can check them after the
	// verdict. Public registry facts only, used in memory by the daemon:
	// never written to the cache file or sent to the hook (an entry's
	// size stays as it was, so the capped file still fits).
	Attest []AttestRef `json:"-"`
	// ProvenanceRepo, ProvenanceBuilder and ProvenancePublish are the
	// verifier's findings (policy.InstallCheck's fields of the same names).
	ProvenanceRepo    string `json:"provenance_repo,omitempty"`
	ProvenanceBuilder string `json:"provenance_builder,omitempty"`
	ProvenancePublish string `json:"provenance_publish,omitempty"`
	// Private reports that the asked side classified the name private and
	// sent it nowhere (status not_asked).
	Private bool `json:"private,omitempty"`
	// Reason is a closed failure code for OnlineFailed.
	Reason    string    `json:"reason,omitempty"`
	FetchedAt time.Time `json:"fetched_at,omitzero"`
}

// The reason codes a check records (InstallCheck.Reason). Closed: a surface
// may print them, and nothing repository-controlled reaches one.
const (
	ReasonListedOffline  = "listed_offline"
	ReasonListedOnline   = "listed_online"
	ReasonListedVersion  = "listed_some_versions"
	ReasonPopular        = "popular"
	ReasonNearMiss       = "near_miss"
	ReasonNotFound       = "registry_not_found"
	ReasonTooNew         = "too_new"
	ReasonExists         = "registry_exists"
	ReasonOnlineFailed   = "online_failed"
	ReasonIndexUnusable  = "index_unusable"
	ReasonPrivateOffline = "private_offline_only"
	// ReasonNoFolder: checked offline only because the install's project
	// folder is not known, so its configuration (which may make a name
	// private) could not be read and nothing was sent online.
	ReasonNoFolder        = "no_project_folder"
	ReasonNotAsked        = "online_not_asked"
	ReasonInvalidLocation = "not_a_registry_name"
	// ReasonNotSetUp: no signed index was ever installed and online checks
	// are off or not yet disclosed, so nothing can check the package (the
	// hook notes it once per session, never on every install).
	ReasonNotSetUp = "not_set_up"
	// ReasonTooMany: the event names more packages than one check holds;
	// this check stands for the ones not checked online (Gate).
	ReasonTooMany = "too_many_packages"
)

// DecideInput is everything one package's verdict depends on.
type DecideInput struct {
	Spec InstallSpec
	// Private is the classifier's verdict: the name is never sent online.
	Private bool
	// NoFolder reports a name that is Private only because the install's
	// project folder is not known (GateInput.Configured): it is never sent
	// online either, but the near-miss check still runs, and a name with
	// nothing against it reads "not checked online: no project folder",
	// not "private".
	NoFolder bool
	// Offline is the index's answer; IndexFreshness is how usable the
	// index is (content.Unknown means it cannot vouch for anything).
	Offline        Answer
	IndexFreshness content.Freshness
	Online         OnlineAnswer
	// MinAge is the minimum package age (too_new below it); 0 disables.
	MinAge time.Duration
	Now    time.Time
}

// decideRow is one row of the verdict table.
type decideRow struct {
	reason  string
	when    func(in DecideInput) bool
	verdict policy.InstallVerdict
	source  policy.InstallSource
}

// decideTable is THE verdict table, walked top-down; the first row that
// matches decides (section 8.3 "Outcomes"):
//
//   - an authenticated offline listing that covers the version installed
//     is malicious whatever the index's age (age weakens only an absent
//     listing), and no online answer can clear it (an online answer can
//     only raise a verdict);
//   - an online MAL- report for a pinned version is malicious too, and so is
//     one for an unpinned install when the report covers every version;
//   - a listing of some versions that an unpinned install (or a version
//     range) may resolve to is listed_version (S-749 flags), offline or
//     online: OSV answers an unpinned query with every version's reports;
//   - a popular name is known good; one edit from a popular name is a near
//     miss, unless the name is private (section 5.4);
//   - "does not exist" is unknown (S-744); a package younger than the
//     minimum age is too new (S-743); an existing, old enough package is
//     known good;
//   - an online check that was asked and did not answer is online_unknown
//     (S-748): the offline verdict above it already stood;
//   - a name kept offline only because the project folder is not known
//     still gets the near-miss check, and with nothing against it reads
//     "no project folder" (after an unusable index, which says so);
//   - a private name is decided by the offline index alone: nothing listed
//     means no verdict, also when the index cannot vouch (lane SEC-D1FIX2
//     milestone 2d: a private name can never be checked online, so an
//     unusable index does not flag S-744 on its every install; the index's
//     state shows on Code security and in the doctor);
//   - an index that cannot vouch (missing, past its age floor) with no
//     online answer is unknown (PR14);
//   - a public name with online checks off is decided by the offline index
//     alone: nothing listed means no verdict.
var decideTable = []decideRow{
	{ReasonInvalidLocation, func(in DecideInput) bool { return in.Spec.Invalid }, policy.InstallNotChecked, policy.InstallSourceNone},
	{ReasonListedOffline, func(in DecideInput) bool { return in.Offline.Malicious }, policy.InstallMalicious, policy.InstallSourceOffline},
	{ReasonListedOnline, func(in DecideInput) bool {
		return (in.Spec.Version != "" || in.Online.MalAllVersions) && in.Online.Status == OnlineAnswered && len(malOnly(in.Online.MalIDs)) > 0
	}, policy.InstallMalicious, policy.InstallSourceOnline},
	{ReasonListedVersion, func(in DecideInput) bool { return in.Offline.ListedVersions }, policy.InstallListedVersion, policy.InstallSourceOffline},
	{ReasonListedVersion, func(in DecideInput) bool {
		return in.Online.Status == OnlineAnswered && len(malOnly(in.Online.MalIDs)) > 0
	}, policy.InstallListedVersion, policy.InstallSourceOnline},
	{ReasonPopular, func(in DecideInput) bool { return in.Offline.Popular }, policy.InstallKnownGood, policy.InstallSourceOffline},
	{ReasonNearMiss, func(in DecideInput) bool { return in.Offline.NearMiss != "" && (!in.Private || in.NoFolder) }, policy.InstallNearMiss, policy.InstallSourceOffline},
	{ReasonNotFound, func(in DecideInput) bool { return in.Online.Status == OnlineNotFound }, policy.InstallUnknownName, policy.InstallSourceOnline},
	{ReasonTooNew, func(in DecideInput) bool {
		return in.Online.Status == OnlineAnswered && in.MinAge > 0 && !in.Online.FirstPublished.IsZero() &&
			in.Now.Sub(in.Online.FirstPublished) < in.MinAge
	}, policy.InstallTooNew, policy.InstallSourceOnline},
	{ReasonExists, func(in DecideInput) bool { return in.Online.Status == OnlineAnswered }, policy.InstallKnownGood, policy.InstallSourceOnline},
	{ReasonOnlineFailed, func(in DecideInput) bool { return in.Online.Status == OnlineFailed }, policy.InstallOnlineUnknown, policy.InstallSourceOnline},
	{ReasonPrivateOffline, func(in DecideInput) bool { return in.Private && !in.NoFolder }, policy.InstallNotChecked, policy.InstallSourceOffline},
	{ReasonIndexUnusable, func(in DecideInput) bool {
		return in.IndexFreshness == content.Unknown || in.Offline.MaliciousMissing
	}, policy.InstallUnknownName, policy.InstallSourceOffline},
	{ReasonNoFolder, func(in DecideInput) bool { return in.NoFolder }, policy.InstallNotChecked, policy.InstallSourceOffline},
	{ReasonNotAsked, func(DecideInput) bool { return true }, policy.InstallNotChecked, policy.InstallSourceOffline},
}

// Decide returns one package's check.
func Decide(in DecideInput) policy.InstallCheck {
	if in.Online.Private {
		in.Private, in.NoFolder = true, false
	}
	c := policy.InstallCheck{
		Ecosystem: string(in.Spec.Eco), Name: SafeName(in.Spec.Name), Version: SafeName(in.Spec.Version), Private: in.Private && !in.NoFolder,
	}
	if in.Spec.Invalid {
		c.Name = SafeName(in.Spec.Spec)
	}
	for _, r := range decideTable {
		if r.when(in) {
			c.Verdict, c.Source, c.Reason = r.verdict, r.source, r.reason
			if r.verdict == policy.InstallNearMiss {
				c.NearMiss = SafeName(in.Offline.NearMiss)
			}
			break
		}
	}
	if in.Online.Status == OnlineAnswered && !in.Private && !in.Spec.Invalid {
		c.Provenance = in.Online.Provenance
		if c.Provenance == policy.InstallProvenanceVerified {
			c.ProvenanceRepo, c.ProvenanceBuilder = SafeName(in.Online.ProvenanceRepo), SafeName(in.Online.ProvenanceBuilder)
		}
		if knownPublish[in.Online.ProvenancePublish] {
			c.ProvenancePublish = in.Online.ProvenancePublish
		}
	}
	return c
}

// Summarize returns the strongest verdict of checks and its source.
func Summarize(checks []policy.InstallCheck) (policy.InstallVerdict, policy.InstallSource) {
	v, s := policy.InstallNotChecked, policy.InstallSourceNone
	for _, c := range checks {
		if policy.InstallVerdictRank(c.Verdict) > policy.InstallVerdictRank(v) {
			v, s = c.Verdict, c.Source
		}
	}
	return v, s
}

// malOnly returns the malicious report ids of an online answer: every id
// MalIDs holds (MAL- reports and checked CWE-506 advisories), never an
// empty one.
func malOnly(ids []string) []string {
	var out []string
	for _, id := range ids {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

// SafeName caps a package name at policy.InstallNameMax bytes and replaces
// anything outside printable ASCII with "?", so a name can reach deny text
// (quoted) without carrying control or lookalike characters (T8).
func SafeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= policy.InstallNameMax {
			break
		}
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
