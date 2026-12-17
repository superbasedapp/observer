package secattest

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// State is the outcome of one verification.
type State string

// The states.
const (
	// Verified: the signature, the log inclusion and the artifact digest
	// all check out.
	Verified State = "verified"
	// Mismatch: a signature or the digest fails, or the bundle says
	// something else than the registry (another package, another
	// repository).
	Mismatch State = "mismatch"
	// Unknown: the bundle cannot be judged here: it names a log,
	// certificate authority or key the embedded trust root does not know,
	// or it is in a form this build cannot read.
	Unknown State = "unknown"
)

// The closed reason codes a mismatch or unknown result carries.
const (
	ReasonNoBundle       = "no_bundle"
	ReasonBadBundle      = "bad_bundle"
	ReasonNoDigest       = "no_digest"
	ReasonUnknownLog     = "unknown_log"
	ReasonUnknownCA      = "unknown_ca"
	ReasonUnknownTSA     = "unknown_timestamp_authority"
	ReasonUnknownKey     = "unknown_key"
	ReasonSignature      = "signature_or_digest"
	ReasonSubject        = "subject"
	ReasonPublisher      = "publisher"
	ReasonRepoDisagrees  = "repository_disagrees"
	ReasonTrustRootError = "trust_root"
)

// Result is one verification's outcome. Repo and Builder are set only when
// the state is Verified: they are read from the verified certificate.
type Result struct {
	State State
	// Repo is the source repository the signing certificate names, without
	// its scheme ("github.com/owner/repo").
	Repo string
	// Builder is the CI that signed it ("GitHub Actions").
	Builder string
	// Reason is a closed code for a mismatch or unknown result.
	Reason string
}

// NpmResult is an npm version's two checks.
type NpmResult struct {
	// Provenance is the SLSA build provenance check.
	Provenance Result
	// Publish is the registry's publish record, signed with npm's own key
	// (State "" when the registry served none).
	Publish Result
}

// The npm predicate types.
const (
	npmSLSAPrefix    = "https://slsa.dev/provenance/"
	npmPublishPrefix = "https://github.com/npm/attestation/tree/main/specs/publish/"
)

// VerifyNpm verifies the attestations document npm serves for name@version
// (GET registry.npmjs.org/-/npm/v1/attestations/<name>@<version>) against
// the tarball integrity the packument lists ("sha512-<base64>").
func VerifyNpm(body []byte, name, version, integrity string) NpmResult {
	var doc struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return NpmResult{Provenance: Result{State: Unknown, Reason: ReasonBadBundle}}
	}
	digest, ok := npmSHA512(integrity)
	if !ok {
		return NpmResult{Provenance: Result{State: Unknown, Reason: ReasonNoDigest}}
	}
	subject := npmSubject(name, version)
	out := NpmResult{Provenance: Result{State: Unknown, Reason: ReasonNoBundle}}
	for _, a := range doc.Attestations {
		switch {
		case strings.HasPrefix(a.PredicateType, npmSLSAPrefix):
			out.Provenance = verifyCertBundle(a.Bundle, "sha512", digest, subject, "")
		case strings.HasPrefix(a.PredicateType, npmPublishPrefix):
			out.Publish = verifyNpmPublish(a.Bundle, digest, subject)
		}
	}
	return out
}

// VerifyPyPI verifies the provenance document PyPI serves for one file
// (GET pypi.org/integrity/<project>/<version>/<file>/provenance, PEP 740)
// against the file's SHA-256 from the simple index. PyPI's attestation
// objects are rewritten into Sigstore bundles first; the publisher PyPI
// recorded must name the same repository as the certificate.
func VerifyPyPI(body []byte, filename, sha256hex string) Result {
	var doc struct {
		Bundles []struct {
			Publisher struct {
				Kind       string `json:"kind"`
				Repository string `json:"repository"`
			} `json:"publisher"`
			Attestations []pypiAttestation `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Result{State: Unknown, Reason: ReasonBadBundle}
	}
	digest, err := hex.DecodeString(strings.TrimSpace(sha256hex))
	if err != nil || len(digest) != 32 {
		return Result{State: Unknown, Reason: ReasonNoDigest}
	}
	var results []Result
	for _, b := range doc.Bundles {
		publisher := ""
		if strings.EqualFold(b.Publisher.Kind, "GitHub") && b.Publisher.Repository != "" {
			publisher = "github.com/" + b.Publisher.Repository
		}
		if strings.EqualFold(b.Publisher.Kind, "GitLab") && b.Publisher.Repository != "" {
			publisher = "gitlab.com/" + b.Publisher.Repository
		}
		for _, a := range b.Attestations {
			raw, ok := a.sigstoreBundle()
			if !ok {
				results = append(results, Result{State: Unknown, Reason: ReasonBadBundle})
				continue
			}
			results = append(results, verifyCertBundle(raw, "sha256", digest, filename, publisher))
		}
	}
	return combine(results)
}

// combine folds several results for one artifact: any mismatch wins, then
// any unknown, then verified when every one verified and they name one
// repository. None at all is unknown (no bundle).
func combine(rs []Result) Result {
	if len(rs) == 0 {
		return Result{State: Unknown, Reason: ReasonNoBundle}
	}
	for _, r := range rs {
		if r.State == Mismatch {
			return r
		}
	}
	for _, r := range rs {
		if r.State != Verified {
			return r
		}
	}
	for _, r := range rs[1:] {
		if r.Repo != rs[0].Repo {
			return Result{State: Mismatch, Reason: ReasonRepoDisagrees}
		}
	}
	return rs[0]
}

// CombineFiles folds the results for several files of one PyPI version:
// the same rule as for one file's several attestations.
func CombineFiles(rs []Result) Result { return combine(rs) }

// pypiAttestation is one PEP 740 attestation object.
type pypiAttestation struct {
	Version              int `json:"version"`
	VerificationMaterial struct {
		Certificate         string            `json:"certificate"`
		TransparencyEntries []json.RawMessage `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

// sigstoreBundle rewrites a PEP 740 attestation into a Sigstore bundle
// (v0.3): the certificate, the log entries as they are (already in the
// bundle's JSON form), and a DSSE envelope over the in-toto statement.
func (a pypiAttestation) sigstoreBundle() ([]byte, bool) {
	vm := a.VerificationMaterial
	if vm.Certificate == "" || a.Envelope.Statement == "" || a.Envelope.Signature == "" || len(vm.TransparencyEntries) == 0 {
		return nil, false
	}
	b := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]string{"rawBytes": vm.Certificate},
			"tlogEntries": vm.TransparencyEntries,
		},
		"dsseEnvelope": map[string]any{
			"payload":     a.Envelope.Statement,
			"payloadType": "application/vnd.in-toto+json",
			"signatures":  []map[string]string{{"sig": a.Envelope.Signature}},
		},
	}
	raw, err := json.Marshal(b)
	return raw, err == nil
}

// verifyCertBundle verifies one keyless (certificate) bundle over an
// artifact digest: the Fulcio chain, at least one log inclusion, an
// observer timestamp (the log's integrated time or a signed timestamp, so
// newer log entries without one still work), the digest, and the
// statement's subject name. publisher, when set, must match the
// certificate's source repository.
func verifyCertBundle(raw []byte, alg string, digest []byte, subject, publisher string) Result {
	tm, err := trusted()
	if err != nil {
		return Result{State: Unknown, Reason: ReasonTrustRootError}
	}
	b, reason := loadBundle(raw)
	if b == nil {
		return Result{State: Unknown, Reason: reason}
	}
	if r := knownCert(b, tm.root); r != "" {
		return Result{State: Unknown, Reason: r}
	}
	if r := knownLogs(b, tm.root); r != "" {
		return Result{State: Unknown, Reason: r}
	}
	v, err := verify.NewVerifier(tm.root, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return Result{State: Unknown, Reason: ReasonTrustRootError}
	}
	res, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest(alg, digest), verify.WithoutIdentitiesUnsafe()))
	if err != nil || res == nil || res.Signature == nil || res.Signature.Certificate == nil {
		return Result{State: Mismatch, Reason: ReasonSignature}
	}
	if !subjectNamed(res, subject, alg, digest) {
		return Result{State: Mismatch, Reason: ReasonSubject}
	}
	c := res.Signature.Certificate
	repo := safeText(strings.TrimSuffix(stripScheme(c.SourceRepositoryURI), ".git"))
	if publisher != "" && !strings.EqualFold(repo, publisher) {
		return Result{State: Mismatch, Reason: ReasonPublisher}
	}
	return Result{State: Verified, Repo: repo, Builder: builderOf(c.Issuer, c.RunnerEnvironment)}
}

// verifyNpmPublish verifies npm's publish record: a bundle signed with the
// registry's own key (the hint names it) and logged in Rekor.
func verifyNpmPublish(raw []byte, digest []byte, subject string) Result {
	tm, err := trusted()
	if err != nil {
		return Result{State: Unknown, Reason: ReasonTrustRootError}
	}
	b, reason := loadBundle(raw)
	if b == nil {
		return Result{State: Unknown, Reason: reason}
	}
	hint := ""
	if pk := b.GetVerificationMaterial().GetPublicKey(); pk != nil {
		hint = pk.GetHint()
	}
	if _, ok := tm.npmKeys[hint]; !ok {
		return Result{State: Unknown, Reason: ReasonUnknownKey}
	}
	if r := knownLogs(b, tm.root); r != "" {
		return Result{State: Unknown, Reason: r}
	}
	keys := root.NewTrustedPublicKeyMaterial(func(id string) (root.TimeConstrainedVerifier, error) {
		k, ok := tm.npmKeys[id]
		if !ok {
			return nil, errUnknownKey
		}
		return k, nil
	})
	v, err := verify.NewVerifier(root.TrustedMaterialCollection{tm.root, keys}, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return Result{State: Unknown, Reason: ReasonTrustRootError}
	}
	res, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha512", digest), verify.WithKey()))
	if err != nil || res == nil {
		return Result{State: Mismatch, Reason: ReasonSignature}
	}
	if !subjectNamed(res, subject, "sha512", digest) {
		return Result{State: Mismatch, Reason: ReasonSubject}
	}
	return Result{State: Verified}
}

// loadBundle parses a bundle; a form this build cannot read is unknown.
func loadBundle(raw []byte) (*bundle.Bundle, string) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, ReasonNoBundle
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return nil, ReasonBadBundle
	}
	return &b, ""
}

// knownLogs returns ReasonUnknownLog when a log entry names a log the trust
// root does not list, so a bundle logged in a newer log reads unknown.
func knownLogs(b *bundle.Bundle, tr *root.TrustedRoot) string {
	entries, err := b.TlogEntries()
	if err != nil {
		return ReasonBadBundle
	}
	logs := tr.RekorLogs()
	for _, e := range entries {
		if _, ok := logs[hex.EncodeToString([]byte(e.LogKeyID()))]; !ok {
			return ReasonUnknownLog
		}
	}
	if len(entries) > 0 && allWithoutIntegratedTime(b) {
		// Newer log entries carry no integrated time: the observer
		// timestamp must come from a timestamp authority the root lists.
		ts, _, err := verify.VerifySignedTimestamp(b, tr)
		if err != nil || len(ts) == 0 {
			return ReasonUnknownTSA
		}
	}
	return ""
}

// allWithoutIntegratedTime reports log entries that carry no integrated
// time (Rekor v2).
func allWithoutIntegratedTime(b *bundle.Bundle) bool {
	for _, e := range b.GetVerificationMaterial().GetTlogEntries() {
		if e.GetIntegratedTime() != 0 {
			return false
		}
	}
	return true
}

// knownCert returns ReasonUnknownCA when the signing certificate was not
// issued by a certificate authority the trust root lists (its authority
// key id matches no listed certificate), so a certificate from a newer
// Fulcio key reads unknown.
func knownCert(b *bundle.Bundle, tr *root.TrustedRoot) string {
	vc, err := b.VerificationContent()
	if err != nil {
		return ReasonBadBundle
	}
	leaf := vc.Certificate()
	if leaf == nil {
		return ReasonBadBundle
	}
	for _, ca := range tr.FulcioCertificateAuthorities() {
		f, ok := ca.(*root.FulcioCertificateAuthority)
		if !ok {
			continue
		}
		for _, c := range append([]*x509.Certificate{f.Root}, f.Intermediates...) {
			if c != nil && len(leaf.AuthorityKeyId) > 0 && bytes.Equal(c.SubjectKeyId, leaf.AuthorityKeyId) {
				return ""
			}
		}
	}
	return ReasonUnknownCA
}

// subjectNamed reports whether the verified statement has a subject named
// name that carries the artifact's digest (empty name: no check).
func subjectNamed(res *verify.VerificationResult, name, alg string, digest []byte) bool {
	if name == "" {
		return true
	}
	if res.Statement == nil {
		return false
	}
	want := hex.EncodeToString(digest)
	for _, s := range res.Statement.GetSubject() {
		n := s.GetName()
		if dec, err := url.PathUnescape(n); err == nil {
			n = dec
		}
		// The subject that names the package must itself carry the
		// digest, not another subject of the same statement.
		if n == name && strings.EqualFold(s.GetDigest()[alg], want) {
			return true
		}
	}
	return false
}

// npmSubject is the subject name npm's attestations use: a package URL with
// the scope's "@" kept decoded (subjectNamed also accepts the encoded form).
func npmSubject(name, version string) string {
	return "pkg:npm/" + name + "@" + version
}

// npmSHA512 decodes a "sha512-<base64>" integrity string (npm may list
// several space-separated hashes; the SHA-512 one is used).
func npmSHA512(integrity string) ([]byte, bool) {
	for _, f := range strings.Fields(integrity) {
		if b64, ok := strings.CutPrefix(f, "sha512-"); ok {
			d, err := base64.StdEncoding.DecodeString(b64)
			if err == nil && len(d) == 64 {
				return d, true
			}
		}
	}
	return nil, false
}

// builderRow maps a certificate issuer to the CI that holds it.
type builderRow struct {
	issuerPrefix string
	name         string
}

// builderTable is THE issuer table, walked top-down. An issuer it does not
// list reads as its host.
var builderTable = []builderRow{
	{"https://token.actions.githubusercontent.com", "GitHub Actions"},
	{"https://gitlab.com", "GitLab CI/CD"},
	{"https://oidc.circleci.com/", "CircleCI"},
	{"https://agent.buildkite.com", "Buildkite"},
	{"https://accounts.google.com", "Google Cloud Build"},
}

// builderOf names the CI from the certificate's issuer.
func builderOf(issuer, runner string) string {
	for _, r := range builderTable {
		if strings.HasPrefix(issuer, r.issuerPrefix) {
			if runner == "self-hosted" {
				return r.name + " (self-hosted runner)"
			}
			return r.name
		}
	}
	if u, err := url.Parse(issuer); err == nil && u.Host != "" {
		return safeText(u.Host)
	}
	return "an unnamed CI"
}

// stripScheme drops "https://" (or any scheme) from a URI.
func stripScheme(s string) string {
	if _, rest, ok := strings.Cut(s, "://"); ok {
		return rest
	}
	return s
}

// safeText keeps a certificate value printable and short: it reaches
// surfaces as plain text.
func safeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("./-_~:@+", r):
			b.WriteRune(r)
		}
		if b.Len() >= 200 {
			break
		}
	}
	return b.String()
}
