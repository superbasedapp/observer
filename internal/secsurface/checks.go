package secsurface

import (
	"crypto/tls"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secdast"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// The engine names a domain run records under. Each closes only its own
// findings (secsubject.Stale reads the driver), so a run that skipped the
// nuclei ticks never closes a nuclei finding.
const (
	// Driver is Observer's own checks: DNS, TLS and the HTTP check table
	// shared with internal/secdast.
	Driver = "surface"
	// Version is the own checks' rule pack version.
	Version = "1"
)

// Hit is one check that fired on one host. Evidence states facts (a status,
// a header name, a date), never a page body.
type Hit struct {
	Check    string `json:"check"`
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Path     string `json:"path,omitempty"`
	Key      string `json:"key,omitempty"`
	Evidence string `json:"evidence"`
	// Driver is the engine that reported it (Driver, or a nuclei tick's).
	Driver string `json:"driver"`
	// Severity, Title and Ref are set for nuclei hits (from the template);
	// own checks read them from their table row.
	Severity policy.FindingSeverity `json:"severity,omitempty"`
	Title    string                 `json:"title,omitempty"`
	Ref      string                 `json:"ref,omitempty"`
}

// Location is the hit's place: host:port/path, or the host alone for a DNS
// check.
func (h Hit) Location() string {
	if h.Port == 0 {
		return h.Host
	}
	p := h.Path
	if p == "" {
		p = "/"
	}
	return h.Host + ":" + strconv.Itoa(h.Port) + p
}

// check is one of Observer's own DNS and TLS checks.
type check struct {
	id         string
	title      string
	severity   policy.FindingSeverity
	confidence policy.FindingConfidence
	cwe        []string
	message    string
	fix        string
}

var ownChecks = []check{
	{
		id: "surface.tls.expired", title: "Certificate expired", severity: policy.FindingSeverityHigh, confidence: policy.FindingConfidenceHigh, cwe: []string{"CWE-298"},
		message: "The certificate this host serves has expired; browsers refuse the site and clients that skip the check can be intercepted.",
		fix:     "Renew the certificate (or fix the automatic renewal) and reload the server.",
	},
	{
		id: "surface.tls.not-yet-valid", title: "Certificate not valid yet", severity: policy.FindingSeverityMedium, confidence: policy.FindingConfidenceHigh, cwe: []string{"CWE-298"},
		message: "The certificate this host serves starts in the future.",
		fix:     "Check the server's clock and the certificate's dates.",
	},
	{
		id: "surface.tls.expiring", title: "Certificate expires within 14 days", severity: policy.FindingSeverityLow, confidence: policy.FindingConfidenceHigh, cwe: []string{"CWE-298"},
		message: "The certificate this host serves expires within 14 days.",
		fix:     "Renew it now, or check that automatic renewal is running.",
	},
	{
		id: "surface.tls.name-mismatch", title: "Certificate does not name the host", severity: policy.FindingSeverityMedium, confidence: policy.FindingConfidenceHigh, cwe: []string{"CWE-297"},
		message: "The certificate this host serves does not cover its name, so browsers refuse it.",
		fix:     "Serve a certificate that names this host (or a wildcard that covers it).",
	},
	{
		id: "surface.tls.untrusted", title: "Certificate not from a trusted issuer", severity: policy.FindingSeverityMedium, confidence: policy.FindingConfidenceMedium, cwe: []string{"CWE-295"},
		message: "The certificate chain does not lead to a publicly trusted issuer (self-signed, a private issuer or a missing intermediate).",
		fix:     "Serve a certificate from a public issuer with its full chain.",
	},
	{
		id: "surface.tls.old-version", title: "TLS 1.0 or 1.1 accepted", severity: policy.FindingSeverityMedium, confidence: policy.FindingConfidenceHigh, cwe: []string{"CWE-327"},
		message: "The host still accepts TLS 1.0 or 1.1, which are retired.",
		fix:     "Allow TLS 1.2 and 1.3 only.",
	},
	{
		id: "surface.dns.dangling", title: "Name points at a third-party service that no longer answers", severity: policy.FindingSeverityHigh, confidence: policy.FindingConfidenceMedium, cwe: []string{"CWE-350"},
		message: "The host's DNS points at a name on a third-party service that does not resolve; whoever claims that name on the service could serve content on your host.",
		fix:     "Remove the DNS record, or claim the name on the service again.",
	},
}

func ownCheck(id string) (check, bool) {
	for _, c := range ownChecks {
		if c.id == id {
			return c, true
		}
	}
	return check{}, false
}

// expiringWithin is how close an expiry turns into a finding.
const expiringWithin = 14 * 24 * time.Hour

// CertFacts are what a TLS handshake showed. The net layer fills them; the
// checks read only these.
type CertFacts struct {
	// Version is the negotiated TLS version.
	Version uint16 `json:"version"`
	// NotBefore and NotAfter are the leaf certificate's dates.
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// Names are the leaf's DNS names, lowercase.
	Names []string `json:"names,omitempty"`
	// Issuer is the leaf issuer's common name or organization.
	Issuer string `json:"issuer,omitempty"`
	// NameMatches: the leaf covers the host.
	NameMatches bool `json:"name_matches"`
	// Trusted: the chain verifies against the system roots (dates set
	// aside, which the date checks report).
	Trusted bool `json:"trusted"`
	// OldTLS: a handshake capped at TLS 1.1 succeeded. OldTLSChecked says
	// the handshake was tried.
	OldTLS        bool `json:"old_tls,omitempty"`
	OldTLSChecked bool `json:"old_tls_checked,omitempty"`
}

// TLSHits are the TLS checks over one port's facts.
func TLSHits(host string, port int, c CertFacts, now time.Time) []Hit {
	var out []Hit
	add := func(id, ev string) {
		out = append(out, Hit{Check: id, Host: host, Port: port, Path: "/", Evidence: ev, Driver: Driver})
	}
	switch {
	case !c.NotAfter.IsZero() && now.After(c.NotAfter):
		add("surface.tls.expired", "expired "+c.NotAfter.UTC().Format("2006-01-02")+" (issuer "+c.Issuer+")")
	case !c.NotBefore.IsZero() && now.Before(c.NotBefore):
		add("surface.tls.not-yet-valid", "valid from "+c.NotBefore.UTC().Format("2006-01-02"))
	case !c.NotAfter.IsZero() && c.NotAfter.Sub(now) < expiringWithin:
		add("surface.tls.expiring", "expires "+c.NotAfter.UTC().Format("2006-01-02"))
	}
	if !c.NameMatches {
		add("surface.tls.name-mismatch", fmt.Sprintf("certificate names %d other name(s)", len(c.Names)))
	}
	if !c.Trusted {
		add("surface.tls.untrusted", "issuer "+c.Issuer)
	}
	if c.OldTLSChecked && c.OldTLS {
		add("surface.tls.old-version", "a TLS 1.1 handshake succeeded")
	}
	return out
}

// TLSVersionName names a TLS version for a page.
func TLSVersionName(v uint16) string {
	if v == 0 {
		return ""
	}
	return tls.VersionName(v)
}

// FromDAST turns the shared HTTP check table's hits into a host's hits.
func FromDAST(host string, port int, hits []secdast.Hit) []Hit {
	out := make([]Hit, 0, len(hits))
	for _, h := range hits {
		out = append(out, Hit{Check: h.Check, Host: host, Port: port, Path: h.Path, Key: h.Key, Evidence: h.Evidence, Driver: Driver})
	}
	return out
}

// Findings converts a run's hits for one engine into the shared finding
// shape: category misconfiguration, scope manual, located at
// host:port/path, flag only. The local key carries the domain, the rule and
// the location, so the same check on two hosts differs.
func Findings(domain, driver string, hits []Hit, now time.Time, redact func(string) string) []secfinding.Finding {
	out := make([]secfinding.Finding, 0, len(hits))
	for _, h := range hits {
		if h.Driver != driver {
			continue
		}
		f := secfinding.Finding{
			Category:   policy.FindingMisconfiguration,
			Scope:      policy.FindingScopeManual,
			Baseline:   policy.FindingBaselineUnknown,
			Status:     policy.FindingStatusOpen,
			FirstSeen:  now.UTC(),
			LastSeen:   now.UTC(),
			Engine:     secfinding.Engine{Driver: driver, DriverVersion: Version},
			Rule:       secfinding.Rule{ID: h.Check, Version: Version, Pack: driver, PackVersion: Version},
			Confidence: policy.FindingConfidenceMedium,
		}
		if c, ok := ownCheck(h.Check); ok {
			f.Severity, f.Confidence, f.Message, f.FixHint = c.severity, c.confidence, c.title+": "+c.message, c.fix
			f.References = secfinding.References{CWE: append([]string(nil), c.cwe...)}
		} else if row, ok := secdast.CheckByID(h.Check); ok {
			f.Severity, f.Confidence, f.Message, f.FixHint = row.Severity, row.Confidence, row.Title+": "+row.Message, row.FixHint
			f.References = secfinding.References{CWE: append([]string(nil), row.CWE...)}
		} else {
			f.Severity = h.Severity
			if f.Severity == "" {
				f.Severity = policy.FindingSeverityInfo
			}
			f.Message = h.Title
			if h.Ref != "" {
				f.Message += " (" + h.Ref + ")"
			}
			f.FixHint = "See the template's references; check whether the exposure is intended."
		}
		loc := h.Location()
		f.Location = secfinding.Location{RelPath: loc}
		ev := h.Evidence
		if redact != nil {
			ev = redact(ev)
		}
		ev = secfinding.Clip(loc+": "+ev, secfinding.MaxEvidence)
		f.EvidenceRedacted = ev
		f.EvidenceHash = secfinding.EvidenceHash(ev)
		f.LocalKey = secfinding.LocalKey("surface:"+domain, h.Check, secfinding.TextIdentity(loc+"\x00"+h.Key))
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LocalKey < out[j].LocalKey })
	return out
}
