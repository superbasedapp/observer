package secsubject

import (
	"errors"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// Kind is a subject's kind.
type Kind string

// The kinds (the kinds table below is their one description).
const (
	KindImage  Kind = "image"
	KindHost   Kind = "host"
	KindCloud  Kind = "cloud"
	KindDomain Kind = "domain"
)

// The pages a kind's findings are shown on.
const (
	// PageCode is the Code security page (a container image is built from
	// a repository's Dockerfile).
	PageCode = "code"
	// PageInfrastructure is the Infrastructure security page.
	PageInfrastructure = "infrastructure"
)

// KindInfo is one row of the kinds table.
type KindInfo struct {
	Kind Kind `json:"kind"`
	// Noun is the kind in words ("host").
	Noun string `json:"noun"`
	// Page is where the kind's findings are listed (PageCode or
	// PageInfrastructure).
	Page string `json:"page"`
	// Available: a component in this build can produce the kind's
	// findings. A kind that is not available is listed and says so; it is
	// never shown as clean.
	Available bool `json:"available"`
}

// kinds is the kinds table. A new component adds its row (and flips
// Available when it lands); nothing else here changes.
var kinds = []KindInfo{
	{Kind: KindImage, Noun: "container image", Page: PageCode, Available: true},
	{Kind: KindHost, Noun: "host", Page: PageInfrastructure, Available: true},
	{Kind: KindCloud, Noun: "cloud account", Page: PageInfrastructure, Available: true},
	{Kind: KindDomain, Noun: "domain", Page: PageInfrastructure, Available: true},
}

// Kinds returns the kinds table in order.
func Kinds() []KindInfo { return append([]KindInfo(nil), kinds...) }

// Info returns a kind's row.
func Info(k Kind) (KindInfo, bool) {
	for _, r := range kinds {
		if r.Kind == k {
			return r, true
		}
	}
	return KindInfo{}, false
}

// OnPage returns the kinds listed on a page, in table order.
func OnPage(page string) []Kind {
	var out []Kind
	for _, r := range kinds {
		if r.Page == page {
			out = append(out, r.Kind)
		}
	}
	return out
}

// Strings is ks as strings (a store filter's values).
func Strings(ks []Kind) []string {
	out := make([]string, 0, len(ks))
	for _, k := range ks {
		out = append(out, string(k))
	}
	return out
}

// Subject is one thing a component scans that is not a repository.
type Subject struct {
	Kind Kind
	// ID is stable for the thing (an image digest, a hash of a host's
	// machine id): the key is built from it, so it must not change between
	// scans of the same thing.
	ID string
	// Label is the name a person gave or recognizes (an SSH alias, a host
	// name, an image file name). It is shown on the machine, and reaches the
	// organization only under the full-content rule.
	Label string
	// Settings are how the subject was reached (the SSH alias, the folder),
	// kept on the machine so a person can scan it again. Never on the wire.
	Settings map[string]string
}

// Bounds of a subject's strings.
const (
	MaxIDLen      = 200
	MaxLabelLen   = 200
	MaxSettings   = 16
	MaxSettingLen = 512
)

// ErrInvalid is a subject the seam refuses.
var ErrInvalid = errors.New("secsubject: invalid subject")

// Key is the string a scan passes as secscan.Target.ProjectRoot.
func (s Subject) Key() string { return string(s.Kind) + ":" + s.ID }

// Validate refuses an unknown kind, an empty or oversized id, an id with
// control characters, and an oversized label or settings.
func (s Subject) Validate() error {
	if _, ok := Info(s.Kind); !ok {
		return ErrInvalid
	}
	if s.ID == "" || len(s.ID) > MaxIDLen || !printable(s.ID) {
		return ErrInvalid
	}
	if len(s.Label) > MaxLabelLen*4 || len(s.Settings) > MaxSettings {
		return ErrInvalid
	}
	for k, v := range s.Settings {
		if k == "" || len(k) > 64 || len(v) > MaxSettingLen {
			return ErrInvalid
		}
	}
	return nil
}

// CleanLabel bounds a label: control characters dropped, spaces folded,
// at most MaxLabelLen characters. An empty result falls back to the kind's
// noun.
func CleanLabel(k Kind, label string) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range label {
		if r == utf8.RuneError || unicode.IsControl(r) {
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
			n++
		}
		if n >= MaxLabelLen {
			break
		}
		b.WriteRune(r)
		n++
	}
	if b.Len() == 0 {
		if info, ok := Info(k); ok {
			return info.Noun
		}
	}
	return b.String()
}

func printable(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// KindOfKey returns the kind a key names ("host:..." is KindHost).
func KindOfKey(key string) (Kind, bool) {
	k, _, ok := strings.Cut(key, ":")
	if !ok {
		return "", false
	}
	if _, known := Info(Kind(k)); !known {
		return "", false
	}
	return Kind(k), true
}

// Complete reports whether a run checked the whole subject, so its silence
// about an older finding proves the finding gone: the run finished (clean
// or findings), was not truncated, skipped nothing and left no part
// unscanned. A partial run (a not-scanned release, a gap, a cap reached)
// closes nothing.
func Complete(cov secscan.Coverage) bool {
	switch cov.Outcome {
	case secscan.OutcomeClean, secscan.OutcomeFindings:
	default:
		return false
	}
	return !cov.Truncated && len(cov.Skipped) == 0
}

// StaleIn is Stale for a run that names the parts it checked in full
// (secscan.Coverage.Scanned: a dependency run's ecosystems, the image
// scan's pattern): only an open finding whose part (partOf) the run checked
// in full may close. A part the run did not name proves nothing.
func StaleIn(open []secfinding.Finding, driver string, reported []secfinding.Finding, scanned []string, partOf func(secfinding.Finding) string) []string {
	in := make(map[string]bool, len(scanned))
	for _, p := range scanned {
		in[p] = true
	}
	keep := open[:0:0]
	for _, f := range open {
		if p := partOf(f); p != "" && in[p] {
			keep = append(keep, f)
		}
	}
	return Stale(keep, driver, reported)
}

// PartsComplete reports whether a run that names its parts (Scanned) may
// close the stale findings of those parts: it finished (an unknown outcome
// too, since a part it names was still checked in full) and was not
// truncated.
func PartsComplete(cov secscan.Coverage) bool {
	switch cov.Outcome {
	case secscan.OutcomeClean, secscan.OutcomeFindings, secscan.OutcomeUnknown:
	default:
		return false
	}
	return !cov.Truncated && len(cov.Scanned) > 0
}

// Stale returns the ids of the subject's open findings of driver that a
// complete run did not report again (by local key), sorted. The caller
// passes only the subject's own open findings; a run that is not Complete
// must not call it.
func Stale(open []secfinding.Finding, driver string, reported []secfinding.Finding) []string {
	seen := make(map[string]bool, len(reported))
	for _, f := range reported {
		seen[f.LocalKey] = true
	}
	var out []string
	for _, f := range open {
		if f.ID == "" || f.Status != policy.FindingStatusOpen || f.Engine.Driver != driver {
			continue
		}
		if !seen[f.LocalKey] {
			out = append(out, f.ID)
		}
	}
	sort.Strings(out)
	return out
}
