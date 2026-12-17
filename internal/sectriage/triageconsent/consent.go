package triageconsent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/sectriage"
)

// Version is bumped when Text changes materially; an older record reads
// not accepted.
const Version = 1

// File is the record's name in the security directory.
const File = "triage-consent.json"

// macDomain separates this record's MAC from every other use of the
// posture key.
const macDomain = "sbo-triage-consent-v1"

// Surfaces are the places that may record the accept.
var Surfaces = map[string]bool{"dashboard": true, "cli": true}

// Endpoint is the address shown for baseURL: scheme, host and path, never
// a user name, password, query or fragment.
func Endpoint(baseURL string) string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(baseURL)
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/")
}

// hostingWords says where a hosting label puts the code.
var hostingWords = map[string]string{
	"local":      "a model on this machine; the code does not leave it",
	"aggregator": "a model routing service on the internet",
	"provider":   "a model provider on the internet",
	"private":    "a server you configured that is not on this machine",
}

// Text is what the person accepts for model at baseURL (hosting is the
// judge's hosting label).
func Text(model, baseURL, hosting string) string {
	where := hostingWords[hosting]
	if where == "" {
		where = "a server that is not on this machine"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Sorting sends code from your project to a model. Model: %s. Where the code goes: %s (%s). ", model, Endpoint(baseURL), where)
	fmt.Fprintf(&b, "What is sent, for each open code, configuration or infrastructure finding in the project you sort: the rule's id, message, category and severity, the file path and line, and the %d lines above and below that line, "+
		"each line passed through Observer's secret scrubber first; a line that holds a secret finding is withheld, and a window holding what looks like a secret across several lines is not sent. ", sectriage.Radius)
	b.WriteString("Secret findings are never sent. ")
	if hosting != "local" {
		b.WriteString("A model that is not on this machine also gets the judge's size cap and secret redaction, and a project whose code an organization owns, or whose owner is not known, is never sent to it. ")
	}
	b.WriteString("The model answers likely real, likely false or cannot tell, with a line and a reason; an answer in any other form, or pointing outside the lines it was shown, counts as cannot tell. ")
	b.WriteString("Observer uses the answer only to order the list: it never closes, hides or downgrades a finding, and the list always says which findings were not sorted. ")
	b.WriteString("Each run starts only when you start it, on one project. Changing the model or its address turns sorting off until you accept again.")
	return b.String()
}

// Consent is the node's record of the accept.
type Consent struct {
	Version    int       `json:"version"`
	AcceptedAt time.Time `json:"accepted_at"`
	Surface    string    `json:"surface"`
	By         string    `json:"by,omitempty"`
	// Model and Endpoint are what the accept was given for.
	Model    string `json:"model"`
	Endpoint string `json:"endpoint"`
	MAC      string `json:"mac,omitempty"`
	// Verified is set only by Read (the MAC verified) and Record.
	Verified bool `json:"-"`
}

// canonical is the MAC input: every field but the MAC, in a fixed order.
func (c Consent) canonical() []byte {
	var b bytes.Buffer
	for _, s := range []string{
		strconv.Itoa(c.Version), c.AcceptedAt.UTC().Format(time.RFC3339Nano),
		strconv.Quote(c.Surface), strconv.Quote(c.By), strconv.Quote(c.Model), strconv.Quote(c.Endpoint),
	} {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// AcceptedFor reports whether c is a verified record of the current text
// for model at baseURL.
func (c Consent) AcceptedFor(model, baseURL string) bool {
	return c.Verified && c.Version >= Version && !c.AcceptedAt.IsZero() && Surfaces[c.Surface] &&
		model != "" && c.Model == model && c.Endpoint == Endpoint(baseURL)
}

// Read reads the record in securityDir and verifies its MAC under key;
// anything missing, unreadable or unverified reads not accepted.
func Read(securityDir string, key []byte) Consent {
	if securityDir == "" {
		return Consent{}
	}
	f, err := os.Open(filepath.Join(securityDir, File))
	if err != nil {
		return Consent{}
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) == 0 || len(b) > 4096 {
		return Consent{}
	}
	var c Consent
	if json.Unmarshal(b, &c) != nil {
		return Consent{}
	}
	c.Verified = len(key) > 0 && guardposture.VerifyRecordMAC(macDomain, c.canonical(), key, c.MAC)
	return c
}

// Record records the accept for model at baseURL, given on surface by the
// account by at at, signed under key, atomically (0600, directory 0700).
func Record(securityDir, surface, by, model, baseURL string, at time.Time, key []byte) (Consent, error) {
	switch {
	case securityDir == "":
		return Consent{}, errors.New("triageconsent.Record: no security directory")
	case !Surfaces[surface] || at.IsZero():
		return Consent{}, errors.New("triageconsent.Record: an accepting surface and a time are required")
	case model == "" || baseURL == "":
		return Consent{}, errors.New("triageconsent.Record: no model is configured")
	case len(key) == 0:
		return Consent{}, errors.New("triageconsent.Record: no signing key")
	}
	if len(by) > 128 {
		by = by[:128]
	}
	c := Consent{Version: Version, AcceptedAt: at.UTC(), Surface: surface, By: by, Model: model, Endpoint: Endpoint(baseURL)}
	c.MAC = guardposture.RecordMAC(macDomain, c.canonical(), key)
	b, err := json.Marshal(c)
	if err != nil {
		return Consent{}, fmt.Errorf("triageconsent.Record: %w", err)
	}
	if err := writeAtomic(securityDir, File, b); err != nil {
		return Consent{}, fmt.Errorf("triageconsent.Record: %w", err)
	}
	c.Verified = true
	return c, nil
}

// Revoke removes the record: sorting is off until the next accept.
func Revoke(securityDir string) error {
	if securityDir == "" {
		return nil
	}
	if err := os.Remove(filepath.Join(securityDir, File)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("triageconsent.Revoke: %w", err)
	}
	return nil
}

// writeAtomic writes b to dir/name through a temporary file (0600).
func writeAtomic(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+name+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmpName, 0o600)
	}
	if werr == nil {
		werr = os.Rename(tmpName, filepath.Join(dir, name))
	}
	if werr != nil {
		_ = os.Remove(tmpName)
	}
	return werr
}
