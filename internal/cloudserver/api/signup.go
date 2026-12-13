package api

// signup.go: what a person accepts when they create an account, and the
// privacy-minimal sign-up signals (fork F002, T13 gaps 2026-12-06).
//
//   - The sign-up page shows the current documents (signupDocuments, served
//     on /portal/api/auth-config) and its start link carries them back as
//     ?accept=terms:VERSION,privacy:VERSION. The start refuses a list that
//     is not the current one and records it on the auth transaction.
//   - The callback that CREATES an account records the acceptance with it
//     (store.WithSignup, same transaction). A new account without one is
//     refused and the browser is sent to the sign-up page (the acceptance
//     step); an existing account's sign-in records nothing and needs none.
//   - Only while the central billing client is configured
//     (SBCI_CENTRAL_BILLING_URL; nil = off, the default) the callback also
//     queues the sign-up record with the network prefix (an IPv4 /24 or an
//     IPv6 /48 of the trusted client address, edgeClientIP) and a coarse
//     browser family, never the address or the User-Agent, and sends it in
//     the background (CentralBilling.RecordSignup). Sending never blocks or
//     fails a sign-in; a failed send stays queued and is retried at the
//     account's next sign-in, for at most 90 days.

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// CentralBilling is SandHold's central billing service as the API uses it:
// the sign-up record a new account's sign-in queues. The client
// (internal/cloudserver/centralbilling) is private, as SandHold's billing
// API is (operator ruling 2026-12-07); cmd/observer-cloud's private
// centralbilling.go adapts it to this interface, and a build without it
// leaves Options.CentralBilling nil (off).
type CentralBilling interface {
	// RecordSignup sends org's sign-up record: the documents accepted and
	// when, and the optional signals (nil sends none). The service is
	// idempotent, so a retry records nothing twice. A refusal from the
	// service is (errors.As) a *CentralBillingRefusal.
	RecordSignup(ctx context.Context, org string, acceptances []CentralBillingAcceptance, signals *CentralBillingSignals) error
}

// CentralBillingAcceptance is one document version a person accepted at
// sign-up, as the sign-up record carries it.
type CentralBillingAcceptance struct {
	Doc        string // terms, dpa, privacy
	Version    string
	AcceptedAt time.Time
}

// CentralBillingSignals are the privacy-minimal sign-up signals: the network
// prefix only (an IPv4 /24 or an IPv6 /48) and a coarse BROWSER/PLATFORM
// family (chrome/desktop, ...).
type CentralBillingSignals struct {
	NetPrefix string
	UAFamily  string
}

// CentralBillingRefusal is the service refusing a call: the HTTP status it
// answered with, and its refusal, which Error and Unwrap give back as is.
type CentralBillingRefusal struct {
	Status int
	Err    error
}

// Error is the refusal's own message.
func (e *CentralBillingRefusal) Error() string { return e.Err.Error() }

// Unwrap returns the refusal.
func (e *CentralBillingRefusal) Unwrap() error { return e.Err }

// signupDocument is one document a person accepts at sign-up.
type signupDocument struct {
	Doc     string `json:"doc"`
	Version string `json:"version"`
	Title   string `json:"title"`
	URL     string `json:"url"`
}

// signupDocuments are the CURRENT versions a new account accepts. Change a
// version here in the same change as the document it names (the Terms'
// "Last updated" date; the Privacy Policy's "Policy version"). Observer
// publishes no DPA, so none is listed; adding one is one row (doc "dpa").
var signupDocuments = []signupDocument{
	{Doc: "terms", Version: "2026-12-13", Title: "Terms of Service", URL: "https://superbased.app/terms"},
	{Doc: "privacy", Version: "5", Title: "Privacy Policy", URL: "https://superbased.app/privacy"},
}

// signupAcceptParam is the start route's acceptance parameter.
const signupAcceptParam = "accept"

// SignupAccept is the canonical acceptance list of the current documents
// ("terms:2026-12-13,privacy:5"): what the sign-up page sends back.
func SignupAccept() string {
	parts := make([]string, len(signupDocuments))
	for i, d := range signupDocuments {
		parts[i] = d.Doc + ":" + d.Version
	}
	return strings.Join(parts, ",")
}

// parseSignupAccept reads the start route's accept: absent is "" (none);
// exactly one value equal to the current list is that list; anything else
// (an old list, a repeated or empty parameter) is refused.
func parseSignupAccept(q url.Values) (string, bool) {
	vs, present := q[signupAcceptParam]
	if !present {
		return "", true
	}
	if len(vs) != 1 || vs[0] != SignupAccept() {
		return "", false
	}
	return vs[0], true
}

// signupAcceptances turns a recorded list back into the store's rows.
func signupAcceptances(list string) []store.SignupAcceptance {
	if list == "" {
		return nil
	}
	var out []store.SignupAcceptance
	for _, p := range strings.Split(list, ",") {
		doc, ver, ok := strings.Cut(p, ":")
		if !ok {
			return nil
		}
		out = append(out, store.SignupAcceptance{Doc: doc, Version: ver})
	}
	return out
}

// signupNetPrefix is the network of a client address: its IPv4 /24, or
// its IPv6 /48 (an IPv4-mapped IPv6 address is its IPv4). Never finer.
func signupNetPrefix(ip string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

// uaBrowsers is the browser table, walked top-down: the first row whose
// marker the User-Agent contains names the family. Order matters: Edge,
// Opera and Samsung Internet also say "Chrome", Chrome also says "Safari".
var uaBrowsers = []struct{ marker, family string }{
	{"edg/", "edge"},
	{"edga/", "edge"},
	{"edgios/", "edge"},
	{"opr/", "opera"},
	{"opera", "opera"},
	{"samsungbrowser/", "samsung"},
	{"firefox/", "firefox"},
	{"fxios/", "firefox"},
	{"chrome/", "chrome"},
	{"crios/", "chrome"},
	{"chromium/", "chrome"},
	{"safari/", "safari"},
	{"curl/", "cli"},
	{"wget/", "cli"},
	{"go-http-client/", "cli"},
	{"python-requests/", "cli"},
	{"httpie/", "cli"},
	{"node-fetch", "cli"},
	{"okhttp/", "cli"},
}

// uaPlatforms is the platform table, walked the same way.
var uaPlatforms = []struct{ marker, platform string }{
	{"mobile", "mobile"},
	{"android", "mobile"},
	{"iphone", "mobile"},
	{"ipad", "mobile"},
	{"windows", "desktop"},
	{"macintosh", "desktop"},
	{"x11", "desktop"},
	{"linux", "desktop"},
	{"cros", "desktop"},
}

// signupUAFamily is the coarse BROWSER/PLATFORM family of a User-Agent
// (the closed vocabulary of the billing contract). The UA itself is never
// kept.
func signupUAFamily(ua string) string {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" {
		return "unknown/unknown"
	}
	browser := "other"
	for _, b := range uaBrowsers {
		if strings.Contains(ua, b.marker) {
			browser = b.family
			break
		}
	}
	platform := "unknown"
	for _, p := range uaPlatforms {
		if strings.Contains(ua, p.marker) {
			platform = p.platform
			break
		}
	}
	return browser + "/" + platform
}

// signupRecordFor is the record the callback hands PortalLogin: the
// transaction's acceptance, and, only while central billing is on, the
// queue flag and the signals (nil when the transaction carried none).
func (s *Server) signupRecordFor(r *http.Request, txn store.AuthTransaction) *store.SignupRecord {
	acc := signupAcceptances(txn.SignupAccept)
	if len(acc) == 0 {
		return nil
	}
	rec := &store.SignupRecord{Acceptances: acc, AcceptedAt: txn.SignupAcceptedAt}
	if rec.AcceptedAt.IsZero() {
		rec.AcceptedAt = s.now()
	}
	if s.centralBilling == nil {
		return rec // the flag is off: no prefix is computed or kept
	}
	rec.QueueBilling = true
	if ip, err := edgeClientIP(r); err == nil {
		if p, ok := signupNetPrefix(ip); ok {
			rec.NetPrefix = p
			rec.UAFamily = signupUAFamily(r.UserAgent())
		}
	}
	return rec
}

// signupRecordForAccept is the record a CLI exchange hands the store: the
// acceptance it carried (nil when none), with the signals only while
// central billing is on, as signupRecordFor does for a browser.
func (s *Server) signupRecordForAccept(r *http.Request, accept string) *store.SignupRecord {
	return s.signupRecordFor(r, store.AuthTransaction{SignupAccept: accept, SignupAcceptedAt: s.now()})
}

// signupRequiredBody is a CLI exchange's refusal to create an account
// without the acceptance: the error body plus the documents and the list
// to send back (as auth-config gives them), so the CLI can show them and
// ask (internal/cloudclient SignupRequiredError).
type signupRequiredBody struct {
	Error           string           `json:"error"`
	Code            string           `json:"code"`
	SignupAccept    string           `json:"signup_accept"`
	SignupDocuments []signupDocument `json:"signup_documents"`
}

// signupDocumentsText names the current documents with their versions and
// addresses, for a CLI that must show them.
func signupDocumentsText() string {
	parts := make([]string, len(signupDocuments))
	for i, d := range signupDocuments {
		parts[i] = d.Title + " (" + d.Version + ", " + d.URL + ")"
	}
	return strings.Join(parts, " and ")
}

// signupAcceptanceRefused sends a browser whose sign-in would create an
// account without the acceptance to the sign-up page (it explains and
// offers "Create an account" with the documents); other callers get 403.
func signupAcceptanceRefused(w http.ResponseWriter, r *http.Request, returnTo string) {
	if acceptsHTML(r) {
		q := url.Values{portalSignInErrorParam: {"acceptance_required"}}
		if returnTo != "" && returnTo != defaultPortalReturnTo {
			q.Set("return_to", returnTo)
		}
		http.Redirect(w, r, defaultPortalReturnTo+"sign-up?"+q.Encode(), http.StatusSeeOther)
		return
	}
	writeErr(w, http.StatusForbidden, "acceptance_required",
		"creating an account needs the Terms and Privacy Policy accepted: start from the sign-up page")
}

// signupSendTimeout bounds one background send.
const signupSendTimeout = 20 * time.Second

// sendSignupAfterSignIn sends the account's queued sign-up record, if any,
// in the background: only while central billing is on. The org is the
// account's personal org (made here when the server makes it at sign-in;
// otherwise the record waits for it). Errors are logged; a refusal of the
// record itself (signupRefusalDrops) drops it, anything else keeps it for
// the next sign-in.
func (s *Server) sendSignupAfterSignIn(accountID string) {
	if s.centralBilling == nil || accountID == "" || s.store == nil {
		return
	}
	s.background.Add(1)
	go func() {
		defer s.background.Done()
		ctx, cancel := context.WithTimeout(context.Background(), signupSendTimeout)
		defer cancel()
		if err := s.sendSignup(ctx, accountID); err != nil {
			s.log.Error("cloudserver/api: send sign-up record to central billing", "err", err)
		}
	}()
}

// signupRefusalDrops lists the statuses at which central billing refused
// the record itself (its contract's api-signup-refused: 400 bad_signal), so
// sending the same record again can only fail again and it is dropped.
// Every other refusal keeps the record for the next sign-in: 401 or 403 (a
// key or permission set up wrong), 404 or 405 (a wrong base URL), 408 or
// 429 (load), a 3xx (the client follows no redirect) and 5xx. The 90-day
// retention (SignupSignalRetention, the hourly sweeper) drops it in the end.
var signupRefusalDrops = map[int]bool{
	http.StatusBadRequest:          true,
	http.StatusUnprocessableEntity: true,
}

func (s *Server) sendSignup(ctx context.Context, accountID string) error {
	rec, ok, err := s.store.PendingSignupRecord(ctx, accountID, s.now())
	if err != nil || !ok {
		return err
	}
	org, err := s.store.PersonalOrg(ctx, accountID)
	if errors.Is(err, store.ErrNotFound) && s.ensurePersonalOnSignIn {
		org, _, err = s.store.EnsurePersonalOrg(ctx, accountID, s.tenantDomain)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil // no personal org yet: the record waits
	}
	if err != nil {
		return err
	}
	acc := make([]CentralBillingAcceptance, len(rec.Acceptances))
	for i, a := range rec.Acceptances {
		acc[i] = CentralBillingAcceptance{Doc: a.Doc, Version: a.Version, AcceptedAt: a.AcceptedAt.UTC()}
	}
	var sig *CentralBillingSignals
	if rec.NetPrefix != "" {
		sig = &CentralBillingSignals{NetPrefix: rec.NetPrefix, UAFamily: rec.UAFamily}
	}
	err = s.centralBilling.RecordSignup(ctx, org.OrgID, acc, sig)
	var refused *CentralBillingRefusal
	if err != nil && !(errors.As(err, &refused) && signupRefusalDrops[refused.Status]) {
		return err // kept: retried at the next sign-in
	}
	if cerr := s.store.ClearSignupRecord(ctx, accountID); cerr != nil {
		return cerr
	}
	if err != nil {
		return err // refused for good: dropped, and logged
	}
	s.audit(ctx, accountID, "signup_record_sent")
	return nil
}
