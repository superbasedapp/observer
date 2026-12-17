package seccloud

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsubject"
)

// ComponentID is the component that owns cloud posture checks.
const ComponentID = "security.cloud"

// Driver is the finding driver name of a Prowler result.
const Driver = "prowler"

// Engine is what reads a cloud's settings: Prowler, or Observer's own
// read-only checker (internal/seccloudapi) for a cloud Prowler does not
// cover.
type Engine string

// The engines.
const (
	EngineProwler  Engine = "prowler"
	EngineObserver Engine = "observer"
)

// Provider is a cloud a scan reads.
type Provider string

// The providers.
const (
	AWS   Provider = "aws"
	Azure Provider = "azure"
	GCP   Provider = "gcp"
	// OCI is Oracle Cloud, read by Prowler's own oraclecloud provider.
	OCI Provider = "oraclecloud"
	// Hetzner, Scaleway and OVH are read by Observer's own checker.
	Hetzner  Provider = "hetzner"
	Scaleway Provider = "scaleway"
	OVH      Provider = "ovh"
)

// ProviderInfo is one row of the provider table: how an account of the
// cloud is named, which login Prowler uses for it, and the basic read-only
// roles a person grants. Everything a scan passes Prowler comes from here.
type ProviderInfo struct {
	Provider Provider `json:"provider"`
	// Name is the cloud's name in words.
	Name string `json:"name"`
	// AccountWord names an account of this cloud ("account", "subscription",
	// "project").
	AccountWord string `json:"account_word"`
	// Login says, in words, which of the person's own logins Prowler uses.
	Login string `json:"login"`
	// Roles are the basic read-only roles the scan expects.
	Roles string `json:"roles"`
	// NeedsProfile: the account is reached by a named profile (AWS, Oracle
	// Cloud). ProfileOptional: a profile may be named; without one the
	// command line's active one is used.
	NeedsProfile    bool `json:"needs_profile"`
	ProfileOptional bool `json:"profile_optional,omitempty"`
	// ProfileWord names what the profile is ("profile in your own AWS
	// config", "hcloud context").
	ProfileWord string `json:"profile_word,omitempty"`
	// Engine reads the account: Prowler or Observer's own checker.
	Engine Engine `json:"engine"`
	// StandIn: a local stand-in endpoint on this machine may be named, for
	// a test without a real account.
	StandIn bool `json:"stand_in,omitempty"`

	valid *regexp.Regexp
	// authArgs are the login arguments, the account's own value last.
	authArgs func(a Account) []string
}

var (
	awsAccountRe = regexp.MustCompile(`^[0-9]{12}$`)
	azureSubRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	gcpProjectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// An Oracle Cloud tenancy OCID (ocid1.tenancy.<realm>..<unique id>).
	ociTenancyRe = regexp.MustCompile(`^ocid1\.tenancy\.oc[0-9]{1,3}\.\.[a-z0-9]{20,120}$`)
	// A Hetzner Cloud project's number, from the Console's address
	// (console.hetzner.cloud/projects/<number>).
	hetznerProjectRe = regexp.MustCompile(`^[0-9]{1,12}$`)
	// A Scaleway Project id (a UUID).
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// An OVHcloud account's NIC handle (xx12345-ovh); the check compares it
	// with the account the key signs in to (GET /me) before reading.
	ovhNicRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,40}$`)
	profileRe     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+=,@-]{0,63}$`)
	serviceNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,40}$`)
)

// providers is the provider table (one row per cloud).
var providers = []ProviderInfo{
	{
		Provider: AWS, Name: "Amazon Web Services", AccountWord: "account",
		Login:        "the named profile in your own AWS config (~/.aws); Observer passes only its name",
		Roles:        "the AWS managed policies SecurityAudit and ViewOnlyAccess",
		NeedsProfile: true, ProfileWord: "profile in your own AWS config", Engine: EngineProwler, StandIn: true,
		valid:    awsAccountRe,
		authArgs: func(a Account) []string { return []string{"--profile", a.Profile} },
	},
	{
		Provider: Azure, Name: "Microsoft Azure", AccountWord: "subscription",
		Login:    "your own Azure CLI login (az login)",
		Roles:    "the Reader role on the subscription",
		Engine:   EngineProwler,
		valid:    azureSubRe,
		authArgs: func(a Account) []string { return []string{"--az-cli-auth", "--subscription-ids", a.ID} },
	},
	{
		Provider: GCP, Name: "Google Cloud", AccountWord: "project",
		Login:    "your own Google Cloud application default login (gcloud auth application-default login)",
		Roles:    "the Viewer and Service Usage Consumer roles, and storage.buckets.getIamPolicy",
		Engine:   EngineProwler,
		valid:    gcpProjectRe,
		authArgs: func(a Account) []string { return []string{"--project-ids", a.ID} },
	},
	{
		// Prowler's own oraclecloud provider (5.55.0), which signs in with an
		// API-key profile of the OCI CLI config. The policy statements are
		// Prowler's documented read-only ones (inspect and read verbs only).
		Provider: OCI, Name: "Oracle Cloud", AccountWord: "tenancy",
		Login:        "the named API-key profile in your own OCI CLI config (~/.oci/config); Observer passes only its name",
		Roles:        "a group policy with only the inspect and read verbs: inspect all-resources, read all-resources, read audit-events, read cloud-guard-config, read cloud-guard-problems and read cloud-guard-targets in tenancy",
		NeedsProfile: true, ProfileWord: "profile in your own OCI CLI config", Engine: EngineProwler,
		valid:    ociTenancyRe,
		authArgs: func(a Account) []string { return []string{"--profile", a.Profile} },
	},
	{
		Provider: Hetzner, Name: "Hetzner Cloud", AccountWord: "project",
		Login:           "the token of a context in your own hcloud command line config (hcloud context create); Observer reads it at each check and never keeps it",
		Roles:           "an API token of the project with Read permission only",
		ProfileOptional: true, ProfileWord: "hcloud context", Engine: EngineObserver, StandIn: true,
		valid: hetznerProjectRe,
	},
	{
		Provider: Scaleway, Name: "Scaleway", AccountWord: "project",
		Login:           "the API key of a profile in your own scw command line config (scw init); Observer reads it at each check and never keeps it",
		Roles:           "an API key whose IAM policy grants only the read-only permission sets: AllProductsReadOnly on the project and, for the API key check, IAMReadOnly on the organization",
		ProfileOptional: true, ProfileWord: "scw profile", Engine: EngineObserver, StandIn: true,
		valid: uuidRe,
	},
	{
		Provider: OVH, Name: "OVHcloud", AccountWord: "account",
		Login:           "the application keys of a profile in your own OVHcloud command line config (~/.ovh.conf, ovhcloud login); Observer reads them at each check and never keeps them",
		Roles:           "application keys created with GET rights only (the key page with GET=* and nothing else)",
		ProfileOptional: true, ProfileWord: "OVHcloud profile", Engine: EngineObserver, StandIn: true,
		valid: ovhNicRe,
	},
}

// Providers returns the provider table.
func Providers() []ProviderInfo { return append([]ProviderInfo(nil), providers...) }

// Info returns a provider's row.
func Info(p Provider) (ProviderInfo, bool) {
	for _, r := range providers {
		if r.Provider == p {
			return r, true
		}
	}
	return ProviderInfo{}, false
}

// Account is one cloud account a person registered.
type Account struct {
	Provider Provider
	// ID is the AWS account id, the Azure subscription id or the Google
	// Cloud project id.
	ID string
	// Profile is the AWS profile name (only its name; never a key).
	Profile string
	// Endpoint is an optional AWS endpoint on this machine (a local stand-in
	// such as LocalStack or moto). Only a loopback http(s) address is taken.
	Endpoint string
	// Label is the name the person gave the account.
	Label string
	// AcceptedAt is when the person accepted that Observer runs their
	// Prowler against this account. A zero time is not registered.
	AcceptedAt time.Time
}

// Errors the package returns.
var (
	ErrUnknownProvider = errors.New("unknown cloud: use aws, azure, gcp, oraclecloud, hetzner, scaleway or ovh")
	ErrAccountID       = errors.New("the account id does not have the shape of this cloud's account ids")
	ErrProfile         = errors.New("this cloud needs the name of a profile in your own command line config (letters, digits and ._+=,@-, at most 64)")
	ErrEndpoint        = errors.New("an endpoint must be an http or https address on this machine (127.0.0.1, ::1 or localhost), and only a cloud that takes a local stand-in has one")
	// ErrNotProwler: the cloud is read by Observer's own checker, not by
	// Prowler (no Prowler arguments, no Prowler results import).
	ErrNotProwler     = errors.New("this cloud is read by Observer's own checker, not by Prowler")
	ErrNotRegistered  = errors.New("this cloud account is not registered: register it first (observer security cloud register)")
	ErrForeignResults = errors.New("the results hold another account's or another cloud's rows, so none of them were recorded")
	ErrNotOCSF        = errors.New("the file is not Prowler OCSF JSON results")
	ErrForbiddenArg   = errors.New("refused: an argument Observer never passes to Prowler")
	ErrService        = errors.New("a service name is lowercase letters, digits, - and _")
)

// Validate refuses an account with an unknown cloud, an id of the wrong
// shape, an AWS account without a safe profile name, or an endpoint off
// this machine.
func (a Account) Validate() error {
	info, ok := Info(a.Provider)
	if !ok {
		return ErrUnknownProvider
	}
	if !info.valid.MatchString(a.ID) {
		return fmt.Errorf("%s %q: %w", info.AccountWord, a.ID, ErrAccountID)
	}
	switch {
	case info.NeedsProfile && !profileRe.MatchString(a.Profile):
		return ErrProfile
	case info.ProfileOptional && a.Profile != "" && !profileRe.MatchString(a.Profile):
		return ErrProfile
	case !info.NeedsProfile && !info.ProfileOptional && a.Profile != "":
		return fmt.Errorf("%s takes no profile: it signs in with %s", info.Name, info.Login)
	}
	if a.Endpoint != "" {
		if !info.StandIn || !loopbackURL(a.Endpoint) {
			return ErrEndpoint
		}
	}
	return nil
}

// loopbackURL reports whether s is an http(s) URL whose host is this
// machine.
func loopbackURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// SubjectID is the account's subject id ("aws:123456789012"): the findings
// live under the key "cloud:" + SubjectID.
func (a Account) SubjectID() string { return string(a.Provider) + ":" + a.ID }

// Subject is the account as a subject, its registration in its settings.
func (a Account) Subject() secsubject.Subject {
	label := a.Label
	if label == "" {
		if info, ok := Info(a.Provider); ok {
			label = info.Name + " " + info.AccountWord + " " + a.ID
		}
	}
	return secsubject.Subject{Kind: secsubject.KindCloud, ID: a.SubjectID(), Label: label, Settings: a.Settings()}
}

// Registered reports whether the person accepted the account.
func (a Account) Registered() bool { return !a.AcceptedAt.IsZero() }

// Settings keys of a registered account (sec_subjects.settings_json, kept
// on this machine).
const (
	setProvider = "provider"
	setAccount  = "account"
	setProfile  = "profile"
	setEndpoint = "endpoint"
	setAccepted = "accepted_at"
)

// Settings is the account as subject settings.
func (a Account) Settings() map[string]string {
	m := map[string]string{setProvider: string(a.Provider), setAccount: a.ID}
	if a.Profile != "" {
		m[setProfile] = a.Profile
	}
	if a.Endpoint != "" {
		m[setEndpoint] = a.Endpoint
	}
	if a.Registered() {
		m[setAccepted] = a.AcceptedAt.UTC().Format(time.RFC3339)
	}
	return m
}

// FromSettings reads an account back from a subject's settings. ok is
// false when they are not a valid cloud account's.
func FromSettings(label string, m map[string]string) (Account, bool) {
	a := Account{Provider: Provider(m[setProvider]), ID: m[setAccount], Profile: m[setProfile], Endpoint: m[setEndpoint], Label: label}
	if t, err := time.Parse(time.RFC3339, m[setAccepted]); err == nil {
		a.AcceptedAt = t
	}
	if a.Validate() != nil {
		return Account{}, false
	}
	return a, true
}

// AcceptText is the sentence a person accepts, once, to register an
// account. It names the account.
func AcceptText(a Account) string {
	info, _ := Info(a.Provider)
	how := info.Login
	if a.Profile != "" {
		how = fmt.Sprintf("the %s %q", info.ProfileWord, a.Profile)
	}
	if info.Engine == EngineObserver {
		if a.Profile == "" {
			how = "the active " + info.ProfileWord
		}
		where := info.Name + "'s own public API"
		if a.Endpoint != "" {
			where = "the local stand-in at " + a.Endpoint
		}
		return fmt.Sprintf("Observer will read the settings of the %s %s %s from %s, with the key of %s. "+
			"Observer reads that key from your own command line config at each check, sends it only to %s, and never stores or prints it. "+
			"It only reads: give it %s. The results stay on this machine.",
			info.Name, info.AccountWord, a.ID, where, how, where, info.Roles)
	}
	if a.Profile != "" {
		how += "; Observer passes only its name"
	}
	return fmt.Sprintf("Observer will run the Prowler installed on this machine against the %s %s %s, signed in with %s. "+
		"Prowler only reads settings: give it %s. Observer never reads or stores a cloud key, never passes Prowler's fix, "+
		"upload or secret-checking options, and keeps the results on this machine.",
		info.Name, info.AccountWord, a.ID, how, info.Roles)
}
