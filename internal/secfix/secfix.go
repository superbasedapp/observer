package secfix

import (
	"strings"
)

// Kind is how a reason is fixed. The web renders each kind one way
// (web/src/components/ReasonFix.tsx); a new kind needs its renderer there.
type Kind string

// The fix kinds.
const (
	// TurnOn is the component's switch on the card: the same preview and
	// confirm dialog the Code security scanner switches use.
	TurnOn Kind = "turn_on"
	// OrgAllow is a link to the exact setting on the organization's own
	// dashboard plus "Ask organization", a prefilled request.
	OrgAllow Kind = "org_allow"
	// InstallProwler installs the tested Prowler into Observer's own folder
	// after the person's accept.
	InstallProwler Kind = "install_prowler"
	// InstallNuclei installs the pinned nuclei release after the accept.
	InstallNuclei Kind = "install_nuclei"
	// InstallTemplates downloads the pinned nuclei templates.
	InstallTemplates Kind = "install_templates"
	// Terminal opens a terminal on this machine with the command typed in,
	// not run: the person reads it and presses Enter.
	Terminal Kind = "terminal"
	// Open is a link to a place in this dashboard.
	Open Kind = "open"
	// Link is a link to the cloud provider's own page for the change.
	Link Kind = "link"
	// Retry runs the same thing again.
	Retry Kind = "retry"
	// Nobody: nothing anyone can change on this machine; the words say so
	// plainly, with no blame and no link.
	Nobody Kind = "nobody"
)

// Kinds lists every kind.
func Kinds() []Kind {
	return []Kind{TurnOn, OrgAllow, InstallProwler, InstallNuclei, InstallTemplates, Terminal, Open, Link, Retry, Nobody}
}

// Surface is the card a reason is shown on. A code is unique within its
// surface (two scanners may use the same code for different things).
type Surface string

// The surfaces.
const (
	Cloud       Surface = "cloud"
	Domains     Surface = "domains"
	Hosts       Surface = "hosts"
	SecretCheck Surface = "secret_check"
)

// Row is one reason and its fix.
type Row struct {
	// Surface is the card.
	Surface Surface
	// Code is the closed reason code.
	Code string
	// Words is the sentence. {provider}, {host}, {org} and {name} are
	// filled from Params.
	Words string
	// Kind is the fix.
	Kind Kind
	// Label is the button or link text (empty only for Nobody).
	Label string
	// Component is the component a TurnOn or OrgAllow fix is about.
	Component string
	// Href is an Open row's in-app path.
	Href string
	// KeyPage: a Link row opens the provider's key page (Provider.KeyPage)
	// rather than its access page.
	KeyPage bool
}

// The reason codes. Cloud, Domains, Hosts and the secret check each start
// with their surface.
const (
	CloudOff            = "cloud_off"
	CloudOrgBlocked     = "cloud_org_blocked"
	CloudProwlerMissing = "cloud_prowler_missing"
	// CloudProwlerUntested: the Prowler found is not the tested version.
	CloudProwlerUntested      = "cloud_prowler_untested"
	CloudProwlerInstallFailed = "cloud_prowler_install_failed"
	CloudCLIMissing           = "cloud_cli_missing"
	CloudSignIn               = "cloud_sign_in"
	// CloudSignInKey: the sign-in step of a cloud Observer's own checks
	// read (its key is read from the person's command line config).
	CloudSignInKey = "cloud_sign_in_key"
	// The scan result reasons (cmd/observer cloudReasonWords).
	CloudResultNotInstalled = "not_installed"
	CloudResultUntested     = "prowler_version_untested"
	CloudResultFailed       = "prowler_failed"
	CloudResultNoFile       = "no_results_file"
	CloudResultListNotRun   = "check_list_unknown_not_run"
	CloudResultErrors       = "prowler_errors"
	CloudResultListUnknown  = "check_list_unknown"
	CloudResultNoResults    = "no_results"
	CloudResultPartly       = "partly_checked"
	// CloudReadKey: a cloud that signs in with a key the person creates on
	// the provider's own page, with read access only.
	CloudReadKey = "cloud_read_key"
	// The reasons of Observer's own cloud checks (internal/seccloudapi).
	CloudResultKeyMissing    = "cloud_key_missing"
	CloudResultSignInRefused = "cloud_sign_in_refused"
	CloudResultUnreachable   = "cloud_provider_unreachable"
	CloudResultWrongAccount  = "cloud_wrong_account"
	CloudResultNothingRead   = "cloud_nothing_read"

	DomainsOff            = "domains_off"
	DomainsOrgBlocked     = "domains_org_blocked"
	DomainsNucleiMissing  = "domains_nuclei_missing"
	DomainsNucleiMismatch = "domains_nuclei_mismatch"
	DomainsNucleiManaged  = "domains_nuclei_managed"
	// CloudProwlerManaged replaces every Install Prowler row on a managed
	// machine: Observer downloads no scanner there, its organization's
	// mirror does not carry Prowler, and a Prowler already on PATH is used.
	CloudProwlerManaged    = "cloud_prowler_managed"
	DomainsNucleiPlatform  = "domains_nuclei_platform"
	DomainsTemplateMissing = "domains_templates_missing"

	HostsOff        = "hosts_off"
	HostsOrgBlocked = "hosts_org_blocked"
	// HostOSCheckOff and HostOSCheckOrgBlocked: host scanning needs the OS
	// package check (security.scan.os).
	HostOSCheckOff        = "hosts_os_check_off"
	HostOSCheckOrgBlocked = "hosts_os_check_org_blocked"
	// The host scan reasons: cmd/observer hostReasonWords, the OS image
	// reasons of internal/secscan/depscan and internal/secimage, and the
	// run reasons a host scan can end with. cmd/observer's
	// TestEveryInfraReasonHasAFix checks these against the constants.
	HostUnreachable      = "host_unreachable"
	HostAnswerUnreadable = "host_answer_unreadable"
	HostNoTar            = "host_no_tar"
	HostNoSSHClient      = "host_no_ssh_client"
	HostNoOSRelease      = "no_os_release"
	HostDistro           = "distribution_not_supported"
	HostRelease          = "release_not_supported"
	HostNoDatabase       = "database_missing"
	HostDBNotAccepted    = "database_not_accepted"
	HostFeedUnavailable  = "feed_unavailable"
	HostNotPublished     = "release_not_published"
	HostNoCanary         = "no_canary"
	HostRPMOnWindows     = "not_supported_on_windows"
	HostNoPackages       = "no_os_packages"
	HostEntryRefused     = "image_entry_refused"
	HostLinkFailed       = "database_link_failed"
	HostOtherRelease     = "other_release_package"
	HostMatchFailed      = "match_failed"
	HostSelfTestFailed   = "self_test_failed"
	HostEngineFailed     = "engine_failed"
	HostIsolationRefused = "isolation_refused"
	HostNotCompiled      = "not_compiled"
	HostNotInstalled     = "not_installed"
	HostUnsupported      = "unsupported_platform"
	HostNotADirectory    = "not_a_directory"
	HostReadCapExceeded  = "image_cap_exceeded"
	HostReadCorrupt      = "image_corrupt"
	HostReadUnsafe       = "image_unsafe_path"
	HostReadOutputFailed = "image_output_failed"
	// The run-level reasons, shown when the run gave no inner one.
	HostNothingChecked = "no_ecosystem_scanned"
	HostPartlyChecked  = "partial_coverage"

	SecretCheckOff        = "secret_check_off"
	SecretCheckOrgBlocked = "secret_check_org_blocked"
)

// The components the switches and the organization links are about.
const (
	componentCloud       = "security.cloud"
	componentSurface     = "security.surface"
	componentHost        = "security.scan.host"
	componentOS          = "security.scan.os"
	componentSecretCheck = "security.secret-check"
)

// scannersHref is Code security's Scanners tab, where the OS release
// databases are accepted.
const scannersHref = "/code-security?tab=scanners"

// rows is the table.
var rows = []Row{
	{Surface: Cloud, Code: CloudOff, Words: "Cloud checks are off on this machine.", Kind: TurnOn, Label: "Turn on cloud checks", Component: componentCloud},
	{Surface: Cloud, Code: CloudOrgBlocked, Words: "Cloud checks are off on this machine until {org} allows them.", Kind: OrgAllow, Label: "Ask organization", Component: componentCloud},
	{Surface: Cloud, Code: CloudProwlerMissing, Words: "Prowler, which checks AWS, Azure, Google Cloud and Oracle Cloud, is not on this machine.", Kind: InstallProwler, Label: "Install Prowler"},
	{Surface: Cloud, Code: CloudProwlerUntested, Words: "The Prowler on this machine is not the version Observer was checked with, so its scans read not checked.", Kind: InstallProwler, Label: "Install the tested Prowler"},
	{Surface: Cloud, Code: CloudProwlerInstallFailed, Words: "The Prowler install did not finish.", Kind: InstallProwler, Label: "Try the install again"},
	{Surface: Cloud, Code: CloudProwlerManaged, Words: "{org} installs scanners on this machine only from its own mirror, which does not carry Prowler yet. A Prowler already on this machine's PATH is still used.", Kind: OrgAllow, Label: "Ask organization"},
	{Surface: Cloud, Code: CloudCLIMissing, Words: "The {provider} command line is not on this machine, and signing in needs it.", Kind: Terminal, Label: "Install the {provider} command line"},
	{Surface: Cloud, Code: CloudSignIn, Words: "Prowler uses your own {provider} sign-in on this machine. Observer never sees it.", Kind: Terminal, Label: "Sign in to {provider}"},
	{Surface: Cloud, Code: CloudSignInKey, Words: "Observer's own checks read the read-only key from your own {provider} command line config at each check, send it only to {provider}'s API, and never keep or print it.", Kind: Terminal, Label: "Sign in to {provider}"},
	{Surface: Cloud, Code: CloudResultNotInstalled, Words: "Prowler is not on this machine.", Kind: InstallProwler, Label: "Install Prowler"},
	{Surface: Cloud, Code: CloudResultUntested, Words: "This Prowler version's results were not checked by Observer.", Kind: InstallProwler, Label: "Install the tested Prowler"},
	{Surface: Cloud, Code: CloudResultFailed, Words: "Prowler stopped with an error before it finished. When the error below is about the sign-in, sign in again.", Kind: Terminal, Label: "Sign in to {provider}"},
	{Surface: Cloud, Code: CloudResultNoFile, Words: "Prowler wrote no results file.", Kind: Retry, Label: "Scan again"},
	{Surface: Cloud, Code: CloudResultListNotRun, Words: "Prowler's list of checks could not be read, so the scan did not start.", Kind: InstallProwler, Label: "Install the tested Prowler"},
	{Surface: Cloud, Code: CloudResultErrors, Words: "Prowler reported errors, so a region or a service may not have been read. The role it signs in with may lack a read permission.", Kind: Link, Label: "Open {provider}'s access page"},
	{Surface: Cloud, Code: CloudResultListUnknown, Words: "Prowler's list of checks could not be read.", Kind: InstallProwler, Label: "Install the tested Prowler"},
	{Surface: Cloud, Code: CloudResultNoResults, Words: "Prowler returned no result for any check. The role it signs in with may not be able to read the account.", Kind: Link, Label: "Open {provider}'s access page"},
	{Surface: Cloud, Code: CloudResultPartly, Words: "Some checks returned no result and are not checked. The role may lack a read permission.", Kind: Link, Label: "Open {provider}'s access page"},
	{Surface: Cloud, Code: CloudReadKey, Words: "{provider}'s command line signs in with a key you set up on {provider}'s own page: give it read access only (the card says what to grant).", Kind: Link, Label: "Set up read-only access on {provider}", KeyPage: true},
	{Surface: Cloud, Code: CloudResultKeyMissing, Words: "No {provider} key for this account was found in your own command line config, so nothing was checked. Sign in once with the command line; Observer reads the key at each check and never keeps it.", Kind: Terminal, Label: "Sign in to {provider}"},
	{Surface: Cloud, Code: CloudResultSignInRefused, Words: "{provider} refused the key, so what it did not read is not checked. Sign in again with a new read-only key.", Kind: Terminal, Label: "Sign in to {provider} again"},
	{Surface: Cloud, Code: CloudResultUnreachable, Words: "{provider}'s API could not be reached or answered with an error, so nothing was checked. Nothing reads clean until a check runs.", Kind: Retry, Label: "Check again"},
	{Surface: Cloud, Code: CloudResultWrongAccount, Words: "The key signs in to another {provider} account or project than the one registered, so nothing was read. Sign in with a key of this account.", Kind: Terminal, Label: "Sign in to {provider}"},
	{Surface: Cloud, Code: CloudResultNothingRead, Words: "{provider} did not let the key read what the checks need (the key may lack a read permission, or belong to another account or project), so nothing was checked.", Kind: Link, Label: "Set up read-only access on {provider}", KeyPage: true},

	{Surface: Domains, Code: DomainsOff, Words: "The Domains check is off on this machine.", Kind: TurnOn, Label: "Turn on the Domains check", Component: componentSurface},
	{Surface: Domains, Code: DomainsOrgBlocked, Words: "The Domains check is off on this machine until {org} allows it.", Kind: OrgAllow, Label: "Ask organization", Component: componentSurface},
	{Surface: Domains, Code: DomainsNucleiMissing, Words: "nuclei is not on this machine, so only Observer's own checks run.", Kind: InstallNuclei, Label: "Install nuclei"},
	{Surface: Domains, Code: DomainsNucleiMismatch, Words: "The nuclei on this machine is not the pinned release, so it is not used.", Kind: InstallNuclei, Label: "Install nuclei again"},
	{Surface: Domains, Code: DomainsNucleiManaged, Words: "{org} installs scanners on this machine only from its own mirror, which does not carry nuclei yet. Observer's own checks still run.", Kind: OrgAllow, Label: "Ask organization"},
	{Surface: Domains, Code: DomainsNucleiPlatform, Words: "nuclei is pinned for Linux on x86-64 only, so on this machine only Observer's own checks run."},
	{Surface: Domains, Code: DomainsTemplateMissing, Words: "The pinned nuclei templates are not downloaded.", Kind: InstallTemplates, Label: "Download the templates"},

	{Surface: Hosts, Code: HostsOff, Words: "Host scanning is off on this machine.", Kind: TurnOn, Label: "Turn on host scanning", Component: componentHost},
	{Surface: Hosts, Code: HostsOrgBlocked, Words: "Host scanning is off on this machine until {org} allows it.", Kind: OrgAllow, Label: "Ask organization", Component: componentHost},
	{Surface: Hosts, Code: HostOSCheckOff, Words: "The OS package check is off on this machine, and host scanning needs it.", Kind: TurnOn, Label: "Turn on the OS package check", Component: componentOS},
	{Surface: Hosts, Code: HostOSCheckOrgBlocked, Words: "The OS package check is off on this machine until {org} allows it, and host scanning needs it.", Kind: OrgAllow, Label: "Ask organization", Component: componentOS},
	{Surface: Hosts, Code: HostUnreachable, Words: "{host} could not be reached over ssh. A terminal shows what ssh says: a new host key to accept, a password, or a wrong name.", Kind: Terminal, Label: "Try ssh {host} in a terminal"},
	{Surface: Hosts, Code: HostAnswerUnreadable, Words: "{host} answered with something other than the scan's output, often a login message.", Kind: Terminal, Label: "See what {host} prints"},
	{Surface: Hosts, Code: HostNoTar, Words: "{host} has no tar command, so its package files could not be sent. Install tar there with its package manager, then scan again.", Kind: Terminal, Label: "Open a shell on {host} to install tar"},
	{Surface: Hosts, Code: HostNoSSHClient, Words: "There is no ssh command on this machine, so no server can be reached.", Kind: Terminal, Label: "Install ssh"},
	{Surface: Hosts, Code: HostNoOSRelease, Words: "The host has no readable os-release, so its release is not known and its packages were not checked."},
	{Surface: Hosts, Code: HostDistro, Words: "This distribution is not supported in this build, so its packages were not checked. The supported releases are listed on this card."},
	{Surface: Hosts, Code: HostRelease, Words: "This release is not supported, so its packages were not checked. The supported releases are listed on this card."},
	{Surface: Hosts, Code: HostNoDatabase, Words: "The OS release database is not on this machine.", Kind: Open, Label: "Accept the OS release databases", Href: scannersHref},
	{Surface: Hosts, Code: HostDBNotAccepted, Words: "The OS release databases wait for your one-time accept.", Kind: Open, Label: "Accept the OS release databases", Href: scannersHref},
	{Surface: Hosts, Code: HostFeedUnavailable, Words: "The release database could not be fetched.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostNotPublished, Words: "No advisory database is published for this release, so its packages were not checked."},
	{Surface: Hosts, Code: HostNoCanary, Words: "Observer has no self-test for this release, so its packages were not checked."},
	{Surface: Hosts, Code: HostRPMOnWindows, Words: "RPM package databases are not read on Windows. Scan the host over ssh from Linux or macOS, or scan a folder collected from it there."},
	{Surface: Hosts, Code: HostNoPackages, Words: "No OS package database was found, so nothing was checked.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostEntryRefused, Words: "A package database could not be read safely, so it was not checked.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostLinkFailed, Words: "The release database could not be linked for the scan.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostOtherRelease, Words: "A package belongs to another release, so it was not matched."},
	{Surface: Hosts, Code: HostMatchFailed, Words: "Matching the packages failed.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostSelfTestFailed, Words: "The database self-test failed, so the result was not trusted.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostEngineFailed, Words: "The package scanner stopped with an error.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostIsolationRefused, Words: "The isolation the scan runs in refused to start it, so nothing was scanned.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostNotCompiled, Words: "The package scanner is not in this build of Observer."},
	{Surface: Hosts, Code: HostNotInstalled, Words: "The package scanner is not installed.", Kind: Open, Label: "Open Code security, Scanners", Href: scannersHref},
	{Surface: Hosts, Code: HostUnsupported, Words: "The package scanner does not run on this platform."},
	{Surface: Hosts, Code: HostNotADirectory, Words: "The folder named is not a folder.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostReadCapExceeded, Words: "The host's package files are larger than the scan reads, so they were not checked."},
	{Surface: Hosts, Code: HostReadCorrupt, Words: "The host's package files could not be read.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostReadUnsafe, Words: "The host sent a file path that leaves the scan folder, so nothing was read."},
	{Surface: Hosts, Code: HostReadOutputFailed, Words: "The scan could not write its working copy on this machine.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostNothingChecked, Words: "No package database could be checked on this host.", Kind: Retry, Label: "Scan again"},
	{Surface: Hosts, Code: HostPartlyChecked, Words: "Only part of this host was checked. The notes say what was left out.", Kind: Retry, Label: "Scan again"},

	{Surface: SecretCheck, Code: SecretCheckOff, Words: "The secret check is off on this machine.", Kind: TurnOn, Label: "Turn on the secret check", Component: componentSecretCheck},
	{Surface: SecretCheck, Code: SecretCheckOrgBlocked, Words: "The secret check is off on this machine until {org} allows it.", Kind: OrgAllow, Label: "Ask organization", Component: componentSecretCheck},
}

func init() {
	// A row with no kind is a Nobody row: the zero value is "nothing anyone
	// can change here", never a silent gap (the test checks its words say
	// so plainly).
	for i := range rows {
		if rows[i].Kind == "" {
			rows[i].Kind = Nobody
		}
	}
}

// Rows lists the table.
func Rows() []Row { return append([]Row(nil), rows...) }

// For returns the row of code on surface.
func For(surface Surface, code string) (Row, bool) {
	for _, r := range rows {
		if r.Surface == surface && r.Code == code {
			return r, true
		}
	}
	return Row{}, false
}

// Params fill a row's placeholders.
type Params struct {
	// ProviderID is the cloud (aws, azure, gcp); Provider its display name,
	// filled from the provider table when empty.
	ProviderID string
	Provider   string
	// Profile is the AWS profile a registered account names.
	Profile string
	// LocalEndpoint: the account is a local stand-in endpoint (plain keys).
	LocalEndpoint bool
	// Host is the ssh alias.
	Host string
	// Org is the organization's name ("your organization" when unknown).
	Org string
	// Observer is this observer program's path, typed by a terminal fix
	// that runs Observer itself ("observer" when empty).
	Observer string
}

// Fill returns s with the placeholders filled.
func (p Params) Fill(s string) string {
	org := strings.TrimSpace(p.Org)
	if org == "" {
		org = "your organization"
	}
	provider := strings.TrimSpace(p.Provider)
	if pr, ok := ProviderFor(p.ProviderID); ok && provider == "" {
		provider = pr.Name
	}
	if provider == "" {
		provider = "the cloud"
	}
	host := strings.TrimSpace(p.Host)
	if host == "" {
		host = "the host"
	}
	return strings.NewReplacer("{org}", org, "{provider}", provider, "{host}", host).Replace(s)
}
