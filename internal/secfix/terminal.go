package secfix

import (
	"regexp"
	"strings"
)

// terminal.go is the text a Terminal fix types into a terminal on this
// machine, and the provider pages a Link fix opens. The text is typed, never
// run: the person reads it and presses Enter. Each command is the vendor's
// own installer or sign-in, so Observer never handles a credential.

// Provider is one cloud the Cloud card offers.
type Provider struct {
	// ID is the seccloud provider id (aws, azure, gcp).
	ID string
	// Name is its display name.
	Name string
	// CLI is its command line program, looked up on PATH.
	CLI string
	// Access is its own page where a role's read permissions are changed.
	Access string
	// KeyPage is its own page where a read-only key is set up, for a cloud
	// whose command line signs in with a key the person creates there.
	KeyPage string
	// DefaultProfile is the profile its command line uses when none is
	// named ("default" when empty).
	DefaultProfile string
	// InstallPage is its command line's own download page, linked instead
	// of a terminal on an OS its install has no command for.
	InstallPage string
}

// providers is the provider table.
var providers = []Provider{
	{ID: "aws", Name: "AWS", CLI: "aws", Access: "https://console.aws.amazon.com/iam/home#/roles"},
	{ID: "azure", Name: "Azure", CLI: "az", Access: "https://portal.azure.com/#view/Microsoft_Azure_Billing/SubscriptionsBladeV2"},
	{ID: "gcp", Name: "Google Cloud", CLI: "gcloud", Access: "https://console.cloud.google.com/iam-admin/iam"},
	// Oracle Cloud: the read-only part is the group policy (Identity,
	// Policies); oci setup bootstrap creates the API key itself.
	{ID: "oraclecloud", Name: "Oracle Cloud", CLI: "oci", Access: "https://cloud.oracle.com/identity/domains/policies", KeyPage: "https://cloud.oracle.com/identity/domains/policies", DefaultProfile: "DEFAULT"},
	// Hetzner Cloud: a project's API tokens are under the project's
	// Security page, created with Read permission.
	{ID: "hetzner", Name: "Hetzner Cloud", CLI: "hcloud", Access: "https://console.hetzner.cloud/projects", KeyPage: "https://console.hetzner.cloud/projects"},
	{ID: "scaleway", Name: "Scaleway", CLI: "scw", Access: "https://console.scaleway.com/iam/policies", KeyPage: "https://console.scaleway.com/iam/api-keys"},
	// OVHcloud: the key page with GET=* creates application keys with GET
	// rights only.
	{ID: "ovh", Name: "OVHcloud", CLI: "ovhcloud", Access: "https://www.ovh.com/auth/api/createToken?GET=*", KeyPage: "https://www.ovh.com/auth/api/createToken?GET=*", InstallPage: "https://github.com/ovh/ovhcloud-cli/releases/latest"},
}

// ProviderFor returns the provider of id.
func ProviderFor(id string) (Provider, bool) {
	for _, p := range providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// Providers lists the provider table.
func Providers() []Provider { return append([]Provider(nil), providers...) }

// command is one row of the terminal table: the text for a code, on a
// provider ("" for any) and an OS ("" for any), in table order.
type command struct {
	surface  Surface
	code     string
	provider string
	goos     string
	text     string
}

// commands is the terminal table, walked top-down: the first row whose
// surface, code, provider and OS match gives the text.
var commands = []command{
	// The cloud command lines, each from its vendor.
	{Cloud, CloudCLIMissing, "aws", "linux", `curl -fsSLo /tmp/awscliv2.zip "https://awscli.amazonaws.com/awscli-exe-linux-{awsarch}.zip" && unzip -oq /tmp/awscliv2.zip -d /tmp && sudo /tmp/aws/install --update`},
	{Cloud, CloudCLIMissing, "aws", "darwin", `curl -fsSLo /tmp/AWSCLIV2.pkg "https://awscli.amazonaws.com/AWSCLIV2.pkg" && sudo installer -pkg /tmp/AWSCLIV2.pkg -target /`},
	{Cloud, CloudCLIMissing, "aws", "windows", `msiexec.exe /i https://awscli.amazonaws.com/AWSCLIV2.msi`},
	{Cloud, CloudCLIMissing, "azure", "linux", `curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash`},
	{Cloud, CloudCLIMissing, "azure", "darwin", `brew install azure-cli`},
	{Cloud, CloudCLIMissing, "azure", "windows", `winget install --exact --id Microsoft.AzureCLI`},
	{Cloud, CloudCLIMissing, "gcp", "windows", `winget install --exact --id Google.CloudSDK`},
	{Cloud, CloudCLIMissing, "gcp", "", `curl -fsSL https://sdk.cloud.google.com | bash`},
	// oracle/oci-cli README; hetznercloud/cli README; scaleway/scaleway-cli
	// README; ovh/ovhcloud-cli README (no Windows installer is published).
	{Cloud, CloudCLIMissing, "oraclecloud", "windows", `powershell -NoProfile -ExecutionPolicy Bypass -Command "iex ((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.ps1'))"`},
	{Cloud, CloudCLIMissing, "oraclecloud", "darwin", `brew install oci-cli`},
	{Cloud, CloudCLIMissing, "oraclecloud", "", `bash -c "$(curl -L https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.sh)"`},
	{Cloud, CloudCLIMissing, "hetzner", "windows", `winget install HetznerCloud.CLI`},
	{Cloud, CloudCLIMissing, "hetzner", "darwin", `brew install hcloud`},
	{Cloud, CloudCLIMissing, "hetzner", "", `curl -sSLO https://github.com/hetznercloud/cli/releases/latest/download/hcloud-linux-{goarch}.tar.gz && sudo tar -C /usr/local/bin --no-same-owner -xzf hcloud-linux-{goarch}.tar.gz hcloud && rm hcloud-linux-{goarch}.tar.gz`},
	{Cloud, CloudCLIMissing, "scaleway", "windows", `choco install scaleway-cli`},
	{Cloud, CloudCLIMissing, "scaleway", "darwin", `brew install scw`},
	{Cloud, CloudCLIMissing, "scaleway", "", `curl https://cli.scaleway.com/ | sh`},
	{Cloud, CloudCLIMissing, "ovh", "darwin", `brew install --cask ovh/tap/ovhcloud-cli`},
	{Cloud, CloudCLIMissing, "ovh", "linux", `curl -fsSL https://raw.githubusercontent.com/ovh/ovhcloud-cli/main/install.sh | sh`},
	// The vendors' own sign-in. A local stand-in endpoint takes plain keys.
	{Cloud, CloudSignIn, "aws", "", `aws configure {awssignin} --profile {profile}`},
	{Cloud, CloudSignIn, "azure", "", `az login`},
	{Cloud, CloudSignIn, "gcp", "", `gcloud auth application-default login`},
	// Each asks for the key interactively; nothing is passed on the line.
	{Cloud, CloudSignIn, "oraclecloud", "", `oci setup bootstrap --profile-name {profile}`},
	{Cloud, CloudSignIn, "hetzner", "", `hcloud context create {profile}`},
	{Cloud, CloudSignIn, "scaleway", "", `scw -p {profile} init`},
	{Cloud, CloudSignIn, "ovh", "", `ovhcloud login {ovhprofile}`},
	{Cloud, CloudResultFailed, "aws", "", `aws configure {awssignin} --profile {profile}`},
	{Cloud, CloudResultFailed, "azure", "", `az login`},
	{Cloud, CloudResultFailed, "gcp", "", `gcloud auth application-default login`},

	// Observer's own Prowler install, run in a terminal where its steps and
	// pip's output show as they go (it asks for the accept there).
	{Cloud, CloudProwlerMissing, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudProwlerUntested, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudProwlerInstallFailed, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudResultNotInstalled, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudResultUntested, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudResultListNotRun, "", "", `{observer} security cloud install-prowler`},
	{Cloud, CloudResultListUnknown, "", "", `{observer} security cloud install-prowler`},

	// ssh, run as the person's own ssh with their own config and keys.
	{Hosts, HostUnreachable, "", "", `ssh {host} true`},
	{Hosts, HostAnswerUnreadable, "", "", `ssh {host} true`},
	{Hosts, HostNoTar, "", "", `ssh -t {host}`},
	{Hosts, HostNoSSHClient, "", "windows", `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`},
	{Hosts, HostNoSSHClient, "", "darwin", `xcode-select --install`},
	{Hosts, HostNoSSHClient, "", "", `sudo apt-get install -y openssh-client || sudo dnf install -y openssh-clients`},
}

// sameCommand are the reasons whose fix types another code's command: each
// is a sign-in again.
var sameCommand = map[string]string{
	CloudSignInKey:           CloudSignIn,
	CloudResultKeyMissing:    CloudSignIn,
	CloudResultSignInRefused: CloudSignIn,
	CloudResultWrongAccount:  CloudSignIn,
}

// Command is the text a Terminal row types for p on goos/goarch, or false
// when the row has none there (or p carries a value unsafe to type).
func Command(surface Surface, code string, p Params, goos, goarch string) (string, bool) {
	if !p.safe() {
		return "", false
	}
	if surface == Cloud {
		if same, ok := sameCommand[code]; ok {
			code = same
		}
	}
	for _, c := range commands {
		if c.surface != surface || c.code != code {
			continue
		}
		if c.provider != "" && c.provider != p.ProviderID {
			continue
		}
		if c.goos != "" && c.goos != goos {
			continue
		}
		return p.fillCommand(c.text, goos, goarch), true
	}
	return "", false
}

// safeWord is a value typed into a terminal: an ssh alias (user@host), a
// profile. No shell metacharacter, no leading dash.
var safeWord = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,252}$`)

func (p Params) safe() bool {
	for _, v := range []string{p.Host, p.Profile} {
		if v != "" && !safeWord.MatchString(v) {
			return false
		}
	}
	return true
}

func (p Params) fillCommand(text, goos, goarch string) string {
	awsArch := "x86_64"
	if goarch == "arm64" {
		awsArch = "aarch64"
	}
	profile := p.Profile
	ovhProfile := ""
	if profile != "" {
		// ovhcloud keeps a named profile apart; its default is the legacy
		// section, which --profile may not name.
		ovhProfile = "--profile " + profile
	}
	if profile == "" {
		profile = "default"
		if pr, ok := ProviderFor(p.ProviderID); ok && pr.DefaultProfile != "" {
			profile = pr.DefaultProfile
		}
	}
	signin := "sso"
	if p.LocalEndpoint {
		// A local stand-in takes plain keys, and SSO cannot reach it.
		signin = ""
	}
	goArch := "amd64"
	if goarch == "arm64" {
		goArch = "arm64"
	}
	out := strings.NewReplacer("{awsarch}", awsArch, "{goarch}", goArch, "{profile}", profile, "{ovhprofile}", ovhProfile, "{host}", p.Host, "{awssignin}", signin).Replace(text)
	out = strings.Join(strings.Fields(out), " ")
	// The program path last, quoted for the shell: it may hold spaces.
	return strings.ReplaceAll(out, "{observer}", quoteProgram(p.Observer, goos))
}

// quoteProgram is the observer program as a shell types it: bare when it is
// a plain word, else single-quoted (PowerShell runs a quoted path with &).
func quoteProgram(path, goos string) string {
	if path == "" {
		path = "observer"
	}
	if plainPath.MatchString(path) {
		return path
	}
	if goos == "windows" {
		return "& '" + strings.ReplaceAll(path, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(path, "'", `'"'"'`) + "'"
}

// plainPath is a program path a shell reads as one word.
var plainPath = regexp.MustCompile(`^[A-Za-z0-9_./:\\-]+$`)

// TerminalText is a terminal fix's text and its label for code on
// goos/goarch, looked up from the table (a page's text is never typed):
// false when code is not a terminal row or has no text there.
func TerminalText(surface Surface, code string, p Params, goos, goarch string) (text, label string, ok bool) {
	r, found := For(surface, code)
	if !found || (r.Kind != Terminal && r.Kind != InstallProwler) {
		return "", "", false
	}
	text, ok = Command(surface, code, p, goos, goarch)
	if !ok {
		return "", "", false
	}
	if r.Kind == InstallProwler {
		// The install's second way: the same install, in a terminal.
		return text, "Install Prowler in a terminal", true
	}
	return text, p.Fill(r.Label), true
}
