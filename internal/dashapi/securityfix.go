package dashapi

// securityfix.go is the "every reason links to its fix" shape of the
// Infrastructure security cards and the secret check (docs/app-design-system.md
// "Every reason links to its fix"). Each reason a card shows comes from the
// one table in internal/secfix with its fix; cmd/observer fills the parts
// that depend on this machine (the organization's dashboard address, the
// provider, the host). Plain types only.

// Fix is one reason a card shows, with what the person presses to fix it.
type Fix struct {
	// Surface is the card (cloud, domains, hosts, secret_check) and Code the
	// closed reason code on it.
	Surface string `json:"surface"`
	Code    string `json:"code"`
	// Words is the sentence, placeholders filled.
	Words string `json:"words"`
	// Kind is how it is fixed (internal/secfix Kind): turn_on, org_allow,
	// install_prowler, install_nuclei, install_templates, terminal, open,
	// link, retry or nobody.
	Kind string `json:"kind"`
	// Label is the button or link text.
	Label string `json:"label,omitempty"`
	// Component and ComponentName are the component a turn_on or org_allow
	// fix is about (the name is what the person reads, never the id).
	Component     string `json:"component,omitempty"`
	ComponentName string `json:"component_name,omitempty"`
	// OrgName names the organization of an org_allow fix; OrgSettings is
	// the absolute link to the setting on its own dashboard (empty when this
	// machine knows no safe address), OrgSettingsLabel that page's name.
	OrgName          string `json:"org_name,omitempty"`
	OrgSettings      string `json:"org_settings,omitempty"`
	OrgSettingsLabel string `json:"org_settings_label,omitempty"`
	// RequestType and RequestMessage prefill the "Ask organization"
	// request (nothing is sent until the person presses Send).
	RequestType    string `json:"request_type,omitempty"`
	RequestMessage string `json:"request_message,omitempty"`
	// Href is an open fix's in-app path or a link fix's provider page.
	Href string `json:"href,omitempty"`
	// Command is the text a terminal fix types (not runs) into a terminal
	// on this machine. Provider, Profile, LocalEndpoint and Host are what
	// the terminal request repeats so the server types the same text.
	Command       string `json:"command,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Profile       string `json:"profile,omitempty"`
	LocalEndpoint bool   `json:"local_endpoint,omitempty"`
	Host          string `json:"host,omitempty"`
}

// FixTerminalRequest asks for a terminal with a fix's command typed in. The
// server looks the command up again from the code and these values; it
// never types text the page sent.
type FixTerminalRequest struct {
	Surface       string `json:"surface"`
	Code          string `json:"code"`
	Provider      string `json:"provider,omitempty"`
	Profile       string `json:"profile,omitempty"`
	LocalEndpoint bool   `json:"local_endpoint,omitempty"`
	Host          string `json:"host,omitempty"`
}

// FixTerminal is an opened terminal: its launch token, the label of its
// pill and the text the page types into it once it is attached.
type FixTerminal struct {
	Token string `json:"token"`
	Label string `json:"label"`
	Text  string `json:"text"`
}

// ProwlerInstallState is the managed Prowler install: Observer's own copy of
// the tested version in its own folder (component security.cloud).
type ProwlerInstallState struct {
	// State is idle, running, done or failed.
	State string `json:"state"`
	// Step is the running step in words; Log the end of its output.
	Step string   `json:"step,omitempty"`
	Log  []string `json:"log,omitempty"`
	// Error is a failed install in words.
	Error string `json:"error,omitempty"`
	// Installed: the tested Prowler is installed at Path.
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version"`
	// Python says which Python the install uses or will use ("Python 3.13 on
	// this machine" or the pinned standalone Python it downloads).
	Python string `json:"python"`
	// AcceptText is what the person accepts: what is downloaded, from where,
	// and how much space it takes.
	AcceptText string `json:"accept_text"`
}

// ProwlerInstallRequest starts the install; Accept repeats that the person
// accepted the AcceptText.
type ProwlerInstallRequest struct {
	Accept bool `json:"accept"`
}
