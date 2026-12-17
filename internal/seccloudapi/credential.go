package seccloudapi

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"

	"github.com/marmutapp/superbased-observer/internal/seccloud"
)

// Credential is the person's own read-only key for one account, read from
// their own command line config at the moment of a check. It is never
// stored, printed, marshalled or logged: every formatting of it reads
// [redacted], and only the request builder (client.go) reads its values.
type Credential struct {
	provider seccloud.Provider
	// token is the Hetzner API token or the Scaleway secret key.
	token string
	// orgID is the Scaleway organization id (not secret; for the API key
	// check).
	orgID string
	// OVH application key, application secret and consumer key, and the
	// endpoint name of the profile (ovh-eu, ovh-ca, ovh-us).
	appKey, appSecret, consumerKey, endpoint string
}

// String never shows a value.
func (c Credential) String() string { return "[redacted " + string(c.provider) + " key]" }

// GoString never shows a value.
func (c Credential) GoString() string { return c.String() }

// Format never shows a value, whatever the verb.
func (c Credential) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// MarshalJSON never shows a value.
func (c Credential) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// MarshalText never shows a value.
func (c Credential) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// Empty reports whether no key was read.
func (c Credential) Empty() bool {
	return c.token == "" && (c.appKey == "" || c.appSecret == "" || c.consumerKey == "")
}

// Reasons a credential is not read. None names a value.
var (
	ErrNoConfig  = errors.New("the command line config file is not on this machine")
	ErrNoProfile = errors.New("the command line config has no such profile or context")
	ErrNoKey     = errors.New("the profile or context holds no key")
	ErrBadConfig = errors.New("the command line config could not be read")
	ErrOVHKind   = errors.New("the OVHcloud profile does not use application keys (OAuth2 client and access token profiles are not read)")
)

// ConfigEnv are the person's own directories the config files live in,
// handed in by the caller (this package touches no file system).
type ConfigEnv struct {
	Home, XDGConfig, AppData, GOOS string
}

// ConfigFiles are the files a provider's command line keeps its sign-in in,
// in the order the command line itself reads them; the first that exists is
// read.
//
//   - hcloud: ~/.config/hcloud/cli.toml, %APPDATA%\hcloud\cli.toml on
//     Windows (hcloud's config path).
//   - scw: $XDG_CONFIG_HOME/scw/config.yaml, else ~/.config/scw/config.yaml
//     (scaleway-sdk-go's scw config path; the same under %USERPROFILE% on
//     Windows).
//   - ovhcloud: ./ovh.conf is skipped (a working directory is not the
//     person's choice here), then ~/.ovh.conf, then /etc/ovh.conf (go-ovh's
//     and ovhcloud-cli's config paths).
func ConfigFiles(p seccloud.Provider, e ConfigEnv) []string {
	join := func(parts ...string) string {
		sep := "/"
		if e.GOOS == "windows" {
			sep = `\`
		}
		return strings.Join(parts, sep)
	}
	switch p {
	case seccloud.Hetzner:
		if e.GOOS == "windows" && e.AppData != "" {
			return []string{join(e.AppData, "hcloud", "cli.toml")}
		}
		return []string{join(e.Home, ".config", "hcloud", "cli.toml")}
	case seccloud.Scaleway:
		var out []string
		if e.XDGConfig != "" {
			out = append(out, join(e.XDGConfig, "scw", "config.yaml"))
		}
		return append(out, join(e.Home, ".config", "scw", "config.yaml"))
	case seccloud.OVH:
		out := []string{join(e.Home, ".ovh.conf")}
		if e.GOOS != "windows" {
			out = append(out, "/etc/ovh.conf")
		}
		return out
	}
	return nil
}

// ParseConfig reads the key of profile ("" for the command line's active
// one) from a provider's config file bytes.
func ParseConfig(p seccloud.Provider, b []byte, profile string) (Credential, error) {
	switch p {
	case seccloud.Hetzner:
		return parseHcloud(b, profile)
	case seccloud.Scaleway:
		return parseScw(b, profile)
	case seccloud.OVH:
		return parseOVH(b, profile)
	}
	return Credential{}, seccloud.ErrUnknownProvider
}

// parseHcloud reads hcloud's cli.toml: active_context names the default
// context, each [[contexts]] has a name and a token (hcloud's config
// layout).
func parseHcloud(b []byte, profile string) (Credential, error) {
	var cfg struct {
		ActiveContext string `toml:"active_context"`
		Contexts      []struct {
			Name  string `toml:"name"`
			Token string `toml:"token"`
		} `toml:"contexts"`
	}
	if _, err := toml.Decode(string(b), &cfg); err != nil {
		return Credential{}, ErrBadConfig
	}
	name := profile
	if name == "" {
		name = cfg.ActiveContext
	}
	for _, c := range cfg.Contexts {
		if c.Name == name && name != "" {
			if c.Token == "" {
				return Credential{}, ErrNoKey
			}
			return Credential{provider: seccloud.Hetzner, token: c.Token}, nil
		}
	}
	return Credential{}, ErrNoProfile
}

// scwProfile is the part of a scw profile the check reads.
type scwProfile struct {
	AccessKey      string `yaml:"access_key"`
	SecretKey      string `yaml:"secret_key"`
	OrganizationID string `yaml:"default_organization_id"`
}

// parseScw reads scw's config.yaml: the top level is the profile "default",
// active_profile names the active one, profiles holds the named ones, and
// a named profile's missing fields come from the default one (the scw
// config layout of scaleway-sdk-go).
func parseScw(b []byte, profile string) (Credential, error) {
	var cfg struct {
		scwProfile    `yaml:",inline"`
		ActiveProfile string                `yaml:"active_profile"`
		Profiles      map[string]scwProfile `yaml:"profiles"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return Credential{}, ErrBadConfig
	}
	name := profile
	if name == "" {
		name = cfg.ActiveProfile
	}
	got := cfg.scwProfile
	if name != "" && name != "default" {
		named, ok := cfg.Profiles[name]
		if !ok {
			return Credential{}, ErrNoProfile
		}
		if named.SecretKey != "" {
			got.SecretKey = named.SecretKey
		}
		if named.AccessKey != "" {
			got.AccessKey = named.AccessKey
		}
		if named.OrganizationID != "" {
			got.OrganizationID = named.OrganizationID
		}
	}
	if got.SecretKey == "" {
		return Credential{}, ErrNoKey
	}
	return Credential{provider: seccloud.Scaleway, token: got.SecretKey, orgID: got.OrganizationID}, nil
}

// parseOVH reads ovh.conf (INI). A named profile is the section
// [profile:<name>] (ovhcloud-cli); with none, [default] profile= names the
// active one, else the legacy layout: [default] endpoint= (ovh-eu when
// absent) names the section holding the keys (go-ovh).
func parseOVH(b []byte, profile string) (Credential, error) {
	ini, err := readINI(b)
	if err != nil {
		return Credential{}, ErrBadConfig
	}
	section := ""
	switch {
	case profile != "" && profile != "default":
		section = "profile:" + profile
	case ini["default"]["profile"] != "":
		section = "profile:" + ini["default"]["profile"]
	}
	var keys map[string]string
	endpoint := ""
	if section != "" {
		var ok bool
		if keys, ok = ini[section]; !ok {
			return Credential{}, ErrNoProfile
		}
		endpoint = keys["endpoint"]
	} else {
		endpoint = ini["default"]["endpoint"]
		if endpoint == "" {
			endpoint = "ovh-eu"
		}
		keys = ini[endpoint]
	}
	if endpoint == "" {
		endpoint = "ovh-eu"
	}
	c := Credential{provider: seccloud.OVH, appKey: keys["application_key"], appSecret: keys["application_secret"], consumerKey: keys["consumer_key"], endpoint: endpoint}
	if c.appKey == "" || c.appSecret == "" || c.consumerKey == "" {
		if keys["client_id"] != "" || keys["access_token"] != "" {
			return Credential{}, ErrOVHKind
		}
		return Credential{}, ErrNoKey
	}
	if _, ok := ovhAPIs[endpoint]; !ok {
		return Credential{}, fmt.Errorf("%w: the profile's endpoint is not one of ovh-eu, ovh-ca or ovh-us", ErrBadConfig)
	}
	return c, nil
}

// readINI reads sections of key = value lines; ; and # start comments.
func readINI(b []byte) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			cur = strings.TrimSpace(line[1 : len(line)-1])
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, ErrBadConfig
			}
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
			out[cur][strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return out, sc.Err()
}
