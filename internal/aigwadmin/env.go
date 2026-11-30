package aigwadmin

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The SDK's AI gateway variables (sdk/go/aigateway.go EnvAIGatewayURL and
// EnvAIGatewayKey; every SDK reads the same two).
const (
	EnvGatewayURL = "SUPERBASED_AI_GATEWAY_URL"
	EnvGatewayKey = "SUPERBASED_AI_GATEWAY_KEY"
)

// EnvLine is one variable an app needs. A key is never a Value: it is named
// by KeyFile, the owner-only file `keys mint --out` wrote, and the shell
// form reads it from there when the app starts.
type EnvLine struct {
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
	// Comment is a plain-words note printed above the line.
	Comment string `json:"comment,omitempty"`
}

// EnvResult is `observer aigateway env`.
type EnvResult struct {
	UpstreamID    string    `json:"upstream_id"`
	Client        string    `json:"client"`
	GatewayURL    string    `json:"gateway_url"`
	ClientBaseURL string    `json:"client_base_url"`
	Lines         []EnvLine `json:"lines"`
}

// clientEnv is the client-family table: the variables a provider's own
// client reads its address and key from, for an app that does not use the
// superbased SDK helpers. One test case per row.
//
// A row's key variable is printed only when every client that reads it also
// reads the row's address variable: a client that read the key but not the
// address would send the gateway key to the provider itself. keyVar "" means
// no key line, and note says where the key goes instead.
var clientEnv = []struct {
	client, urlVar, keyVar, note string
}{
	{"openai", "OPENAI_BASE_URL", "OPENAI_API_KEY", ""},
	{"anthropic", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", ""},
	{"azure_openai", "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY", ""},
	// The Google Gen AI Go SDK and the Gemini CLI read
	// GOOGLE_GEMINI_BASE_URL, but the Python SDK ignores it while it still
	// reads GEMINI_API_KEY: a GEMINI_API_KEY line would send the gateway key
	// to generativelanguage.googleapis.com from a Python app. So no key line;
	// the app sets the base URL and the key in code.
	{"gemini", "GOOGLE_GEMINI_BASE_URL", "", "no GEMINI_API_KEY line: the Google Gen AI Python SDK reads GEMINI_API_KEY but not GOOGLE_GEMINI_BASE_URL, so it would send the gateway key to Google. Set the base URL and the key in code (Python: genai.Client(api_key=\"unused\", http_options={\"base_url\": <this address>, \"headers\": {\"x-api-key\": os.environ[\"" + EnvGatewayKey + "\"]}})), and never put the gateway key in GEMINI_API_KEY. That is for a member's own key: an app key (bound to a service) is refused on Gemini's native methods (403 app_endpoint_not_allowed); for an app, add Gemini as an openai_compatible upstream at https://generativelanguage.googleapis.com (the gateway adds its /v1beta/openai path) and use the OpenAI lines"},
}

// kindClients is the client family a kind's address must name before env
// prints the client's own variables: an older org server names native
// Gemini's client "openai", and OPENAI_* lines for it would be wrong, so
// they are left out (review item 10).
var kindClients = map[string]string{"gemini": "gemini"}

// EnvLines builds the variables for one upstream from the address document.
// upstreamID may be "" when the organization has exactly one enabled
// upstream. keyFile is the file holding the app's gateway key ("" when the
// user has not minted one yet: the key line then says how).
func EnvLines(a Address, upstreamID, keyFile string) (EnvResult, error) {
	u, err := pickAddressUpstream(a, upstreamID)
	if err != nil {
		return EnvResult{}, err
	}
	// Everything below is server-supplied and ends up in lines a shell may
	// eval: the upstream id must be one (CheckUpstreamID), and an address
	// must be a plain URL with no quote, space or control character.
	if err := CheckUpstreamID(u.UpstreamID); err != nil {
		return EnvResult{}, fmt.Errorf("the organization named an upstream this machine will not print: %w", err)
	}
	if strings.ContainsAny(keyFile, "\n\r\x00'\"") {
		return EnvResult{}, errors.New("the key file path holds a quote or a line break")
	}
	if a.BaseURL == nil || *a.BaseURL == "" {
		where := ""
		if a.Listener != "" {
			where = " (it listens on " + a.Listener + ")"
		}
		return EnvResult{}, fmt.Errorf("the organization server cannot state the gateway's public address%s: it has no external URL with a gateway path prefix set; ask the server's operator for the address, or pass it to the SDK yourself", where)
	}
	gw := strings.TrimRight(*a.BaseURL, "/") + "/" + u.UpstreamID
	clientURL := gw
	if u.ClientBaseURL != nil && *u.ClientBaseURL != "" {
		clientURL = *u.ClientBaseURL
	}
	for _, v := range []string{gw, clientURL} {
		if !plainURL(v) {
			return EnvResult{}, fmt.Errorf("the organization's gateway address is not a plain https URL this machine will print")
		}
	}
	res := EnvResult{UpstreamID: u.UpstreamID, Client: u.Client, GatewayURL: gw, ClientBaseURL: clientURL}
	keyComment := ""
	if keyFile == "" {
		keyComment = "no key file given: mint a key with `observer aigateway keys mint --out <file>`, then run env again with --key-file <file>"
	}
	res.Lines = append(res.Lines,
		EnvLine{Name: EnvGatewayURL, Value: gw, Comment: "the superbased SDK helpers (sdk/*: aigateway) read these two"},
		EnvLine{Name: EnvGatewayKey, KeyFile: keyFile, Comment: keyComment},
	)
	if want, ok := kindClients[u.Kind]; ok && want != u.Client {
		res.Lines = append(res.Lines, EnvLine{Comment: "this organization server names no " + want + " client address for upstream " + u.UpstreamID + "; set the client's base URL yourself from " + EnvGatewayURL})
		return finishEnv(res, u), nil
	}
	for _, r := range clientEnv {
		if r.client != u.Client {
			continue
		}
		res.Lines = append(res.Lines, EnvLine{Name: r.urlVar, Value: clientURL, Comment: "or point the " + r.client + " client at the gateway directly"})
		if r.keyVar == "" {
			res.Lines = append(res.Lines, EnvLine{Comment: r.note})
			continue
		}
		res.Lines = append(res.Lines, EnvLine{Name: r.keyVar, KeyFile: keyFile})
	}
	return finishEnv(res, u), nil
}

// finishEnv notes an upstream that is off.
func finishEnv(res EnvResult, u AddressUpstream) EnvResult {
	if !u.Enabled {
		res.Lines[0].Comment = "upstream " + u.UpstreamID + " is off: the gateway refuses calls to it until it is turned on in the dashboard. " + res.Lines[0].Comment
	}
	return res
}

// plainURL reports whether v is an http(s) URL with no character a shell
// or a .env parser reads specially.
func plainURL(v string) bool {
	if !strings.HasPrefix(v, "https://") && !strings.HasPrefix(v, "http://") {
		return false
	}
	for _, r := range v {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("'\"`$\\;|&<>(){}", r) {
			return false
		}
	}
	return true
}

// commentText strips control characters (a line break above all) from a
// comment, so text in it can never start a line of its own.
func commentText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func pickAddressUpstream(a Address, id string) (AddressUpstream, error) {
	if id != "" {
		for _, u := range a.Upstreams {
			if u.UpstreamID == id {
				return u, nil
			}
		}
		return AddressUpstream{}, fmt.Errorf("this organization has no upstream %q; it has: %s", id, upstreamIDs(a.Upstreams, false))
	}
	var enabled []AddressUpstream
	for _, u := range a.Upstreams {
		if u.Enabled {
			enabled = append(enabled, u)
		}
	}
	switch len(enabled) {
	case 0:
		return AddressUpstream{}, errors.New("this organization has no enabled upstream: run `observer aigateway setup --provider <id> --key-stdin` first")
	case 1:
		return enabled[0], nil
	default:
		return AddressUpstream{}, fmt.Errorf("this organization has several upstreams; name one with --upstream: %s", upstreamIDs(enabled, true))
	}
}

func upstreamIDs(ups []AddressUpstream, onlyEnabled bool) string {
	var ids []string
	for _, u := range ups {
		if !onlyEnabled || u.Enabled {
			ids = append(ids, u.UpstreamID)
		}
	}
	if len(ids) == 0 {
		return "none"
	}
	return strings.Join(ids, ", ")
}

// The env output formats.
const (
	FormatShell  = "shell"
	FormatDotenv = "dotenv"
	FormatJSON   = "json"
)

// Render prints the lines in format. The shell form reads a key from its
// file when the line runs (`export K="$(cat 'file')"`), so the key itself
// never appears; the dotenv form cannot run a command, so a key line is a
// comment naming the file to copy the key from.
func Render(res EnvResult, format string) (string, error) {
	var b strings.Builder
	switch format {
	case FormatJSON:
		out, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return "", fmt.Errorf("aigwadmin: encode env: %w", err)
		}
		return string(out) + "\n", nil
	case FormatShell, "":
		for _, l := range res.Lines {
			if l.Comment != "" {
				fmt.Fprintf(&b, "# %s\n", commentText(l.Comment))
			}
			switch {
			case l.Name == "":
			case l.KeyFile != "":
				fmt.Fprintf(&b, "export %s=\"$(cat %s)\"\n", l.Name, ShellQuote(l.KeyFile))
			case l.Value != "":
				fmt.Fprintf(&b, "export %s=%s\n", l.Name, ShellQuote(l.Value))
			default:
				fmt.Fprintf(&b, "# export %s=<your sbo-vk- gateway key>\n", l.Name)
			}
		}
	case FormatDotenv:
		for _, l := range res.Lines {
			if l.Comment != "" {
				fmt.Fprintf(&b, "# %s\n", commentText(l.Comment))
			}
			switch {
			case l.Name == "":
			case l.KeyFile != "":
				fmt.Fprintf(&b, "# %s= the key in %s (a .env file cannot read a file; copy it in yourself and keep this file out of version control)\n", l.Name, commentText(l.KeyFile))
			case l.Value != "":
				// Single-quoted: dotenv parsers expand nothing inside, and
				// the value holds no quote (plainURL).
				fmt.Fprintf(&b, "%s='%s'\n", l.Name, l.Value)
			default:
				fmt.Fprintf(&b, "# %s=<your sbo-vk- gateway key>\n", l.Name)
			}
		}
	default:
		return "", fmt.Errorf("format %q must be shell, dotenv or json", format)
	}
	return b.String(), nil
}

// ShellQuote quotes s for a POSIX shell: single quotes, with each inner
// single quote closed, escaped and reopened.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
