package aigwadmin

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// KeyCommand is what an MCP tool answers instead of taking or returning a
// key: the terminal command the user runs, with the key going in on stdin
// (or out to an owner-only file), never through the AI client.
type KeyCommand struct {
	// ActionRequired is always "run_in_terminal".
	ActionRequired string `json:"action_required"`
	Command        string `json:"command"`
	// Why says, in plain words, why the tool did not do it itself.
	Why string `json:"why"`
}

// flagValueRe is the shape a free-text flag value (a label, a service
// name, a member id) may take in a command this package builds: no quote,
// no newline, no shell metacharacter that ShellQuote would have to carry.
var flagValueRe = regexp.MustCompile(`^[A-Za-z0-9 ._:@/+=,-]{1,128}$`)

// plainArgRe is a value a shell reads as one plain word.
var plainArgRe = regexp.MustCompile(`^[A-Za-z0-9._:/@,+=-]+$`)

// commandArg is one flag of a built command.
type commandArg struct{ flag, value string }

func buildCommand(sub string, args []commandArg, tail ...string) (string, error) {
	parts := []string{"observer aigateway " + sub}
	for _, a := range args {
		if a.value == "" {
			continue
		}
		if !flagValueRe.MatchString(a.value) {
			return "", fmt.Errorf("--%s value %q has characters a command line cannot carry safely", a.flag, a.value)
		}
		parts = append(parts, "--"+a.flag+" "+quoteIfNeeded(a.value))
	}
	parts = append(parts, tail...)
	return strings.Join(parts, " "), nil
}

// quoteIfNeeded quotes a value only when it holds a character a shell
// reads specially, so the common command stays easy to read.
func quoteIfNeeded(v string) string {
	if plainArgRe.MatchString(v) {
		return v
	}
	return ShellQuote(v)
}

const whyKey = "this step needs a provider key or hands back a gateway key, and a key is never taken from or given to an AI client: run the command in your own terminal"

// SetupCommand is the command for `setup`, after the same checks PlanSetup
// makes on this machine (provider, id, base URL).
func SetupCommand(provider, upstreamID, baseURL string, perDeveloper bool) (KeyCommand, error) {
	p, ok := ProviderByID(provider)
	if !ok {
		return KeyCommand{}, fmt.Errorf("unknown provider %q; one of: %s", provider, strings.Join(ProviderIDs(), ", "))
	}
	if upstreamID != "" {
		if err := CheckUpstreamID(upstreamID); err != nil {
			return KeyCommand{}, err
		}
	}
	if baseURL != "" {
		if err := CheckBaseURL(baseURL); err != nil {
			return KeyCommand{}, err
		}
	} else if p.NeedsBaseURL {
		return KeyCommand{}, fmt.Errorf("provider %s needs a base URL", p.ID)
	}
	tail := "--key-stdin"
	if perDeveloper {
		tail = "--per-developer"
	}
	cmd, err := buildCommand("setup", []commandArg{{"provider", p.ID}, {"id", upstreamID}, {"base-url", baseURL}}, tail)
	if err != nil {
		return KeyCommand{}, err
	}
	why := whyKey
	if perDeveloper {
		why = "a change to the organization's gateway is made from your own terminal, where the admin API token lives"
	}
	return KeyCommand{ActionRequired: "run_in_terminal", Command: cmd, Why: why}, nil
}

// AddCommand is the command for `upstreams add`.
func AddCommand(upstreamID, kind, baseURL string, perDeveloper bool) (KeyCommand, error) {
	if err := CheckUpstreamID(upstreamID); err != nil {
		return KeyCommand{}, err
	}
	if err := CheckBaseURL(baseURL); err != nil {
		return KeyCommand{}, err
	}
	tail := "--key-stdin"
	if perDeveloper {
		tail = "--per-developer"
	}
	cmd, err := buildCommand("upstreams add", []commandArg{{"id", upstreamID}, {"kind", kind}, {"base-url", baseURL}}, tail)
	if err != nil {
		return KeyCommand{}, err
	}
	return KeyCommand{ActionRequired: "run_in_terminal", Command: cmd, Why: whyKey}, nil
}

// MintCommand is the command for `keys mint`. out is the file the key goes
// to ("" picks the default the CLI names).
func MintCommand(userID, service, label, out string) (KeyCommand, error) {
	if out == "" {
		out = "./superbased-gateway.key"
	}
	if strings.ContainsAny(out, "\n\r\x00") {
		return KeyCommand{}, fmt.Errorf("the key file path holds a line break")
	}
	cmd, err := buildCommand("keys mint", []commandArg{{"user", userID}, {"service", service}, {"label", label}}, "--out "+quoteIfNeeded(out))
	if err != nil {
		return KeyCommand{}, err
	}
	return KeyCommand{
		ActionRequired: "run_in_terminal", Command: cmd,
		Why: "a minted gateway key is shown once and is never handed to an AI client: the command writes it to a file only you can read, then `observer aigateway env --key-file " + quoteIfNeeded(out) + "` prints the app's settings without the key",
	}, nil
}

// DisableCommand is the command for `upstreams disable`.
func DisableCommand(upstreamID string) (KeyCommand, error) {
	if err := CheckUpstreamID(upstreamID); err != nil {
		return KeyCommand{}, err
	}
	return KeyCommand{
		ActionRequired: "run_in_terminal",
		Command:        "observer aigateway upstreams disable " + upstreamID + " --yes",
		Why:            whyWrite,
	}, nil
}

// PolicySetCommand is the command for `policy set`: the checked document
// goes in on stdin through a quoted heredoc, so the shell expands nothing
// in it. A compact JSON document holds no line break, so it can never
// close the heredoc early.
func PolicySetCommand(doc json.RawMessage) (KeyCommand, error) {
	clean, err := CheckPolicyDocument(doc)
	if err != nil {
		return KeyCommand{}, err
	}
	return KeyCommand{
		ActionRequired: "run_in_terminal",
		Command:        "observer aigateway policy set --stdin --yes <<'SBO_POLICY'\n" + string(clean) + "\nSBO_POLICY",
		Why:            whyWrite,
	}, nil
}

const whyWrite = "a change to the organization's AI gateway is the person's: run the command in your own terminal, where the admin API token lives (an AI client's confirm flag is not the person's word)"
