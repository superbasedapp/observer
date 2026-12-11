package sandhold

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// secrets.go is the node's org secrets (SandHold decision 2026-12-02,
// contract vectors secret-*, secrets, profile-secret-*,
// sandbox-create-secrets): write-only values an org admin adds with the
// hosts they are for. A sandbox started with a bound secret sees a
// placeholder, and the node's egress proxy puts the real value in only on
// requests to those hosts, which join the sandbox's allow list; a plain
// secret (the sandbox reads the value) is an explicit choice. Observer
// reads names, hosts and bound state, never a value; a value it is given to
// set (from standard input or a prompt, never the command line) goes
// straight to the node and is not kept.

// Secret is one org secret's metadata as the node shows it.
type Secret struct {
	Name string `json:"name"`
	// Hosts are where the value may go; empty for a plain secret.
	Hosts []string `json:"hosts"`
	// Bound: a sandbox sees a placeholder. A node from before 2026-12-02
	// does not send it; it is then len(Hosts) > 0.
	Bound     bool      `json:"bound"`
	CreatedAt time.Time `json:"createdAt"`
	CreatedBy string    `json:"createdBy"`
	UpdatedAt time.Time `json:"updatedAt"`
	UpdatedBy string    `json:"updatedBy"`
	// Warning is the node's word on a plain secret's save.
	Warning string `json:"warning,omitempty"`
}

// SecretLink is one secret a profile links, with its hosts and bound state
// (Missing: the org no longer has it).
type SecretLink struct {
	Name    string   `json:"name"`
	Hosts   []string `json:"hosts"`
	Bound   bool     `json:"bound"`
	Missing bool     `json:"missing,omitempty"`
}

// ProfileNetwork is the network a sandbox from a profile gets, as the node
// derives it: the profile's own hosts plus its bound secrets' hosts.
type ProfileNetwork struct {
	Mode        string              `json:"mode"`
	Allow       []string            `json:"allow"`
	FromProfile []string            `json:"fromProfile"`
	FromSecrets map[string][]string `json:"fromSecrets"`
	Open        bool                `json:"open,omitempty"`
}

// The node's codes for a secret's refusals.
const (
	CodeSecretHostsRequired      = "secret_hosts_required" //nolint:gosec // G101: a refusal code, not a credential
	CodeSecretHostsBeyondCeiling = "secret_hosts_beyond_ceiling"
)

// PlainSecretWarning is what a plain secret means, said wherever one is
// set or linked.
const PlainSecretWarning = "a sandbox started with a plain secret sees its real value: any code in it can read, print or send it; bind it to the hosts it is for and the sandbox sees only a placeholder"

var secretName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidSecretName reports whether name may be a secret's name (and so be
// put in a path).
func ValidSecretName(name string) bool { return secretName.MatchString(name) }

// ErrSecretName is a name that cannot be a secret's. It never quotes the
// name: a value pasted in its place would be echoed.
var ErrSecretName = errors.New("that is not a secret's name (letters, digits and _, not starting with a digit, at most 64 characters); it is not repeated here, in case it was a value")

func secretPath(name string) (string, error) {
	if !ValidSecretName(name) {
		return "", ErrSecretName
	}
	return "/v1/secrets/" + name, nil
}

func (s *Secret) clean() {
	s.Name, s.CreatedBy, s.UpdatedBy, s.Warning = PlainLine(s.Name), PlainLine(s.CreatedBy), PlainLine(s.UpdatedBy), PlainLine(s.Warning)
	for i := range s.Hosts {
		s.Hosts[i] = PlainLine(s.Hosts[i])
	}
	if s.Hosts == nil {
		s.Hosts = []string{}
	}
	s.Bound = s.Bound || len(s.Hosts) > 0
}

// HostsWords says a secret's hosts, or that it is plain.
func (s Secret) HostsWords() string { return secretHostsSaid(s.Hosts, s.Bound, false) }

// Words says a link's hosts, or that it is plain or missing.
func (l SecretLink) Words() string { return secretHostsSaid(l.Hosts, l.Bound, l.Missing) }

// secretHostsSaid says a secret's hosts, or that it is plain or missing.
func secretHostsSaid(hosts []string, bound, missing bool) string {
	switch {
	case missing:
		return "missing (set it again, or unlink it)"
	case bound || len(hosts) > 0:
		return "bound to " + strings.Join(hosts, ", ") + " (the sandbox sees a placeholder)"
	}
	return "plain (the sandbox sees the real value)"
}

// Words says the network a sandbox from the profile gets, with what its
// secrets add.
func (n ProfileNetwork) Words() string {
	reach := "nothing"
	switch {
	case n.Mode == NetworkOpen || n.Open:
		reach = "open, where the org allows it"
	case len(n.Allow) > 0:
		reach = strings.Join(n.Allow, ", ")
	}
	if len(n.FromSecrets) == 0 {
		return PlainLine(reach)
	}
	return PlainLine(reach + " (its secrets add " + SecretHostsWords(n.FromSecrets) + ")")
}

// SecretHostsWords says which hosts each secret adds, by name.
func SecretHostsWords(m map[string][]string) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = n + " -> " + strings.Join(m[n], ", ")
	}
	return strings.Join(parts, "; ")
}

// ListSecrets is the org's secrets: names, hosts and bound state.
func (c *Client) ListSecrets(ctx context.Context) ([]Secret, error) {
	var out struct {
		Secrets []Secret `json:"secrets"`
	}
	if err := c.Do(ctx, http.MethodGet, "/v1/secrets", nil, &out); err != nil {
		return nil, err
	}
	keep := out.Secrets[:0]
	for _, s := range out.Secrets {
		s.clean()
		if ValidSecretName(s.Name) {
			keep = append(keep, s)
		}
	}
	return keep, nil
}

// GetSecret reads one secret's metadata. A node from before 2026-12-02 has
// no such route: the secret is then found in the list.
func (c *Client) GetSecret(ctx context.Context, name string) (Secret, error) {
	p, err := secretPath(name)
	if err != nil {
		return Secret{}, err
	}
	var out Secret
	err = c.Do(ctx, http.MethodGet, p, nil, &out)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusMethodNotAllowed {
		list, lerr := c.ListSecrets(ctx)
		if lerr != nil {
			return Secret{}, lerr
		}
		for _, s := range list {
			if s.Name == name {
				return s, nil
			}
		}
		return Secret{}, fmt.Errorf("no secret %s", name)
	}
	if err != nil {
		return Secret{}, err
	}
	out.clean()
	return out, nil
}

// PutSecret adds or replaces a secret: bound to hosts, or plain (the
// sandbox reads the value), never both. Org admins only (the node refuses
// API keys: they are never admin). value is sent once and not kept.
func (c *Client) PutSecret(ctx context.Context, name, value string, hosts []string, plain bool) (Secret, error) {
	p, err := secretPath(name)
	if err != nil {
		return Secret{}, err
	}
	switch {
	case value == "":
		return Secret{}, errors.New("the value is empty")
	case plain && len(hosts) > 0:
		return Secret{}, errors.New("a secret is either bound to hosts or plain, not both")
	case !plain && len(hosts) == 0:
		return Secret{}, fmt.Errorf("say which hosts %s is for (or choose plain, only if code in the sandbox must read the value)", name)
	}
	for _, h := range hosts {
		if h == "" || len(h) > 253 || strings.ContainsAny(h, " /:@") || strings.ContainsFunc(h, func(r rune) bool { return r < 0x21 || r == 0x7f }) {
			return Secret{}, fmt.Errorf("%q is not a host name", PlainLine(h))
		}
	}
	body := map[string]any{"value": value}
	if plain {
		body["plain"] = true
	} else {
		body["hosts"] = hosts
	}
	var out Secret
	err = c.Do(ctx, http.MethodPut, p, body, &out)
	clear(body)
	if err != nil {
		// The node is not expected to echo the value in a refusal; this
		// makes sure no caller ever prints it.
		scrubAPIError(err, []sandboxremote.BoundCredential{{Name: name, Value: value}})
		return Secret{}, err
	}
	out.clean()
	return out, nil
}

// DeleteSecret deletes a secret (org admins only).
func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	p, err := secretPath(name)
	if err != nil {
		return err
	}
	return c.Do(ctx, http.MethodDelete, p, nil, nil)
}
