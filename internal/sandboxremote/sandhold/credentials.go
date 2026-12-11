package sandhold

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// credentials.go is the create-time credential of a SandHold sandbox (the
// gateway model route, SandHold phase 3): a value the node holds bound to
// hosts, which the box sees only as a placeholder. The request and answer
// shapes are SandHold's at 579aec2bc9 as its source states them; SandHold's
// contract has no file for them yet, so our own dated fixture stands in
// (testdata/ours/, labelled as ours) until the official files land.
//
// The node's rules, checked here before anything is sent:
//   - at most MaxCredentials credentials (create-time credentials and the
//     sandbox's host-bound secrets together);
//   - a name is an environment variable name ([A-Za-z_][A-Za-z0-9_]{0,63}),
//     unique in the create;
//   - a value is 1 byte to 8 KiB with no CR, LF or NUL;
//   - every host is in the sandbox's own network allow list (else the node
//     answers 400 "host X is not in the sandbox's network allow list").

// MaxCredentials bounds a create's bound credentials.
const MaxCredentials = 16

// maxCredentialValue bounds one credential's value.
const maxCredentialValue = 8 << 10

var credentialName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// placeholderShape is the placeholder the node puts in a box in place of a
// bound credential: "sandhold-ph-" + 32 hex (contract README).
var placeholderShape = regexp.MustCompile(`^sandhold-ph-[0-9a-fA-F]{32}$`)

// CreateCredential is one credential of a create. Its value is in the
// request body only: String and GoString never print it.
type CreateCredential struct {
	Name  string   `json:"name"`
	Value string   `json:"value"`
	Hosts []string `json:"hosts"`
}

// String names the credential and its hosts, never its value.
func (c CreateCredential) String() string {
	return c.Name + " bound to " + strings.Join(c.Hosts, ",") + " ([redacted])"
}

// GoString is String.
func (c CreateCredential) GoString() string { return c.String() }

// createCredentials maps the spec's bound credentials onto the create,
// checking the node's rules first: a create the node would refuse is not
// sent, and the refusal never carries the value.
func createCredentials(creds []sandboxremote.BoundCredential, allow []string) ([]CreateCredential, error) {
	if len(creds) == 0 {
		return nil, nil
	}
	if len(creds) > MaxCredentials {
		return nil, fmt.Errorf("sandhold: %d bound credentials, the node takes at most %d", len(creds), MaxCredentials)
	}
	if len(allow) == 0 {
		return nil, fmt.Errorf("sandhold: a bound credential needs the sandbox's network allow list to name its hosts")
	}
	seen := map[string]bool{}
	out := make([]CreateCredential, 0, len(creds))
	for _, c := range creds {
		if !credentialName.MatchString(c.Name) {
			return nil, fmt.Errorf("sandhold: %q is not an environment variable name for a bound credential", PlainLine(c.Name))
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("sandhold: the bound credential %s is named twice", c.Name)
		}
		seen[c.Name] = true
		if n := len(c.Value); n == 0 || n > maxCredentialValue {
			return nil, fmt.Errorf("sandhold: the bound credential %s is %d bytes; the node takes 1 byte to 8 KiB", c.Name, n)
		}
		if strings.ContainsAny(c.Value, "\r\n\x00") {
			return nil, fmt.Errorf("sandhold: the bound credential %s holds a line break or a NUL, which the node refuses", c.Name)
		}
		if len(c.Hosts) == 0 {
			return nil, fmt.Errorf("sandhold: the bound credential %s names no host", c.Name)
		}
		for _, h := range c.Hosts {
			if !slices.Contains(allow, h) {
				return nil, fmt.Errorf("sandhold: the bound credential %s names host %s, which is not in the sandbox's network allow list", c.Name, PlainLine(h))
			}
		}
		out = append(out, CreateCredential{Name: c.Name, Value: c.Value, Hosts: slices.Clone(c.Hosts)})
	}
	return out, nil
}

// checkCredentials refuses an answer that does not show every asked
// credential bound to exactly its hosts behind a placeholder, or that
// carries a value anywhere: the node did not take the credential the way
// the route needs (an older node ignoring the field, a different binding),
// so the box is not used.
func checkCredentials(asked []sandboxremote.BoundCredential, sb Sandbox) error {
	if len(asked) == 0 {
		return nil
	}
	b, err := json.Marshal(sb)
	if err != nil {
		return fmt.Errorf("the node's answer for sandbox %s could not be checked for its credentials", sb.ID)
	}
	for _, v := range sandboxremote.BoundSecrets(asked) {
		if strings.Contains(string(b), v) {
			return fmt.Errorf("the node's answer for sandbox %s carried a bound credential's value", sb.ID)
		}
	}
	for _, a := range asked {
		i := slices.IndexFunc(sb.Credentials, func(g SandboxCredential) bool { return g.Name == a.Name })
		if i < 0 {
			return fmt.Errorf("the node did not report the bound credential %s for sandbox %s, so it may not hold it (a node older than create-time credentials ignores them)", a.Name, sb.ID)
		}
		g := sb.Credentials[i]
		if !placeholderShape.MatchString(g.Placeholder) {
			return fmt.Errorf("the node reported no placeholder for the bound credential %s of sandbox %s", a.Name, sb.ID)
		}
		want, got := slices.Clone(a.Hosts), slices.Clone(g.Hosts)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(want, got) {
			return fmt.Errorf("the node bound the credential %s of sandbox %s to %s, not to %s", a.Name, sb.ID, strings.Join(got, ","), strings.Join(want, ","))
		}
	}
	return nil
}

// scrubAPIError removes the bound credentials' values from a node's
// refusal in place (a credential refusal is a plain 400 whose message the
// run shows): the node is not expected to echo a value, and this makes sure.
func scrubAPIError(err error, creds []sandboxremote.BoundCredential) {
	if len(creds) == 0 || err == nil {
		return
	}
	secrets := sandboxremote.BoundSecrets(creds)
	var ae *APIError
	if errors.As(err, &ae) {
		ae.Msg = sandboxremote.Redact(ae.Msg, secrets)
		ae.Fix = sandboxremote.Redact(ae.Fix, secrets)
		ae.Code = sandboxremote.Redact(ae.Code, secrets)
	}
}
