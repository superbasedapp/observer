package sdkapptoken

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Prefix tags an app token, so a leaked one is recognisable (secret
// scanners) and never mistaken for an SDK key (sbk_) or a key grant (sbsk1.).
const Prefix = "sbat1_"

// EnvName is the environment variable an app reads its token from (the
// SDKs' SUPERBASED_APP_TOKEN).
const EnvName = "SUPERBASED_APP_TOKEN"

// tokenBytes is the secret's entropy (256 bits).
const tokenBytes = 32

// idBytes is the app id's length in bytes (16 hex characters).
const idBytes = 8

// ScopeSandbox lets an app create, use and delete sandboxes through the node.
const ScopeSandbox = "sdk:sandbox"

// scopes is the closed scope vocabulary.
var scopes = []string{ScopeSandbox}

// Scopes returns the scope vocabulary (a copy).
func Scopes() []string { return slices.Clone(scopes) }

// Status is an app's state.
type Status string

// The app states.
const (
	StatusActive  Status = "active"
	StatusRevoked Status = "revoked"
)

// Event moves an app between states.
type Event string

// EventRevoke ends an app's token for good.
const EventRevoke Event = "revoke"

// transitions is the lifecycle table.
var transitions = map[Status]map[Event]Status{
	StatusActive: {EventRevoke: StatusRevoked},
}

// ErrTransition refuses an event the table does not allow.
var ErrTransition = errors.New("sdkapptoken: that change is not allowed in this state")

// Transition returns the state after ev.
func Transition(s Status, ev Event) (Status, error) {
	if n, ok := transitions[s][ev]; ok {
		return n, nil
	}
	return s, fmt.Errorf("%w (%s an app that is %s)", ErrTransition, ev, s)
}

// Who minted a token: a person at the CLI or on the dashboard.
const (
	MintedByCLI       = "cli"
	MintedByDashboard = "dashboard"
)

// App is one app's record. It never holds the token, only its hash.
type App struct {
	// ID is the node's name for the app ("app_" and 16 hex).
	ID string `json:"id"`
	// Name is what the person called the app.
	Name string `json:"name"`
	// Scopes are what the token may do.
	Scopes []string `json:"scopes"`
	// Profiles are the sandbox profiles a person allowed the app (profile
	// keys: a profile name, or DefaultProfileKey for the backend's default).
	Profiles []string `json:"profiles"`
	// TokenHash is the SHA-256 (hex) of the token.
	TokenHash string `json:"-"`
	Status    Status `json:"status"`
	// MintedBy is MintedByCLI or MintedByDashboard.
	MintedBy  string    `json:"minted_by"`
	CreatedAt time.Time `json:"created_at"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
}

// HasScope reports whether the app holds scope.
func (a App) HasScope(scope string) bool { return slices.Contains(a.Scopes, scope) }

// AllowsProfile reports whether a person allowed the app the profile ("" is
// the backend's default).
func (a App) AllowsProfile(profile string) bool {
	return slices.Contains(a.Profiles, ProfileKey(profile))
}

// DefaultProfileKey names the backend's default profile in an app's
// allowed profiles.
const DefaultProfileKey = "(default)"

// ProfileKey is the key of a profile in an app's allowed list.
func ProfileKey(profile string) string {
	if profile == "" {
		return DefaultProfileKey
	}
	return profile
}

var (
	// nameRE is an app name: what a service name usually is.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$`)
	// profileRE is a profile name kept on a sandbox backend.
	profileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// idRE is an app id.
	idRE = regexp.MustCompile(`^app_[0-9a-f]{16}$`)
)

// CheckName refuses an app name the dashboard could not show plainly.
func CheckName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("the app name %q is not 1 to 64 letters, digits, spaces or . _ - (starting with a letter or digit)", name)
	}
	return nil
}

// CheckProfileName refuses a profile name a backend could not hold.
func CheckProfileName(p string) error {
	if !profileRE.MatchString(p) {
		return fmt.Errorf("the profile name %q is not 1 to 64 letters, digits or . _ - (starting with a letter or digit)", p)
	}
	return nil
}

// ValidID reports whether id is an app id.
func ValidID(id string) bool { return idRE.MatchString(id) }

// CheckScopes refuses a scope outside the vocabulary; an empty list is the
// sandbox scope.
func CheckScopes(asked []string) ([]string, error) {
	if len(asked) == 0 {
		return []string{ScopeSandbox}, nil
	}
	var out []string
	for _, s := range asked {
		if !slices.Contains(scopes, s) {
			return nil, fmt.Errorf("%q is not a scope an app token can hold (%s)", s, strings.Join(scopes, ", "))
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// CheckProfiles turns the profiles a person allows into keys: none is the
// backend's default profile only; "" and DefaultProfileKey both name it.
func CheckProfiles(asked []string) ([]string, error) {
	if len(asked) == 0 {
		return []string{DefaultProfileKey}, nil
	}
	if len(asked) > 32 {
		return nil, fmt.Errorf("%d profiles is more than the 32 one app may be allowed", len(asked))
	}
	var out []string
	for _, p := range asked {
		p = strings.TrimSpace(p)
		if p != "" && p != DefaultProfileKey {
			if err := CheckProfileName(p); err != nil {
				return nil, err
			}
		}
		if k := ProfileKey(p); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, nil
}

// MintRequest is what a person asks for at mint.
type MintRequest struct {
	Name     string
	Scopes   []string
	Profiles []string
	// By is MintedByCLI or MintedByDashboard.
	By string
}

// Mint makes a token and its app record (active) from the random source
// (32 bytes of secret and 8 of id). The token is returned once; the record
// holds its hash. existing are the apps on the node: an active app of the
// same name is refused, so one name always means one token.
func Mint(random io.Reader, req MintRequest, existing []App, now time.Time) (token string, app App, err error) {
	name := strings.TrimSpace(req.Name)
	if err := CheckName(name); err != nil {
		return "", App{}, err
	}
	for _, a := range existing {
		if a.Status == StatusActive && strings.EqualFold(a.Name, name) {
			return "", App{}, fmt.Errorf("an app named %q already has a token (%s); revoke it first or pick another name", name, a.ID)
		}
	}
	if req.By != MintedByCLI && req.By != MintedByDashboard {
		return "", App{}, fmt.Errorf("a token is minted from the CLI or the dashboard, not %q", req.By)
	}
	sc, err := CheckScopes(req.Scopes)
	if err != nil {
		return "", App{}, err
	}
	pr, err := CheckProfiles(req.Profiles)
	if err != nil {
		return "", App{}, err
	}
	buf := make([]byte, tokenBytes+idBytes)
	if _, err := io.ReadFull(random, buf); err != nil {
		return "", App{}, fmt.Errorf("sdkapptoken.Mint: %w", err)
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(buf[:tokenBytes])
	app = App{
		ID: "app_" + hex.EncodeToString(buf[tokenBytes:]), Name: name, Scopes: sc, Profiles: pr,
		TokenHash: Hash(token), Status: StatusActive, MintedBy: req.By, CreatedAt: now.UTC(),
	}
	return token, app, nil
}

// Hash is the stored form of a token.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// tokenRE is the whole shape of a token.
var tokenRE = regexp.MustCompile(`^sbat1_[A-Za-z0-9_-]{43}$`)

// Bearer reads an app token from an Authorization header value ("" when it
// holds none, or holds something that is not an app token).
func Bearer(header string) string {
	h := strings.TrimSpace(header)
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	t := strings.TrimSpace(h[7:])
	if !tokenRE.MatchString(t) {
		return ""
	}
	return t
}

// LooksLikeToken reports whether s carries an app token anywhere (a token
// pasted into a URL's query is refused, never used).
func LooksLikeToken(s string) bool { return strings.Contains(s, Prefix) }

// Refusal is why Check refused: an HTTP status, a closed code and one plain
// sentence.
type Refusal struct {
	Status  int    `json:"-"`
	Code    string `json:"error"`
	Message string `json:"message"`
}

// The refusal codes.
const (
	CodeUnauthorized      = "unauthorized"
	CodeAppRevoked        = "app_revoked"
	CodeInsufficientScope = "insufficient_scope"
)

// Check finds the app the token belongs to and decides whether it may use
// scope. A nil refusal admits. Every record is compared, so the time taken
// does not say which record matched.
func Check(apps []App, token, scope string) (App, *Refusal) {
	if token == "" {
		return App{}, &Refusal{Status: 401, Code: CodeUnauthorized, Message: "This call needs an app token in the Authorization header. A person mints one for this app with `observer apps sandbox token mint <name>` or on the Observer dashboard (Terminals > Settings > Sandboxes, the App sandbox tokens card)."}
	}
	h := []byte(Hash(token))
	found := -1
	for i, a := range apps {
		if subtle.ConstantTimeCompare([]byte(a.TokenHash), h) == 1 {
			found = i
		}
	}
	if found < 0 {
		return App{}, &Refusal{Status: 401, Code: CodeUnauthorized, Message: "This node does not know that app token. A person mints a new one with `observer apps sandbox token mint <name>`."}
	}
	a := apps[found]
	if a.Status != StatusActive {
		return a, &Refusal{Status: 403, Code: CodeAppRevoked, Message: fmt.Sprintf("The app token of %q was revoked. A person mints a new one.", a.Name)}
	}
	if !a.HasScope(scope) {
		return a, &Refusal{Status: 403, Code: CodeInsufficientScope, Message: fmt.Sprintf("The app %q was not given the %s scope.", a.Name, scope)}
	}
	return a, nil
}
