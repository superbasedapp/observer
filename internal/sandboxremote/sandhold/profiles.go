package sandhold

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// profiles.go is the node's sandbox profiles (SandHold decision 2026-12-01:
// templates renamed, contract vectors profile-*, profiles, templates,
// sandbox-create-profile): a named setup the node keeps per org (an org
// profile, saved by org admins only) or per member (personal). SandHold is
// the single source of truth: Observer reads and writes them over the
// connection it already has and keeps nothing but the default profile's
// name ([terminal.sandbox.hosted.sandhold].template). One client serves the
// dashboard routes and `observer sandbox profiles`.
//
// Every write is conditional: an edit or delete sends the ETag it read
// (If-Match) and a create sends If-None-Match: *, so an edit made elsewhere
// in between comes back as ErrProfileChanged ("reload it"), never a silent
// overwrite. A profile carries the names of org secrets, never a value.

// ProfileSize is a profile's sandbox size in the node's quantities, the
// same words a create's answer gives (Size).
type ProfileSize = Size

// ProfileSetup is what a profile sets up (the node's Setup).
type ProfileSetup struct {
	Image          string         `json:"image,omitempty"`
	Isolation      string         `json:"isolation,omitempty"`
	Trust          string         `json:"trust,omitempty"`
	Network        *CreateNetwork `json:"network,omitempty"`
	TimeoutSeconds int64          `json:"timeoutSeconds,omitempty"`
	Workspace      bool           `json:"workspace,omitempty"`
	// Secrets are org secret names, set as environment variables in each
	// sandbox; the node never sends a value.
	Secrets []string `json:"secrets,omitempty"`
	// Init is a setup command run as the sandbox's user; Packages are
	// Debian packages installed as root first. Both run before the node
	// hands the sandbox over.
	Init     string            `json:"init,omitempty"`
	Packages []string          `json:"packages,omitempty"`
	Size     *ProfileSize      `json:"size,omitempty"`
	Workdir  string            `json:"workdir,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
}

// Profile is one profile as the node shows it to its member.
type Profile struct {
	Name  string `json:"name"`
	About string `json:"about"`
	Owner string `json:"owner"`
	// Shared is an org profile (Scope "org"); otherwise it is its owner's
	// (Scope "personal").
	Shared bool   `json:"shared"`
	Scope  string `json:"scope"`
	// Mine: this member may change and delete it.
	Mine    bool         `json:"mine"`
	Version int64        `json:"version"`
	ETag    string       `json:"etag"`
	Setup   ProfileSetup `json:"setup"`
	// From a node with secret hosts (2026-12-02): the secrets it links
	// with their hosts and bound state, the network a sandbox from it gets
	// (its own hosts plus its bound secrets'), what to fix (a plain or
	// missing secret) and why its sandboxes start cold. Nil or empty from
	// an older node.
	SecretLinks []SecretLink    `json:"secretLinks,omitempty"`
	Network     *ProfileNetwork `json:"network,omitempty"`
	Warnings    []string        `json:"warnings,omitempty"`
	StartNote   string          `json:"startNote,omitempty"`
	Command     string          `json:"command"`
	CreatedAt   time.Time       `json:"createdAt"`
	UpdatedAt   time.Time       `json:"updatedAt"`
}

// ProfileSave is the body of a save.
type ProfileSave struct {
	Setup  ProfileSetup `json:"setup"`
	About  string       `json:"about,omitempty"`
	Shared bool         `json:"shared,omitempty"`
}

// The node's codes for a conditional write that did not hold.
const (
	CodeProfileChanged = "profile_changed"
	CodeProfileExists  = "profile_exists"
)

// ErrProfileChanged: the profile changed (or went) since it was read; read
// it again and redo the edit. ErrProfileExists: a create found the name
// taken.
var (
	ErrProfileChanged = errors.New("the profile was changed since it was read")
	ErrProfileExists  = errors.New("a profile with that name exists")
)

// The bounds Observer checks before a save goes out (the node checks
// everything again, with the org's rules).
const (
	profileNameMax  = 40
	profileAboutMax = 200
	profileListMax  = 64
	profileWordMax  = 253
	profileInitMax  = 8 << 10
	profileEnvMax   = 4 << 10
)

var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// ValidProfileName reports whether name may be a profile's name (and so be
// put in a path).
func ValidProfileName(name string) bool { return profileName.MatchString(name) }

func profilePath(name string) (string, error) {
	if !ValidProfileName(name) {
		return "", fmt.Errorf("%q cannot be a profile's name: use lowercase letters, digits and dashes, at most %d characters", PlainLine(name), profileNameMax)
	}
	return "/v1/profiles/" + name, nil
}

// clean removes control characters from every word the node sent.
func (p *Profile) clean() {
	for _, s := range []*string{&p.Name, &p.About, &p.Owner, &p.Scope, &p.ETag, &p.Command, &p.StartNote} {
		*s = PlainLine(*s)
	}
	for i := range p.Warnings {
		p.Warnings[i] = PlainLine(p.Warnings[i])
	}
	for i := range p.SecretLinks {
		l := &p.SecretLinks[i]
		l.Name = PlainLine(l.Name)
		for j := range l.Hosts {
			l.Hosts[j] = PlainLine(l.Hosts[j])
		}
	}
	if n := p.Network; n != nil {
		n.Mode = PlainLine(n.Mode)
		for _, l := range [][]string{n.Allow, n.FromProfile} {
			for i := range l {
				l[i] = PlainLine(l[i])
			}
		}
		fs := make(map[string][]string, len(n.FromSecrets))
		for k, hs := range n.FromSecrets {
			for i := range hs {
				hs[i] = PlainLine(hs[i])
			}
			fs[PlainLine(k)] = hs
		}
		n.FromSecrets = fs
	}
	if p.Scope == "" {
		p.Scope = "personal"
		if p.Shared {
			p.Scope = "org"
		}
	}
	if p.ETag == "" && p.Version > 0 {
		p.ETag = strconv.Quote(strconv.FormatInt(p.Version, 10))
	}
	s := &p.Setup
	for _, w := range []*string{&s.Image, &s.Isolation, &s.Trust, &s.Workdir} {
		*w = PlainLine(*w)
	}
	s.Init = Plain(s.Init)
	for _, l := range [][]string{s.Secrets, s.Packages} {
		for i := range l {
			l[i] = PlainLine(l[i])
		}
	}
	if s.Network != nil {
		for i := range s.Network.Allow {
			s.Network.Allow[i] = PlainLine(s.Network.Allow[i])
		}
	}
	if z := s.Size; z != nil {
		z.CPU, z.Memory, z.Disk = PlainLine(z.CPU), PlainLine(z.Memory), PlainLine(z.Disk)
	}
	if len(s.Env) > 0 {
		env := make(map[string]string, len(s.Env))
		for k, v := range s.Env {
			env[PlainLine(k)] = PlainLine(v)
		}
		s.Env = env
	}
}

// Words says what a profile sets up in one line, in the node's words.
func (s ProfileSetup) Words() string {
	var parts []string
	if s.Isolation != "" {
		parts = append(parts, TierTitle(s.Isolation))
	} else {
		parts = append(parts, "the account's isolation")
	}
	switch {
	case s.Network != nil && s.Network.Open:
		parts = append(parts, "network open")
	case s.Network != nil && len(s.Network.Allow) > 0:
		parts = append(parts, "reaches "+strings.Join(s.Network.Allow, ", "))
	default:
		parts = append(parts, "network none")
	}
	if s.TimeoutSeconds > 0 {
		parts = append(parts, fmt.Sprintf("lives %d min", s.TimeoutSeconds/60))
	}
	if s.Image != "" {
		parts = append(parts, "image "+s.Image)
	}
	if len(s.Packages) > 0 {
		parts = append(parts, "packages "+strings.Join(s.Packages, ", "))
	}
	if len(s.Secrets) > 0 {
		parts = append(parts, "secrets "+strings.Join(s.Secrets, ", "))
	}
	if z := s.Size; z != nil && (z.CPU != "" || z.Memory != "" || z.Disk != "") {
		var sz []string
		for _, x := range [][2]string{{z.CPU, " CPU"}, {z.Memory, " memory"}, {z.Disk, " disk"}} {
			if x[0] != "" {
				sz = append(sz, x[0]+x[1])
			}
		}
		parts = append(parts, "size "+strings.Join(sz, ", "))
	}
	if s.Workdir != "" {
		parts = append(parts, "starts in "+s.Workdir)
	}
	if n := len(s.Env); n == 1 {
		parts = append(parts, "1 variable")
	} else if n > 1 {
		parts = append(parts, fmt.Sprintf("%d variables", n))
	}
	if s.Init != "" {
		parts = append(parts, "runs a setup command")
	}
	return PlainLine(strings.Join(parts, " · "))
}

// Problem checks a save before it goes out: short plain words, bounded
// lists ("" when fine). The node judges the rest against the org's rules.
func (in ProfileSave) Problem() string {
	bad := func(s string, max int) bool {
		return len(s) > max || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	s := in.Setup
	switch {
	case bad(in.About, profileAboutMax):
		return "the description is too long or holds a control character"
	case bad(s.Image, profileWordMax) || bad(s.Isolation, profileWordMax) || bad(s.Trust, profileWordMax) || bad(s.Workdir, profileWordMax):
		return "a word of the setup is too long or holds a control character"
	case len(s.Init) > profileInitMax || strings.ContainsRune(s.Init, 0):
		return "the setup command is too long"
	case len(s.Packages) > profileListMax || len(s.Secrets) > profileListMax || len(s.Env) > profileListMax:
		return "too many packages, secrets or variables"
	case s.Network != nil && len(s.Network.Allow) > profileListMax:
		return "too many hosts"
	}
	return s.listProblem()
}

// listProblem checks the setup's lists word by word ("" when fine).
func (s ProfileSetup) listProblem() string {
	bad := func(w string, max int) bool {
		return len(w) > max || strings.ContainsFunc(w, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	for _, l := range [][]string{s.Packages, s.Secrets} {
		for _, w := range l {
			if w == "" || bad(w, profileWordMax) {
				return "a package or secret name is empty, too long or holds a control character"
			}
		}
	}
	if s.Network != nil {
		for _, h := range s.Network.Allow {
			if h == "" || bad(h, profileWordMax) || strings.ContainsAny(h, " /") {
				return "a host name is empty, too long or not a host name"
			}
		}
	}
	if z := s.Size; z != nil && (bad(z.CPU, 32) || bad(z.Memory, 32) || bad(z.Disk, 32)) {
		return "a size is too long or holds a control character"
	}
	for k, v := range s.Env {
		if k == "" || bad(k, 128) || bad(v, profileEnvMax) {
			return "a variable's name or value is empty, too long or holds a control character"
		}
	}
	return ""
}

// profileErr turns the node's conflict answers into the sentinels.
func profileErr(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusPreconditionFailed {
		return err
	}
	switch ae.Code {
	case CodeProfileExists:
		return fmt.Errorf("%w: %w", ErrProfileExists, err)
	default:
		return fmt.Errorf("%w: %w", ErrProfileChanged, err)
	}
}

// ListProfiles is every profile this member may start: their own and the
// org's (an org admin sees every member's). A node from before profiles
// answers the same list as /v1/templates.
func (c *Client) ListProfiles(ctx context.Context) ([]Profile, error) {
	var ps []Profile
	err := c.Do(ctx, http.MethodGet, "/v1/profiles", nil, &ps)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		ps, err = nil, c.Do(ctx, http.MethodGet, "/v1/templates", nil, &ps)
	}
	if err != nil {
		return nil, err
	}
	for i := range ps {
		ps[i].clean()
	}
	ps = slices.DeleteFunc(ps, func(p Profile) bool { return !ValidProfileName(p.Name) })
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Shared != ps[j].Shared {
			return ps[i].Shared
		}
		return ps[i].Name < ps[j].Name
	})
	return ps, nil
}

// GetProfile reads one profile (its ETag is what an edit sends back).
func (c *Client) GetProfile(ctx context.Context, name string) (Profile, error) {
	p, err := profilePath(name)
	if err != nil {
		return Profile{}, err
	}
	var out Profile
	if err := c.Do(ctx, http.MethodGet, p, nil, &out); err != nil {
		return Profile{}, err
	}
	out.clean()
	return out, nil
}

// SaveProfile creates a profile (ifMatch "": the name must be free) or
// replaces the one read with ETag ifMatch. A profile changed in between is
// ErrProfileChanged; a name taken, ErrProfileExists.
func (c *Client) SaveProfile(ctx context.Context, name string, in ProfileSave, ifMatch string) (Profile, error) {
	p, err := profilePath(name)
	if err != nil {
		return Profile{}, err
	}
	if msg := in.Problem(); msg != "" {
		return Profile{}, errors.New(msg)
	}
	h := http.Header{}
	if ifMatch == "" {
		h.Set("If-None-Match", "*")
	} else {
		h.Set("If-Match", PlainLine(ifMatch))
	}
	var out Profile
	if err := c.DoWith(ctx, http.MethodPut, p, h, in, &out); err != nil {
		return Profile{}, profileErr(err)
	}
	out.clean()
	return out, nil
}

// DeleteProfile deletes the profile read with ETag ifMatch.
func (c *Client) DeleteProfile(ctx context.Context, name, ifMatch string) error {
	p, err := profilePath(name)
	if err != nil {
		return err
	}
	if ifMatch == "" {
		return errors.New("a profile is deleted with the ETag it was read with (read it first)")
	}
	h := http.Header{}
	h.Set("If-Match", PlainLine(ifMatch))
	return profileErr(c.DoWith(ctx, http.MethodDelete, p, h, nil, nil))
}

// DuplicateProfile saves a copy of from as the new profile to, kept as the
// member's own (a copy of an org profile is personal until an admin saves
// it for the org).
func (c *Client) DuplicateProfile(ctx context.Context, from, to string) (Profile, error) {
	src, err := c.GetProfile(ctx, from)
	if err != nil {
		return Profile{}, err
	}
	about := src.About
	if about == "" {
		about = "copy of " + src.Name
	}
	return c.SaveProfile(ctx, to, ProfileSave{Setup: src.Setup, About: about}, "")
}

// CheckProfileGot refuses a sandbox started from profile p that the node
// says got less than p asks: an isolation below p's, a network more open
// than p's, a size other than p's, or a package of p's not installed. It
// says only what the node reported (a node that reports no size or
// packages is held to the isolation and network alone).
func CheckProfileGot(p ProfileSetup, sb Sandbox) error { return checkProfileGot(p, sb, true) }

// checkProfileGot is CheckProfileGot; network false leaves the network to
// the caller (a create that asked a host list of its own is held to that
// list instead).
func checkProfileGot(p ProfileSetup, sb Sandbox, network bool) error {
	if p.Isolation != "" {
		want, okWant := ClassForTier(p.Isolation)
		got, okGot := ClassForTier(sb.Isolation)
		switch {
		case okWant && !okGot:
			return fmt.Errorf("the node did not say which isolation sandbox %s got (the profile asks for %s)", sb.ID, TierTitle(p.Isolation))
		case okWant && got.Rank() < want.Rank():
			return fmt.Errorf("the node gave sandbox %s %s isolation, below the profile's %s", sb.ID, TierTitle(sb.Isolation), TierTitle(p.Isolation))
		}
	}
	if network {
		if err := checkProfileNetworkGot(p, sb); err != nil {
			return err
		}
	}
	if z := p.Size; z != nil && sb.Size != nil {
		for _, x := range [][3]string{{"CPU", z.CPU, sb.Size.CPU}, {"memory", z.Memory, sb.Size.Memory}, {"disk", z.Disk, sb.Size.Disk}} {
			if x[1] != "" && x[2] != x[1] {
				return fmt.Errorf("the node gave sandbox %s %s %q, not the profile's %q", sb.ID, x[0], x[2], x[1])
			}
		}
	}
	if len(p.Packages) > 0 && sb.Packages != nil {
		for _, pk := range p.Packages {
			if !slices.Contains(sb.Packages, pk) {
				return fmt.Errorf("the node did not install the profile's package %s in sandbox %s", pk, sb.ID)
			}
		}
	}
	return nil
}

// checkProfileNetworkGot refuses a network word more open than the
// profile's: none for a profile with no network and no linked secret,
// limited for a host list or linked secrets, any word for an open one.
func checkProfileNetworkGot(p ProfileSetup, sb Sandbox) error {
	allowed := []string{NetworkNone}
	switch {
	case p.Network != nil && p.Network.Open:
		allowed = append(allowed, NetworkLimited, NetworkOpen)
	case p.Network != nil && len(p.Network.Allow) > 0, len(p.Secrets) > 0:
		// A bound secret's hosts join the allow list (2026-12-02), so a
		// profile with secrets and no hosts of its own is limited too;
		// CheckDerivedGot holds the list to the profile's derived one.
		allowed = append(allowed, NetworkLimited)
	}
	if !slices.ContainsFunc(allowed, func(w string) bool { return strings.EqualFold(w, sb.Network) }) {
		return fmt.Errorf("the node gave sandbox %s network %q, more open than the profile's (%s)", sb.ID, sb.Network, strings.Join(allowed, " or "))
	}
	return nil
}

// CheckDerivedGot refuses a sandbox whose allow list (on a create's answer
// from a node with secret hosts) holds a host the profile's derived
// network does not: its own hosts plus its bound secrets'. A node that
// sends neither list is not held to it.
func CheckDerivedGot(n *ProfileNetwork, sb Sandbox) error {
	if n == nil || sb.Allow == nil || n.Mode == NetworkOpen || n.Open {
		return nil
	}
	if extra := ExtraHosts(sb.Allow, n.Allow); len(extra) > 0 {
		return fmt.Errorf("the node let sandbox %s reach %s, which the profile's network (%s) does not hold", sb.ID, PlainLine(strings.Join(extra, ", ")), strings.Join(n.Allow, ", "))
	}
	return nil
}
