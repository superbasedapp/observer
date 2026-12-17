package secupgrade

import (
	"net/url"
	"regexp"
	"strings"
)

// remotes.go reads a repository's remotes for the result part of Try this
// upgrade: which one a pull request is pushed to, and, when none is on
// GitHub, which remotes there are, by name and host only. A remote's
// address can hold a user name or a token, so the address itself is never
// kept or shown.

// Remote is one remote of the repository: its name and the host of its
// address ("" for a folder on this machine or an address that cannot be
// read). GitHub says the address is on github.com.
type Remote struct {
	Name   string `json:"name"`
	Host   string `json:"host,omitempty"`
	GitHub bool   `json:"github,omitempty"`
}

// remoteNameRE is a remote name this feature passes to git push.
var remoteNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// hostRE is a host name this feature shows.
var hostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// ValidRemoteName says name is a remote this feature names in a command.
func ValidRemoteName(name string) bool { return remoteNameRE.MatchString(name) }

// RemoteHost is the host of a remote address: "gitlab.com" for
// "git@gitlab.com:team/app.git" or "https://user:token@gitlab.com/team/app",
// "" for a folder, a file:// address or anything that does not read as a
// host.
func RemoteHost(addr string) string {
	addr = strings.TrimSpace(addr)
	host := ""
	switch {
	case strings.Contains(addr, "://"):
		u, err := url.Parse(addr)
		if err != nil || u.Scheme == "file" {
			return ""
		}
		host = u.Hostname()
	default:
		// The scp form [user@]host:path, as git reads it: a ':' before
		// any '/', and not a Windows drive letter.
		colon := strings.IndexByte(addr, ':')
		if colon <= 1 || strings.Contains(addr[:colon], "/") {
			return ""
		}
		host = addr[:colon]
		if at := strings.LastIndexByte(host, '@'); at >= 0 {
			host = host[at+1:]
		}
	}
	host = strings.ToLower(host)
	if !hostRE.MatchString(host) {
		return ""
	}
	return host
}

// ParseRemotes reads `git remote -v`: one Remote per name, in the order
// listed, a name git would not take dropped.
func ParseRemotes(remoteV string) []Remote {
	var out []Remote
	seen := map[string]bool{}
	for _, line := range strings.Split(remoteV, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || seen[f[0]] || !ValidRemoteName(f[0]) {
			continue
		}
		seen[f[0]] = true
		host := RemoteHost(f[1])
		out = append(out, Remote{Name: f[0], Host: host, GitHub: host == "github.com"})
	}
	return out
}

// GitHubRemote is the remote a pull request is pushed to: origin when it
// is on GitHub, else the first that is, else "".
func GitHubRemote(rs []Remote) string {
	first := ""
	for _, r := range rs {
		if !r.GitHub {
			continue
		}
		if r.Name == "origin" {
			return r.Name
		}
		if first == "" {
			first = r.Name
		}
	}
	return first
}

// PushRemote is the remote a branch is pushed to by hand: origin when the
// repository has one, else the first.
func PushRemote(rs []Remote) string {
	for _, r := range rs {
		if r.Name == "origin" {
			return r.Name
		}
	}
	if len(rs) > 0 {
		return rs[0].Name
	}
	return ""
}

// remoteWords names the remotes: "origin (gitlab.com) and backup".
func remoteWords(rs []Remote) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.Host != "" {
			parts = append(parts, r.Name+" ("+r.Host+")")
		} else {
			parts = append(parts, r.Name)
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}
