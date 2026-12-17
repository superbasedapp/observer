package secrecord

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// The ways a probe in the agent's own log stands against the recording.
const (
	// MatchHeld: the recording holds this request and an answer with the same
	// status.
	MatchHeld = "held"
	// MatchStatusDiffers: the recording holds the request, and the answer in
	// it has a different status than the agent's log says.
	MatchStatusDiffers = "status_differs"
	// MatchRequestOnly: the recording holds the request but no whole answer
	// (the connection ended first, or a redirect's last step is missing).
	MatchRequestOnly = "request_only"
	// MatchNone: the recording is whole and holds no such request.
	MatchNone = "none"
	// MatchNotReadable: the recording holds no such request, but it lists
	// connections it cannot read, and this request may have been on one.
	MatchNotReadable = "not_readable"
	// MatchUnknown: the recording is incomplete, damaged or missing, so it
	// cannot say.
	MatchUnknown = "unknown"
)

// ProbeKey is what a probe of the agent's own log offers for the match: the
// request it says it sent and the answer it says it got.
type ProbeKey struct {
	ID     string
	Method string
	// Path is the path and query the helper sent.
	Path string
	// Status is the final answer's status; Hops how many redirects the helper
	// followed to get it.
	Status int
	Hops   int
	TS     time.Time
	// Port is the TCP port the helper sent the request to, 0 when the log does
	// not say (a run of one address). When set, only an exchange the recorder
	// saw on that server port can answer the probe, so two addresses that
	// each answer the same path never lean on each other.
	Port int
}

// Match is the standing of one probe.
type Match struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Flow and N name the recorded exchange (the first step of a redirect
	// chain); empty when none matched.
	Flow string `json:"flow,omitempty"`
	N    int    `json:"n,omitempty"`
	// Status is the status the recording holds, 0 when there is none.
	Status int `json:"status,omitempty"`
}

// MatchProbes puts each probe against the recording. An exchange answers at
// most one probe, so a log line for a request that never went out cannot lean
// on one that did. label is the recording's label (LabelFor).
func MatchProbes(p *Parsed, label Label, keys []ProbeKey) []Match {
	out := make([]Match, len(keys))
	usable := p != nil && p.Problem == "" && label.State != LabelDamaged && label.State != LabelNotRecorded
	used := make([]bool, 0)
	var ex []Exchange
	if usable {
		ex = p.Exchanges
		used = make([]bool, len(ex))
	}
	for i, k := range keys {
		out[i] = Match{ID: k.ID, State: MatchUnknown}
		if !usable {
			continue
		}
		m := matchOne(ex, used, k)
		switch {
		case m.State != "":
			out[i] = m
			out[i].ID = k.ID
		case label.State == LabelIncomplete:
			out[i].State = MatchUnknown
		case label.Unreadable > 0:
			out[i].State = MatchNotReadable
		default:
			out[i].State = MatchNone
		}
	}
	return out
}

// matchOne finds the exchange for one probe, marks it used and says how it
// stands. It returns the zero Match when nothing fits.
func matchOne(ex []Exchange, used []bool, k ProbeKey) Match {
	first := -1
	best := time.Duration(math.MaxInt64)
	for i, e := range ex {
		if used[i] || e.Req == nil || !strings.EqualFold(e.Req.Method, k.Method) || !pathsMatch(e.Req.Path, k.Path) {
			continue
		}
		if k.Port > 0 && ServerPort(e.Server) != k.Port {
			continue
		}
		if k.Hops > 0 && (e.Resp == nil || e.Resp.Status < 300 || e.Resp.Status > 399) {
			continue
		}
		d := gap(exchangeTime(e), k.TS)
		if first < 0 || d < best {
			first, best = i, d
		}
	}
	if first < 0 {
		return Match{}
	}
	used[first] = true
	e := ex[first]
	m := Match{Flow: e.Flow, N: e.N}
	if e.Resp != nil {
		m.Status = e.Resp.Status
	}
	if k.Hops > 0 {
		// The helper followed redirects: the answer it logs is the last step's.
		last := lastStep(ex, used, first, k)
		if last < 0 {
			m.State = MatchRequestOnly
			return m
		}
		used[last] = true
		m.Status = ex[last].Resp.Status
		m.State = MatchHeld
		return m
	}
	switch {
	case e.Resp == nil:
		m.State = MatchRequestOnly
	case k.Status > 0 && e.Resp.Status != k.Status:
		m.State = MatchStatusDiffers
	default:
		m.State = MatchHeld
	}
	return m
}

// lastStep finds the exchange that holds a redirect chain's final answer: the
// nearest later unused exchange whose status is the one the log says.
func lastStep(ex []Exchange, used []bool, first int, k ProbeKey) int {
	at := exchangeTime(ex[first])
	best, bestD := -1, time.Duration(math.MaxInt64)
	for i, e := range ex {
		if used[i] || i == first || e.Resp == nil || e.Resp.Status != k.Status {
			continue
		}
		if k.Port > 0 && ServerPort(e.Server) != k.Port {
			continue
		}
		t := exchangeTime(e)
		if !at.IsZero() && !t.IsZero() && t.Before(at) {
			continue
		}
		if d := gap(t, at); best < 0 || d < bestD {
			best, bestD = i, d
		}
	}
	return best
}

// ServerPort is the port of a recorded server endpoint ("ip:port" or
// "[ip6]:port"), 0 when it cannot be read.
func ServerPort(server string) int {
	i := strings.LastIndex(server, ":")
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(server[i+1:])
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

func exchangeTime(e Exchange) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, e.TS)
	return t
}

// gap is the distance in time between two instants; unknown times are far.
func gap(a, b time.Time) time.Duration {
	if a.IsZero() || b.IsZero() {
		return time.Duration(math.MaxInt64 / 2)
	}
	d := a.Sub(b)
	if d < 0 {
		d = -d
	}
	return d
}

const hidden = "[REDACTED]"

// pathsMatch compares a recorded path with a logged one. Both may hold the
// marker of a hidden value, and the two redactors need not hide the same
// words, so a marker stands for any text.
func pathsMatch(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.Contains(a, hidden) && !strings.Contains(b, hidden) {
		return false
	}
	pa, pb := strings.Split(a, hidden), strings.Split(b, hidden)
	if len(pa) == 1 {
		return globMatch(pb, a)
	}
	if len(pb) == 1 {
		return globMatch(pa, b)
	}
	// Both hold a marker: the text before the first and after the last agree.
	prefix := strings.HasPrefix(pa[0], pb[0]) || strings.HasPrefix(pb[0], pa[0])
	suffix := strings.HasSuffix(pa[len(pa)-1], pb[len(pb)-1]) || strings.HasSuffix(pb[len(pb)-1], pa[len(pa)-1])
	return prefix && suffix
}

// globMatch reports whether s is the parts joined by any text.
func globMatch(parts []string, s string) bool {
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		last := i == len(parts)-1
		if last {
			return strings.HasSuffix(s, parts[i]) && len(s) >= len(parts[i])
		}
		j := strings.Index(s, parts[i])
		if j < 0 {
			return false
		}
		s = s[j+len(parts[i]):]
	}
	return true
}

// MatchWords says in a sentence how a probe of the agent's log stands against
// the recording. The sentence never claims more than the recording holds: it
// shows that a request was seen on the app's port, not that the app answered
// it as the log says.
func MatchWords(m Match) string {
	switch m.State {
	case MatchHeld:
		return fmt.Sprintf("The recording holds this request and an answer with status %d.", m.Status)
	case MatchStatusDiffers:
		return fmt.Sprintf("The recording holds this request, but the answer in it has status %d, not the status the agent's log shows.", m.Status)
	case MatchRequestOnly:
		return "The recording holds this request but no whole answer to it."
	case MatchNone:
		return "The recording is whole and holds no such request. The agent's log lists a request the recording did not see."
	case MatchNotReadable:
		return "The recording holds no such request, but it could not read some connections, so this one may have been on one of them."
	}
	return "The recording is incomplete, damaged or missing, so it cannot say whether this request went out."
}
