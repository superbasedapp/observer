package sandhold

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// report.go reads the node's own account of a sandbox's whole life,
// GET /v1/sandboxes/{id}/report (contract vector sandbox-report): who started
// it, the isolation and the network the node applied, the commands run and
// their exit status, the network connections the node refused, the files written
// through the API, and how it ended. It is the node's word from outside the box,
// not the box's: a project's code that ran in a box cannot edit it. The box
// assessment keeps it with the run as an independent witness.

// ReportCommand is one command the node recorded: its exit status when it ended
// with one, and a note when it was stopped (a time limit, memory, the process
// limit).
type ReportCommand struct {
	At       time.Time `json:"at"`
	By       string    `json:"by,omitempty"`
	From     string    `json:"from,omitempty"`
	ExitCode *int      `json:"exitCode,omitempty"`
	Note     string    `json:"note,omitempty"`
}

// ReportLine is one dated thing in a report.
type ReportLine struct {
	At   time.Time `json:"at"`
	By   string    `json:"by,omitempty"`
	Text string    `json:"text"`
}

// ReportDenial is a network host the node refused, with how often.
type ReportDenial struct {
	Kind   string `json:"kind"`
	Host   string `json:"host"`
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count"`
}

// FullReport is the node's report of one sandbox, every field the box
// assessment keeps. The create readback reads only its network part
// (Report, Client.SandboxReport).
type FullReport struct {
	ID             string   `json:"id"`
	Owner          string   `json:"owner"`
	State          string   `json:"state"`
	Image          string   `json:"image"`
	Isolation      string   `json:"isolation,omitempty"`
	IsolationMeans string   `json:"isolationMeans,omitempty"`
	RunsOn         string   `json:"runsOn"`
	Network        string   `json:"network"`
	Allow          []string `json:"allow"`
	OpenGateway    bool     `json:"openGateway,omitempty"`
	Started        struct {
		At              time.Time `json:"at"`
		How             string    `json:"how,omitempty"`
		LifetimeSeconds int64     `json:"lifetimeSeconds,omitempty"`
	} `json:"started"`
	Commands []ReportCommand `json:"commands"`
	Files    []ReportLine    `json:"files"`
	Refusals struct {
		Network     []ReportDenial `json:"network"`
		NetworkNote string         `json:"networkNote,omitempty"`
		Asked       []ReportLine   `json:"asked"`
	} `json:"refusals"`
	Changes []ReportLine `json:"changes"`
	Ended   *ReportLine  `json:"ended,omitempty"`
	Partial bool         `json:"partial,omitempty"`
	// Text is the node's plain-text rendering of the report.
	Text string `json:"text"`
}

// FullReport reads a sandbox's whole report. The body is read up to the
// client's reply bound (maxReply). Every string is the node's words less
// control characters: one-line fields through PlainLine, the node's own
// plain-text rendering (Text) through Plain, which keeps its lines.
func (c *Client) FullReport(ctx context.Context, id string) (*FullReport, error) {
	p, err := sandboxPath(id)
	if err != nil {
		return nil, err
	}
	var r FullReport
	if err := c.Do(ctx, "GET", p+"/report", nil, &r); err != nil {
		return nil, err
	}
	r.plain()
	return &r, nil
}

// plain makes every string of the report safe to print: nothing a node or a
// box's command sent can drive the person's terminal.
func (r *FullReport) plain() {
	for _, f := range []*string{
		&r.ID, &r.Owner, &r.State, &r.Image, &r.Isolation, &r.IsolationMeans,
		&r.RunsOn, &r.Network, &r.Started.How, &r.Refusals.NetworkNote,
	} {
		*f = PlainLine(*f)
	}
	for i := range r.Allow {
		r.Allow[i] = PlainLine(r.Allow[i])
	}
	for i := range r.Commands {
		c := &r.Commands[i]
		c.By, c.From, c.Note = PlainLine(c.By), PlainLine(c.From), PlainLine(c.Note)
	}
	for _, lines := range [][]ReportLine{r.Files, r.Refusals.Asked, r.Changes} {
		for i := range lines {
			lines[i].plain()
		}
	}
	if r.Ended != nil {
		r.Ended.plain()
	}
	for i := range r.Refusals.Network {
		d := &r.Refusals.Network[i]
		d.Kind, d.Host, d.Detail = PlainLine(d.Kind), PlainLine(d.Host), PlainLine(d.Detail)
	}
	r.Text = Plain(r.Text)
}

func (l *ReportLine) plain() { l.By, l.Text = PlainLine(l.By), PlainLine(l.Text) }

// FullReport reads the node's report of a box (the box's wire client is a Client's).
func (b *Box) FullReport(ctx context.Context, id string) (*FullReport, error) {
	return b.api.FullReport(ctx, id)
}

// Witness is the part of a report an assessment keeps in words: the isolation
// and network the node applied, how many connections it refused, whether a
// command was stopped for memory, and its own text.
type Witness struct {
	Isolation string
	Network   string
	// Refused counts the connections and requests the node refused (denied names and
	// addresses, hosts outside the policy, credentials lost on a restart). Swapped
	// counts the requests on which the egress gateway put a bound secret's real value
	// in for its placeholder: the node lists these in the same feed as the refusals
	// (kind "credential"), but a swap is the secret doing what it is bound to do, not a
	// refusal, so it is counted apart.
	Refused int
	Swapped int
	OOM     bool
	NonZero int
}

// Witness reads the report's closed facts.
func (r *FullReport) Witness() Witness {
	if r == nil {
		return Witness{}
	}
	w := Witness{Isolation: r.Isolation, Network: r.Network}
	for _, d := range r.Refusals.Network {
		if d.Kind == "credential" {
			w.Swapped += d.Count
			continue
		}
		w.Refused += d.Count
	}
	for _, c := range r.Commands {
		if strings.Contains(c.Note, "ran out of memory") {
			w.OOM = true
		}
		if c.ExitCode != nil && *c.ExitCode != 0 {
			w.NonZero++
		}
	}
	return w
}

// JSON is the report as the node sent it, re-encoded (the typed subset): what a
// run keeps in its side data.
func (r *FullReport) JSON() []byte {
	b, _ := json.Marshal(r)
	return b
}
