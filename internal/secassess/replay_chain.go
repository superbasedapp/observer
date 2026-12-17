package secassess

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The replay record (lane A2). Every replay keeps one hash-chained record in a
// side file of the node's own data folder (never in the project, never in a
// place the agent's box mounts): one JSON line per step, each line carrying the
// hash of the line before it. A line that is edited, removed or reordered, or a
// record cut short, reads as such when it is shown. The chain says the record
// is as Observer wrote it; it is not a signature, and someone who can write the
// node's data folder can rewrite a whole chain (the same limit the run record
// itself has).

// The kinds of line in a replay record, in the order they are written.
const (
	// ReplayKindStart opens the record: which finding, and the condition it is
	// held to.
	ReplayKindStart = "start"
	// ReplayKindBox says the clean box was started and answered.
	ReplayKindBox = "box"
	// ReplayKindSetup, ReplayKindAttack and ReplayKindControl hold one sent
	// request and what came back, in the stored form of a log record.
	ReplayKindSetup   = "setup"
	ReplayKindAttack  = "attack"
	ReplayKindControl = "control"
	// ReplayKindEnd closes the record with the outcome: replayed or not.
	ReplayKindEnd = "end"
)

var replayKinds = Enum{ReplayKindStart, ReplayKindBox, ReplayKindSetup, ReplayKindAttack, ReplayKindControl, ReplayKindEnd}

// The outcomes of a replay.
const (
	// ReplayOutcomeReplayed: the app answered both requests; the verdict says
	// how the answers read against the finding's condition.
	ReplayOutcomeReplayed = "replayed"
	// ReplayOutcomeNotReplayed: the replay could not be done; Reason says why.
	// It says nothing about the finding.
	ReplayOutcomeNotReplayed = "not_replayed"
)

// The states a replay shows in.
const (
	ReplayStateReplayed    = "replayed"
	ReplayStateNotReplayed = "not_replayed"
	ReplayStateRunning     = "running"
	// ReplayStateIncomplete: the record has no closing line and nothing is
	// running it (the daemon stopped part way).
	ReplayStateIncomplete = "incomplete"
	// ReplayStateTampered: the record does not match its own hashes.
	ReplayStateTampered = "tampered"
)

// ReplayGenesis is the "previous hash" of a record's first line.
var ReplayGenesis = strings.Repeat("0", 64)

var replayIDRe = regexp.MustCompile(`^rp[0-9a-f]{10}$`)

// ValidReplayID reports whether s is a replay id as Observer mints them.
func ValidReplayID(s string) bool { return replayIDRe.MatchString(s) }

// ReplayLink is one line of a replay record.
type ReplayLink struct {
	Replay string          `json:"replay"`
	N      int             `json:"n"`
	Kind   string          `json:"kind"`
	TS     string          `json:"ts"`
	Data   json.RawMessage `json:"data"`
	Prev   string          `json:"prev"`
	Hash   string          `json:"hash"`
}

// Sum is the hash the line should carry: SHA-256 (hex) over the previous hash,
// the replay id, the line number, the kind, the time and the compact data, each
// followed by a newline.
func (l ReplayLink) Sum() string {
	var buf bytes.Buffer
	var data bytes.Buffer
	if json.Compact(&data, l.Data) != nil {
		data.Reset()
		data.Write(l.Data)
	}
	for _, p := range []string{l.Prev, l.Replay, strconv.Itoa(l.N), l.Kind, l.TS, data.String()} {
		buf.WriteString(p)
		buf.WriteByte('\n')
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// SealReplayLink builds the next line of a record: prev is the hash of the line
// before ("" for the first), data the line's content. The returned bytes are
// the line without its newline.
func SealReplayLink(prev, replay string, n int, kind string, at time.Time, data any) (ReplayLink, []byte, error) {
	if prev == "" {
		prev = ReplayGenesis
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return ReplayLink{}, nil, fmt.Errorf("secassess.SealReplayLink: %w", err)
	}
	l := ReplayLink{Replay: replay, N: n, Kind: kind, TS: at.UTC().Format(time.RFC3339Nano), Data: raw, Prev: prev}
	l.Hash = l.Sum()
	line, err := json.Marshal(l)
	if err != nil {
		return ReplayLink{}, nil, fmt.Errorf("secassess.SealReplayLink: %w", err)
	}
	return l, line, nil
}

// The data of the lines that are not requests.
type (
	// ReplayStartData opens a record.
	ReplayStartData struct {
		Finding string  `json:"finding"`
		Title   string  `json:"title,omitempty"`
		When    PTMatch `json:"when"`
		// LogAttack and LogControl are the statuses the stored log copy records.
		LogAttack  int `json:"log_attack,omitempty"`
		LogControl int `json:"log_control,omitempty"`
		// LogSetup is the status the copy records for each setup step (0: none).
		LogSetup []int `json:"log_setup,omitempty"`
	}
	// ReplayBoxData says how the box was made.
	ReplayBoxData struct {
		// Mode is "overlay" (a temporary layer over the workspace) or "copy" (a
		// throwaway copy of it).
		Mode string `json:"mode"`
		// ReadyMS is how long the app took to answer.
		ReadyMS int `json:"ready_ms"`
	}
	// ReplayEndData closes a record.
	ReplayEndData struct {
		Outcome string         `json:"outcome"`
		Reason  string         `json:"reason,omitempty"`
		Detail  string         `json:"detail,omitempty"`
		Verdict *ReplayVerdict `json:"verdict,omitempty"`
	}
)

// ReplayChainView says how a replay's record checked out.
type ReplayChainView struct {
	Entries int  `json:"entries"`
	Intact  bool `json:"intact"`
	// Why is the plain reason a record does not check out ("" when it does).
	Why string `json:"why,omitempty"`
}

// ReplayView is one replay as the finding shows it. A tampered record shows no
// answers: only that it does not match its hashes.
type ReplayView struct {
	ID        string `json:"id"`
	Finding   string `json:"finding"`
	Title     string `json:"title,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	State     string `json:"state"`
	// Mode is how the workspace was laid out in the box ("overlay", "copy").
	Mode   string `json:"mode,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Words is the one-sentence reading of the replay for the finding's row.
	Words      string          `json:"words"`
	SetupCount int             `json:"setup_count,omitempty"`
	Attack     *ProbeRecord    `json:"attack,omitempty"`
	Control    *ProbeRecord    `json:"control,omitempty"`
	Verdict    *ReplayVerdict  `json:"verdict,omitempty"`
	Chain      ReplayChainView `json:"chain"`
}

// Reproduced says the replay was done, its record is intact and the finding's
// indicator held on the attack and not on the control. It is what lane A4's
// "worked" reading of a technique leans on, and nothing else: a replay closes
// nothing by itself (a person closes a finding from its answer, DecideClose).
func (v ReplayView) Reproduced() bool {
	return v.State == ReplayStateReplayed && v.Chain.Intact && v.Verdict != nil && v.Verdict.Reproduced
}

// BuildReplayViews reads a replays.jsonl and returns one view per replay, in
// the order the records start. running holds the ids of replays that are
// running now (a record with no closing line reads as running when its id is in
// it, incomplete otherwise); nil: none is.
func BuildReplayViews(data []byte, running map[string]bool) []ReplayView {
	var order []string
	groups := map[string][]numberedLink{}
	damaged := ""
	for i, line := range bytes.Split(data, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var l ReplayLink
		if err := json.Unmarshal(line, &l); err != nil || !ValidReplayID(l.Replay) {
			if damaged == "" {
				damaged = fmt.Sprintf("line %d of the record cannot be read", i+1)
			}
			continue
		}
		if _, seen := groups[l.Replay]; !seen {
			order = append(order, l.Replay)
		}
		groups[l.Replay] = append(groups[l.Replay], numberedLink{line: i + 1, link: l})
	}
	out := make([]ReplayView, 0, len(order))
	for _, id := range order {
		out = append(out, viewReplay(id, groups[id], damaged, running[id]))
	}
	return out
}

type numberedLink struct {
	line int
	link ReplayLink
}

// verifyReplay checks one record's chain: the lines count from 0, each names
// the hash before it, each hash matches, the first is the start, the kinds
// are known and the end, when there is one, is last.
func verifyReplay(links []numberedLink) (why string) {
	prev := ReplayGenesis
	for i, nl := range links {
		l := nl.link
		switch {
		case l.N != i:
			return fmt.Sprintf("line %d is out of order or a line is missing", nl.line)
		case l.Prev != prev:
			return fmt.Sprintf("line %d does not follow the line before it", nl.line)
		case l.Hash != l.Sum():
			return fmt.Sprintf("line %d was changed after Observer wrote it", nl.line)
		case !replayKinds.Has(l.Kind):
			return fmt.Sprintf("line %d is not a kind of line a replay writes", nl.line)
		case i == 0 && l.Kind != ReplayKindStart:
			return fmt.Sprintf("line %d should open the record", nl.line)
		case i > 0 && l.Kind == ReplayKindStart:
			return fmt.Sprintf("line %d opens the record a second time", nl.line)
		case i > 0 && links[i-1].link.Kind == ReplayKindEnd:
			return fmt.Sprintf("line %d comes after the record was closed", nl.line)
		}
		prev = l.Hash
	}
	return ""
}

func viewReplay(id string, links []numberedLink, damaged string, running bool) ReplayView {
	v := ReplayView{ID: id, Chain: ReplayChainView{Entries: len(links), Intact: true}}
	why := verifyReplay(links)
	if why == "" {
		why = damaged
	}
	if len(links) > 0 {
		v.StartedAt = links[0].link.TS
	}
	if why != "" {
		v.State, v.Chain.Intact, v.Chain.Why = ReplayStateTampered, false, why
		v.Words = "This replay's record does not check out: " + why + ". Its result is not shown and it counts for nothing."
		if len(links) > 0 {
			var s ReplayStartData
			if json.Unmarshal(links[0].link.Data, &s) == nil && s.Finding != "" {
				v.Finding = clean(s.Finding, 40)
			}
		}
		return v
	}
	var ended bool
	var end ReplayEndData
	for _, nl := range links {
		l := nl.link
		switch l.Kind {
		case ReplayKindStart:
			var s ReplayStartData
			_ = json.Unmarshal(l.Data, &s)
			v.Finding, v.Title = clean(s.Finding, 40), clean(s.Title, 200)
		case ReplayKindBox:
			var b ReplayBoxData
			_ = json.Unmarshal(l.Data, &b)
			v.Mode = clean(b.Mode, 12)
		case ReplayKindSetup:
			v.SetupCount++
		case ReplayKindAttack, ReplayKindControl:
			var p ProbeRecord
			if json.Unmarshal(l.Data, &p) == nil {
				if l.Kind == ReplayKindAttack {
					v.Attack = &p
				} else {
					v.Control = &p
				}
			}
		case ReplayKindEnd:
			ended = true
			v.EndedAt = l.TS
			_ = json.Unmarshal(l.Data, &end)
		}
	}
	switch {
	case !ended && running:
		v.State, v.Words = ReplayStateRunning, "Replaying this in a fresh box now."
	case !ended:
		v.State, v.Words = ReplayStateIncomplete, "This replay did not finish: it was stopped part way, so it says nothing about the finding."
	case end.Outcome == ReplayOutcomeReplayed && end.Verdict != nil && v.Attack != nil && v.Control != nil:
		v.State, v.Verdict = ReplayStateReplayed, end.Verdict
		v.Words = replayedWords(v.Attack.Status, v.Control.Status, v.SetupCount, *end.Verdict)
	default:
		v.State, v.Reason, v.Detail = ReplayStateNotReplayed, end.Reason, clean(end.Detail, MaxReplayDetail)
		v.Words = "Not replayed. " + ReplayWords(end.Reason, end.Detail)
		v.Attack, v.Control = nil, nil
	}
	return v
}

// replayedWords is the sentence for a replay that was done: both answers, and
// whether the finding's indicator held. A replay that sent setup steps and does
// not show that each answered the way the log records says so first: the attack
// then ran in a state it may not have needed, so its answer says little.
func replayedWords(attack, control, setups int, v ReplayVerdict) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Observer replayed this in a fresh box: the attack answered %d and the control answered %d. ", attack, control)
	switch {
	case setups > 0 && !v.SetupWorks && !v.Reproduced:
		b.WriteString(SetupNotShownWords)
	case v.Reproduced:
		b.WriteString("The finding's indicator held on the attack and not on the control, so one replay reproduced it.")
	case !v.AttackHeld && v.ControlHeld:
		b.WriteString("The finding's indicator did not hold on the attack and held on the control, so the replay does not show the weakness.")
	case !v.AttackHeld:
		b.WriteString("The finding's indicator did not hold on the attack, so the attack no longer works as the finding describes it.")
	default:
		b.WriteString("The finding's indicator held on the control as well as the attack, so the replay cannot tell the two apart.")
	}
	for _, d := range v.Differs {
		b.WriteByte(' ')
		b.WriteString(d)
	}
	return b.String()
}
