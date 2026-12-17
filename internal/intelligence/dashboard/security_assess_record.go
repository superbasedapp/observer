//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

// security_assess_record.go is the dashboard half of the live recording (lane
// A3, docs/code-security.md "Live recording"). Two things happen here:
//
//   - at launch, the decision whether a pen test, red team exercise or retest
//     box is recorded (the table below), and the spec the launcher gets;
//   - when a run is read, the view of its recording: the label, the counts and,
//     next to each request of the agent's own log, whether Observer's recording
//     holds the matching request and answer.
//
// The recorder itself runs outside the box (cmd/observer sandbox-holder); this
// file starts no process and opens no socket. The recording never replaces the
// replay (lane A2): it adds "this request really went out".

// securityAssessRecordedKind says a kind's box is recorded: it starts a server
// of the project inside a sandbox and sends requests to it. An Endpoint kind
// (an address the daemon already serves) has no such server and is not recorded.
func securityAssessRecordedKind(k secassess.Kind) bool {
	return k.Probing && !k.Endpoint && k.Target == secassess.TargetRequired && k.Sandbox == secassess.SandboxRequired
}

// The words a decision gives for a launch that cannot be recorded.
const (
	recordWhyHostTier = "The host network tier shares this machine's network, and the recording needs a network space of the box's own."
	// recordWhyProbe starts the reason of a recorder that was tried on this
	// machine and could not start; the system's own words follow it.
	recordWhyProbe = "The recorder could not start on this machine"
	// recordCannotWords starts every line that says a box cannot be recorded: the
	// plan's, the refusal's and the held card's.
	recordCannotWords = "Cannot be recorded here: "
	// recordChoiceWords names the person's choice to start the run anyway. It is
	// the label of the tick in the launch dialog and of the held card's row.
	recordChoiceWords = "Run without recording"
	recordWhyOffHint  = " To run the assessment without a recording, choose \"" + recordChoiceWords + "\" in the launch dialog, or turn the recording off in Settings, Security, Assessments."
	// recordProbeWordsMax bounds the system's words kept in a reason.
	recordProbeWordsMax = 300
)

// securityAssessRecordIn is what the decision reads.
type securityAssessRecordIn struct {
	Kind     secassess.Kind
	Cfg      config.SecurityAssessmentsConfig
	Sandbox  bool
	Backend  string
	Backends []secassess.BackendFact
	Tier     string
	GOOS     string
	// Ports are the ports of the run's addresses, the recorder follows every one;
	// one entry for a run of one address.
	Ports []int
	// Probe tries the recorder on this machine and returns why it cannot start
	// (nil: it can). It is asked only when every earlier row let the recording
	// go ahead, and it must answer the same each time it is called (the caller
	// remembers its answer). nil means no probe is wired: the recorder is taken
	// to start, and the launch fails with the recorder's own message if it does
	// not.
	Probe func() error
}

// securityAssessRecordOut is the decision: the run's record mode and the plain
// reason that goes with refused and unavailable. Refuse says the launch does not
// start unless the person chooses to run without a recording (a recording was
// asked for and cannot be made).
type securityAssessRecordOut struct {
	Mode string
	Why  string
	// Code is the closed reason code (secrecord.Code*) of a mode that is not on.
	Code   string
	Refuse bool
}

// securityAssessRecordMemo remembers the answer of a probe, so a decision that
// reads it twice (a row's test, then its words) runs it once.
func securityAssessRecordMemo(f func() error) func() error {
	if f == nil {
		return nil
	}
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() { err = f() })
		return err
	}
}

// securityAssessRecordProbeWords is the reason of a recorder that could not
// start: the closed sentence and the system's own words, on one line, scrubbed
// and bounded.
func securityAssessRecordProbeWords(err error) string {
	if err == nil {
		return recordWhyProbe + "."
	}
	msg := strings.Join(strings.Fields(scrub.MaskCertainSecrets(err.Error())), " ")
	if r := []rune(msg); len(r) > recordProbeWordsMax {
		msg = string(r[:recordProbeWordsMax]) + "..."
	}
	msg = strings.TrimSuffix(msg, ".")
	if msg == "" {
		return recordWhyProbe + "."
	}
	return recordWhyProbe + ": " + msg + "."
}

// securityAssessRecordRows is the ordered decision table, the first row whose
// When holds decides. A row never lets "not recorded" read as a clean run: every
// mode but "on" is stored on the run and shown by the evidence.
var securityAssessRecordRows = []struct {
	ID   string
	When func(securityAssessRecordIn) bool
	Out  func(securityAssessRecordIn) securityAssessRecordOut
}{
	{
		"R1", func(in securityAssessRecordIn) bool { return !securityAssessRecordedKind(in.Kind) || !in.Sandbox },
		func(securityAssessRecordIn) securityAssessRecordOut {
			return securityAssessRecordOut{Mode: secrecord.ModeNone}
		},
	},
	{
		"R2", func(in securityAssessRecordIn) bool { return !in.Cfg.Record },
		func(securityAssessRecordIn) securityAssessRecordOut {
			return securityAssessRecordOut{Mode: secrecord.ModeOff, Code: secrecord.CodeOff}
		},
	},
	{
		"R3", func(in securityAssessRecordIn) bool { return in.Tier == "host" },
		func(securityAssessRecordIn) securityAssessRecordOut {
			return securityAssessRecordOut{Mode: secrecord.ModeRefused, Why: recordWhyHostTier, Code: secrecord.CodeHostTier, Refuse: true}
		},
	},
	{
		"R4", func(in securityAssessRecordIn) bool { return in.GOOS != "linux" },
		func(securityAssessRecordIn) securityAssessRecordOut {
			return securityAssessRecordOut{Mode: secrecord.ModeUnavailable, Why: "Recording is not available on this system: it runs on Linux and WSL2 only.", Code: secrecord.CodePlatform}
		},
	},
	{
		"R5", func(in securityAssessRecordIn) bool { return !secassess.RecordCapabilityOf(in.Backends, in.Backend) },
		func(in securityAssessRecordIn) securityAssessRecordOut {
			who := "The sandbox this run uses"
			if in.Backend != "" {
				who = "The " + in.Backend + " sandbox"
			}
			return securityAssessRecordOut{Mode: secrecord.ModeUnavailable, Why: who + " has no recorder: only bubblewrap does, on Linux and WSL2.", Code: secrecord.CodeNoRecorder}
		},
	},
	{
		"R6", func(in securityAssessRecordIn) bool { return !securityAssessRecordPortsOK(in.Ports) },
		func(in securityAssessRecordIn) securityAssessRecordOut {
			why := "The target has no port number the recorder can follow."
			if len(in.Ports) > 1 {
				why = "An address of the target has no port number the recorder can follow."
			}
			return securityAssessRecordOut{Mode: secrecord.ModeUnavailable, Why: why, Code: secrecord.CodeNoPort}
		},
	},
	{
		// The recorder was tried on this machine and could not start (no user
		// namespace, no packet socket). The person is told before the launch and
		// may run without a recording.
		"R7", func(in securityAssessRecordIn) bool { return in.Probe != nil && in.Probe() != nil },
		func(in securityAssessRecordIn) securityAssessRecordOut {
			var err error
			if in.Probe != nil {
				err = in.Probe()
			}
			return securityAssessRecordOut{Mode: secrecord.ModeUnavailable, Why: securityAssessRecordProbeWords(err), Code: secrecord.CodeProbeFailed, Refuse: true}
		},
	},
	{
		"R8", func(securityAssessRecordIn) bool { return true },
		func(securityAssessRecordIn) securityAssessRecordOut {
			return securityAssessRecordOut{Mode: secrecord.ModeOn}
		},
	},
}

// securityAssessRecordPortsOK says the recorder can follow every port: there is
// at least one, each is a TCP port, and they are distinct (two addresses on one
// port are refused by the rules before a recording is asked for).
func securityAssessRecordPortsOK(ports []int) bool {
	if len(ports) == 0 {
		return false
	}
	seen := map[int]bool{}
	for _, p := range ports {
		if p <= 0 || p > 65535 || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// securityAssessRecordDecide walks the table.
func securityAssessRecordDecide(in securityAssessRecordIn) securityAssessRecordOut {
	for _, row := range securityAssessRecordRows {
		if row.When(in) {
			return row.Out(in)
		}
	}
	return securityAssessRecordOut{}
}

// securityAssessRecordMiB is the size cap a launch records under, brought into
// the range the setting allows.
func securityAssessRecordMiB(cfg config.SecurityAssessmentsConfig) int {
	m := cfg.RecordMaxMiB
	switch {
	case m <= 0:
		return int(secrecord.DefaultCapBytes >> 20)
	case m > secassesssvc.MaxRecordingMiB:
		return secassesssvc.MaxRecordingMiB
	}
	return m
}

// securityAssessRecordProbe is the probe a decision reads for a target on the
// given ports: the recorder tried on this machine, remembered for the one
// decision. fresh asks the machine now (a launch); otherwise a recent answer is
// reused (a plan, which is read on every change of the dialog). nil when no probe
// is wired or a port is not one the recorder can follow.
func (s *Server) securityAssessRecordProbe(ctx context.Context, ports []int, fresh bool) func() error {
	rp, ok := s.opts.SandboxProber.(RecordProber)
	if !ok || rp == nil || !securityAssessRecordPortsOK(ports) {
		return nil
	}
	return securityAssessRecordMemo(func() error { return s.recordProbe.probe(ctx, rp, ports, fresh) })
}

// securityAssessRecordPorts are the ports the recorder follows for a verdict:
// every address of a run of several, else the target's own.
func securityAssessRecordPorts(v secassess.Verdict) []int {
	if len(v.Targets) > 1 {
		return securityAssessAddressPorts(v.Targets)
	}
	return []int{v.Target.PortNumber()}
}

// securityAssessRecordLaunch decides the run's recording and, when it is on,
// returns the spec the launcher builds the recorder from. The returned refusal
// words are non-empty when the launch must not start: a recording was asked for
// and cannot be made, and the person did not choose to run without one. That
// choice (run_without_recording in the request) is a person's click in the
// launch dialog; it rides the same confirm token and launch hold as the launch,
// and a launch that did not carry it (the command line, an agent's held
// request) is refused with the reason. A launch that carries it and could not
// be recorded starts with no recorder and the reason stored on the run, which
// every view of the run then reads as "Not recorded: <reason>".
func (s *Server) securityAssessRecordLaunch(ctx context.Context, l *securityAssessLaunch, sandboxed bool) (spec *dashapi.RecordSpec, out securityAssessRecordOut, refusal string) {
	ports := securityAssessRecordPorts(l.verdict)
	out = securityAssessRecordDecide(securityAssessRecordIn{
		Kind: l.kind, Cfg: l.cfg, Sandbox: sandboxed,
		Backend: l.verdict.Backend, Backends: l.facts.Backends, Tier: l.facts.Tier, GOOS: runtime.GOOS,
		Ports: ports, Probe: s.securityAssessRecordProbe(ctx, ports, true),
	})
	if out.Refuse {
		if l.body.RunWithoutRecording {
			out.Refuse = false
			return nil, out, ""
		}
		return nil, out, recordCannotWords + out.Why + recordWhyOffHint
	}
	if out.Mode != secrecord.ModeOn {
		return nil, out, ""
	}
	dir := secassesssvc.SideDataPath(secassesssvc.Path(s.opts.DBPath))
	file, logFile := secassesssvc.RecordingPaths(dir, l.body.RunID)
	if file == "" {
		return nil, securityAssessRecordOut{Mode: secrecord.ModeUnavailable, Why: "This system keeps no run folder for the recording."}, ""
	}
	return &dashapi.RecordSpec{
		Run: l.body.RunID, File: file, LogFile: logFile, Ports: ports,
		CapBytes: int64(securityAssessRecordMiB(l.cfg)) << 20,
	}, out, ""
}

// securityAssessRecordPlanJS is the plan's word on the recording, shown in the
// launch dialog before the person starts: whether the run will be recorded and,
// when it cannot be, the reason and the choice they have.
type securityAssessRecordPlanJS struct {
	// Mode is the decision's record mode (on, off, refused, unavailable).
	Mode string `json:"mode"`
	// Code is the closed reason code of a mode that is not on or off; the dialog
	// reads the fix of the reason from it.
	Code string `json:"code,omitempty"`
	// Words is one line: "Cannot be recorded here: <reason>" when the launch
	// needs the person's choice, "Not recorded: <reason>" for a run that starts
	// without a recording whatever they choose, and for a recorded run what is
	// recorded.
	Words string `json:"words"`
	// Choice says the launch is refused unless the person chooses to run without
	// a recording; Option is the words of that choice.
	Choice bool   `json:"choice"`
	Option string `json:"option,omitempty"`
}

// securityAssessRecordPlan is the plan's recording block for the box the plan
// chose, nil for a plan whose run is not recorded (a kind that sends no
// requests, no verdict yet). It asks the same table the launch does, so the
// dialog says what the launch will do.
func (s *Server) securityAssessRecordPlan(ctx context.Context, k secassess.Kind, cfg config.SecurityAssessmentsConfig, v secassess.Verdict, facts secassess.Facts) *securityAssessRecordPlanJS {
	if !securityAssessRecordedKind(k) || !v.OK || v.Backend == "" {
		return nil
	}
	ports := securityAssessRecordPorts(v)
	out := securityAssessRecordDecide(securityAssessRecordIn{
		Kind: k, Cfg: cfg, Sandbox: true, Backend: v.Backend, Backends: facts.Backends, Tier: facts.Tier,
		GOOS: runtime.GOOS, Ports: ports, Probe: s.securityAssessRecordProbe(ctx, ports, false),
	})
	switch {
	case out.Mode == secrecord.ModeNone:
		return nil
	case out.Mode == secrecord.ModeOn:
		if len(ports) > 1 {
			return &securityAssessRecordPlanJS{Mode: out.Mode, Words: "Observer records the traffic to the apps' ports (every address listed) from outside the box."}
		}
		return &securityAssessRecordPlanJS{Mode: out.Mode, Words: "Observer records the traffic to the app's port from outside the box."}
	case out.Mode == secrecord.ModeOff:
		return &securityAssessRecordPlanJS{Mode: out.Mode, Code: out.Code, Words: "Not recorded: the recording is switched off in the settings."}
	case out.Refuse:
		return &securityAssessRecordPlanJS{Mode: out.Mode, Code: out.Code, Words: recordCannotWords + out.Why, Choice: true, Option: recordChoiceWords}
	}
	return &securityAssessRecordPlanJS{Mode: out.Mode, Code: out.Code, Words: "Not recorded: " + strings.TrimSuffix(out.Why, ".") + "."}
}

// securityAssessRecordParsed is the one-entry cache of a decoded recording, so
// a run's model view and its export do not decode a file of tens of megabytes
// twice. The key is the file's path, size and modification time.
var securityAssessRecordParsed struct {
	sync.Mutex
	path   string
	size   int64
	mtime  time.Time
	parsed *secrecord.Parsed
}

// securityAssessReadRecording reads and decodes a run's recording, nil when
// there is no file. The decoding checks the hash chain.
func securityAssessReadRecording(side *secassesssvc.SideData, runID string) *secrecord.Parsed {
	path := side.RecordingFile(runID)
	if path == "" {
		return nil
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	c := &securityAssessRecordParsed
	c.Lock()
	defer c.Unlock()
	if c.parsed != nil && c.path == path && c.size == st.Size() && c.mtime.Equal(st.ModTime()) {
		return c.parsed
	}
	data, ok := side.ReadRecording(runID)
	if !ok {
		return nil
	}
	p := secrecord.Parse(data, runID)
	c.path, c.size, c.mtime, c.parsed = path, st.Size(), st.ModTime(), p
	return p
}

// securityAssessRecordProbeKeys makes the keys the match reads from the stored
// copy of the agent's own log: every request it says it sent.
func securityAssessRecordProbeKeys(probes []secassess.ProbeRecord, run secassesssvc.Run) []secrecord.ProbeKey {
	keys := make([]secrecord.ProbeKey, 0, len(probes))
	// A run of several addresses logs the address of each request; the key
	// carries that address's port so the recording is asked about the right one.
	ports := map[string]int{}
	for _, t := range run.NamedTargets() {
		if len(run.Addresses) > 1 {
			ports[t.Target.Origin()] = t.Target.PortNumber()
		}
	}
	for _, p := range probes {
		if !p.Sent || p.Refused != "" {
			continue
		}
		ts, _ := time.Parse(time.RFC3339Nano, p.TS)
		keys = append(keys, secrecord.ProbeKey{ID: p.ID, Method: p.Method, Path: p.Path, Status: p.Status, Hops: p.Hops, TS: ts, Port: ports[p.Origin]})
	}
	return keys
}

// securityAssessRecordingView builds the view of a run's recording: the label
// first, then the counts, then how each request of the agent's own log stands.
// It is nil for a run of a kind that is not recorded. A run that has no
// recording gets a view that says so.
func securityAssessRecordingView(side *secassesssvc.SideData, run secassesssvc.Run) *secassess.RecordingView {
	k, ok := secassess.KindByID(run.Kind)
	if !ok || !securityAssessRecordedKind(k) {
		return nil
	}
	var parsed *secrecord.Parsed
	if run.RecordMode == secrecord.ModeOn {
		parsed = securityAssessReadRecording(side, run.ID)
	}
	label := secrecord.LabelFor(run.RecordMode, run.RecordWhy, parsed)
	if run.RecordCode != "" && (run.RecordMode == secrecord.ModeRefused || run.RecordMode == secrecord.ModeUnavailable) {
		// The decision that made the run said which reason it was; the label only knows the mode.
		label.Code = run.RecordCode
	}
	v := &secassess.RecordingView{
		State: label.State, Text: label.Text, Words: label.Words, Detail: label.Detail, Code: label.Code,
		Unreadable: label.Unreadable, UnreadableText: label.UnreadableText,
		Note: secassess.RecordingNote,
	}
	if len(run.Addresses) > 1 {
		// The recorder followed every address; the view names each by the name the
		// person gave it, so a finding's evidence says which port it was recorded on.
		v.Note = secassess.RecordingNoteSeveral
		for _, t := range run.NamedTargets() {
			v.Addresses = append(v.Addresses, secassess.RecordedAddress{Name: t.Name, Port: t.Target.PortNumber()})
		}
	}
	if parsed != nil {
		v.ChainIntact = parsed.Intact()
		if !v.ChainIntact {
			v.ChainWhy = secrecord.ProblemWords(parsed.Problem, parsed.ProblemLine)
		}
		if st := parsed.Stats; st != nil {
			v.Counters = &secassess.RecordingCounters{
				KernelPackets: st.KernelPackets, KernelDrops: st.KernelDrops, QueueDrops: st.QueueDrops,
				Connections: st.Flows, Requests: st.Exchanges, Gaps: st.Gaps, GapBytes: st.GapBytes,
				Midstream: st.Midstream, Evicted: st.Evicted, Fragments: st.Fragments, Malformed: st.Malformed,
				OtherPort: st.OtherPort, DroppedLines: st.Dropped,
			}
		}
	}
	if rec, ok := secassesssvc.ReadProbes(side, run.ID); ok {
		keys := securityAssessRecordProbeKeys(rec.Probes, run)
		for _, m := range secrecord.MatchProbes(parsed, label, keys) {
			v.Probes = append(v.Probes, secassess.RecordingProbe{ID: m.ID, State: m.State, Words: secrecord.MatchWords(m), Status: m.Status})
		}
	}
	if tail, ok := side.ReadRecordingLog(run.ID, 2048); ok {
		v.HolderLog = strings.TrimSpace(scrub.New().String(tail))
	}
	return v
}

// attachRecording adds a run's recording view to the model answer, redacted like
// the rest of it (nil: hiding is off).
func (m *securityAssessModelJS) attachRecording(side *secassesssvc.SideData, run secassesssvc.Run, redact func(string) string) {
	v := securityAssessRecordingView(side, run)
	if v == nil {
		return
	}
	shown, n := secassess.ShownRecording(v, redact)
	m.Redaction.Hidden += n
	m.Recording = shown
}
