package sandbox

import (
	"fmt"
	"path/filepath"
	"strconv"
)

// The live recording of a box (lane A3 of the security gap closure plan): the
// box is built inside a network space the host helper's holder process owns,
// and the holder reads the traffic of the target ports off the box's loopback
// with a packet socket the box cannot reach. This file is the plan's side of
// it: the request, its checks, the host helper's flags and the holder's own
// command line. It runs nothing; cmd/observer does.

const (
	// MaxRecordCapBytes is the largest size cap a recording takes (256 MiB, the
	// setting's own ceiling; secrecord.MaxCapBytes is the same number).
	MaxRecordCapBytes = 256 << 20

	// HolderVerb is the recorder helper subcommand: it runs OUTSIDE the box,
	// as the host helper's child, in a user and network space of its own, and
	// runs bwrap inside that network space.
	HolderVerb = "sandbox-holder"

	flagRecordFile = "--record-file"
	flagRecordRun  = "--record-run"
	flagRecordPort = "--record-port"
	flagRecordCap  = "--record-cap"
	flagRecordLog  = "--record-log"
	flagPassFDs    = "--pass-fds"
	flagLogFD      = "--log-fd"
	flagProbe      = "--probe"

	// maxRecordPorts bounds the ports one recording follows.
	maxRecordPorts = 8
)

// RecordRequest asks for a run's box to be recorded.
//
//   - File     the absolute path of the recording, in a folder outside every
//     mount of the box. The holder creates it (it must not exist).
//   - LogFile  the absolute path of the holder's own log (its stderr).
//   - Run      the run id the recording names on every line.
//   - Ports    the TCP ports of the app under test; traffic to or from any
//     other port is dropped by the kernel filter at once.
//   - CapBytes the size cap of the recording; 0 means the package default.
type RecordRequest struct {
	File     string
	LogFile  string
	Run      string
	Ports    []int
	CapBytes int64
}

// Validate checks a request: absolute clean paths, a valid run id, one to
// maxRecordPorts valid ports and a non-negative cap.
func (r RecordRequest) Validate() error {
	for _, p := range []struct{ name, path string }{{"recording file", r.File}, {"recording log", r.LogFile}} {
		if err := validateAbs(p.path, true); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		if filepath.Clean(p.path) != p.path {
			return fmt.Errorf("%s %q must be clean", p.name, p.path)
		}
	}
	if !validRunToken(r.Run) {
		return fmt.Errorf("recording run id %q", r.Run)
	}
	if len(r.Ports) == 0 || len(r.Ports) > maxRecordPorts {
		return fmt.Errorf("a recording follows 1 to %d ports, not %d", maxRecordPorts, len(r.Ports))
	}
	seen := map[int]bool{}
	for _, p := range r.Ports {
		if p <= 0 || p > 65535 {
			return fmt.Errorf("recording port %d out of range", p)
		}
		if seen[p] {
			return fmt.Errorf("recording port %d listed twice", p)
		}
		seen[p] = true
	}
	if r.CapBytes < 0 || r.CapBytes > MaxRecordCapBytes {
		return fmt.Errorf("recording size cap %d is not between 0 and %d", r.CapBytes, MaxRecordCapBytes)
	}
	return nil
}

// recordHostFlags is the host helper's flags for a request.
func recordHostFlags(r *RecordRequest) []string {
	out := []string{flagRecordFile, r.File, flagRecordLog, r.LogFile, flagRecordRun, r.Run, flagRecordCap, strconv.FormatInt(r.CapBytes, 10)}
	for _, p := range r.Ports {
		out = append(out, flagRecordPort, strconv.Itoa(p))
	}
	return out
}

// recordFlagValues are the parse rows shared by the host helper and the
// holder, which take the same record flags.
func recordFlagValues(r *RecordRequest) map[string]func(string) error {
	return map[string]func(string) error{
		flagRecordFile: func(v string) error { r.File = v; return validateAbs(v, true) },
		flagRecordLog:  func(v string) error { r.LogFile = v; return validateAbs(v, true) },
		flagRecordRun: func(v string) error {
			r.Run = v
			if !validRunToken(v) {
				return fmt.Errorf("run id %q", v)
			}
			return nil
		},
		flagRecordCap: func(v string) error {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("size cap %q", v)
			}
			r.CapBytes = n
			return nil
		},
		flagRecordPort: func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("port %q out of range", v)
			}
			r.Ports = append(r.Ports, n)
			return nil
		},
	}
}

// HolderArgs is the parsed command line of the holder (HolderVerb's own flags
// plus the command it runs after "--").
type HolderArgs struct {
	Record RecordRequest
	// PassFDs is how many descriptors from 3 on the holder hands on to the
	// command; LogFD is the descriptor its own log goes to (0: stderr).
	PassFDs int
	LogFD   int
	// Probe asks the holder to set up its recorder, report whether it could
	// and end, running no command (the launch's own preflight).
	Probe   bool
	Command []string
}

// HolderArgv is the command line that starts the holder around inner (the
// bwrap command line): [observerBin, HolderVerb, record flags, --pass-fds N,
// --log-fd M, "--", inner...].
func HolderArgv(observerBin string, r RecordRequest, passFDs, logFD int, inner []string) ([]string, error) {
	if err := validateAbs(observerBin, false); err != nil {
		return nil, fmt.Errorf("sandbox.HolderArgv: observer bin: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("sandbox.HolderArgv: %w", err)
	}
	if passFDs < 0 || passFDs > 16 || logFD < 0 {
		return nil, fmt.Errorf("sandbox.HolderArgv: descriptors %d, %d", passFDs, logFD)
	}
	out := []string{observerBin, HolderVerb}
	out = append(out, recordHostFlags(&r)...)
	out = append(out, flagPassFDs, strconv.Itoa(passFDs), flagLogFD, strconv.Itoa(logFD), argSep)
	return append(out, inner...), nil
}

// HolderProbeArgv is the command line of the holder's preflight: it sets up
// the recorder exactly as a run would (no file is made) and ends.
func HolderProbeArgv(observerBin string, ports []int) ([]string, error) {
	if err := validateAbs(observerBin, false); err != nil {
		return nil, fmt.Errorf("sandbox.HolderProbeArgv: observer bin: %w", err)
	}
	out := []string{observerBin, HolderVerb, flagProbe}
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			return nil, fmt.Errorf("sandbox.HolderProbeArgv: port %d out of range", p)
		}
		out = append(out, flagRecordPort, strconv.Itoa(p))
	}
	return out, nil
}

// ParseHolderArgs parses the arguments AFTER HolderVerb. A probe has no
// command and no file; a run needs the command after "--".
func ParseHolderArgs(args []string) (HolderArgs, error) {
	var h HolderArgs
	valued := recordFlagValues(&h.Record)
	valued[flagPassFDs] = func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 16 {
			return fmt.Errorf("descriptor count %q", v)
		}
		h.PassFDs = n
		return nil
	}
	valued[flagLogFD] = func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("descriptor %q", v)
		}
		h.LogFD = n
		return nil
	}
	probe := false
	var rest []string
	var err error
	for _, a := range args {
		if a == flagProbe {
			probe = true
		}
	}
	if probe {
		// A probe is the flags only: no "--", no command.
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == flagProbe:
			case args[i] == flagRecordPort && i+1 < len(args):
				if err := valued[flagRecordPort](args[i+1]); err != nil {
					return HolderArgs{}, fmt.Errorf("sandbox.ParseHolderArgs: %s: %w", flagRecordPort, err)
				}
				i++
			default:
				return HolderArgs{}, fmt.Errorf("sandbox.ParseHolderArgs: unexpected %q in a probe", args[i])
			}
		}
		if len(h.Record.Ports) == 0 {
			return HolderArgs{}, fmt.Errorf("sandbox.ParseHolderArgs: a probe needs %s", flagRecordPort)
		}
		h.Probe = true
		return h, nil
	}
	rest, err = walkHelperFlags(args, valued, nil)
	if err != nil {
		return HolderArgs{}, fmt.Errorf("sandbox.ParseHolderArgs: %w", err)
	}
	if err := h.Record.Validate(); err != nil {
		return HolderArgs{}, fmt.Errorf("sandbox.ParseHolderArgs: %w", err)
	}
	h.Command = rest
	return h, nil
}

// validateRecordPlacement holds a recorded box to the rule that keeps the
// recording out of its reach: the recording and the holder's log sit under the
// observer directory, which a relayed box (every box the daemon builds) sees as
// an empty tmpfs, and not under the managed workspaces tree the box does mount
// or under any other bind it was given. A request with no recording passes.
func validateRecordPlacement(req Request) error {
	rec := req.Net.Record
	if rec == nil {
		return nil
	}
	if !req.Relay.Enabled() {
		return fmt.Errorf("a recorded box needs the capture relay, which hides the observer directory the recording is in")
	}
	if err := validateAbs(req.ObserverDir, true); err != nil {
		return fmt.Errorf("observer dir: %w", err)
	}
	mounted := []string{filepath.Join(req.ObserverDir, workspacesLeaf), req.WorkspaceRoot}
	mounted = append(mounted, req.ExtraRO...)
	mounted = append(mounted, req.ExtraRW...)
	mounted = append(mounted, req.ToolBinDirs...)
	for _, rel := range append(append([]string(nil), req.StateRW...), req.StateRO...) {
		if p, err := joinHomeRel(req.Home, rel); err == nil {
			mounted = append(mounted, p)
		}
	}
	for _, f := range []struct{ what, path string }{{"recording", rec.File}, {"recording log", rec.LogFile}} {
		inObs := false
		for _, sp := range resolvedSpellings(req, f.path) {
			for _, obs := range resolvedSpellings(req, req.ObserverDir) {
				if isWithin(sp, obs) {
					inObs = true
				}
			}
			for _, m := range mounted {
				if m == "" {
					continue
				}
				for _, ms := range resolvedSpellings(req, m) {
					if isWithin(sp, ms) {
						return fmt.Errorf("the %s %q is inside a folder the box mounts (%q)", f.what, f.path, m)
					}
				}
			}
		}
		if !inObs {
			return fmt.Errorf("the %s %q is not under the observer directory %q", f.what, f.path, req.ObserverDir)
		}
	}
	return nil
}
