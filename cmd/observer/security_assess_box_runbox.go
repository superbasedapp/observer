//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secengine"
)

// security_assess_box_runbox.go is the box assessment's steps that start the
// project's own code, in the run box: the project's tests, and the app scan against
// the app started inside the same box. Nothing a run box says is a result of the same
// standing as a static scan's: the code ran, and code that runs can print anything.
// The steps return what they observed, as evidence, and the pure core labels it so;
// there is no self-test that could vouch for it and no "pass".
//
// The run box is made from the run profile, which reaches the package hosts and
// carries no secret (the plan refuses a profile that links one), with the project's
// files and nothing of this machine's: the environment of every program is built here
// from fixed words.
//
// Ported from the fork's security_assess_box_runbox.go. What changed: the box is made
// through the one maker (makeBox) with the hosts the plan showed and the consent
// named, read back before the project's files go in, and the Go-modules check reads
// the hosts the row said the box can reach, not the create answer's words.

const (
	// boxTestWall bounds the project's test command.
	boxTestWall = 12 * time.Minute
	// boxAppReadyWait is how long the app gets to listen on its port.
	boxAppReadyWait = 90 * time.Second
	// boxDastWall bounds the app scan.
	boxDastWall = 10 * time.Minute
	// boxStepOutBytes bounds the output kept from one program.
	boxStepOutBytes = 512 << 10
)

// runBoxEnv is the environment of every program the project's code runs under in the
// run box: nothing of this machine's, and no key of any kind.
func runBoxEnv(s *boxSession, extra ...string) []string {
	env := []string{"HOME=" + s.L.Home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "CI=true"}
	return append(env, extra...)
}

// runBox makes the run box and uploads the project's files, once. The samples of the
// static steps are not put in it: nothing judges this box's output by them.
func (r *assessBoxRun) runBox(ctx context.Context) *boxLeg {
	l := r.leg(boxKindRun)
	if l.sess != nil || l.code != "" {
		return l
	}
	if r.planCode != "" {
		l.code = r.planCode
		return l
	}
	if !r.ensureOpen(ctx, l) {
		return l
	}
	// The Go module hosts only for a Go project that fetches modules, and no extra
	// host when they are off: every other extra host of the profile is left out. The
	// list only ever narrows the one the plan showed.
	r.goModules = boxGoModulesAt(r.root)
	hosts := r.narrowHosts(r.in.RunHosts, "run")
	if !r.goModules {
		hosts = boxWithout(hosts, secassess.BoxGoModuleHosts())
	}
	ask := secassess.BoxPostureAsk{Net: secassess.BoxNetLimited, AllowHosts: hosts, MinIsoRank: r.in.MinIsoRank}
	spec := makeSpec{
		Kind: boxKindRun, Minutes: r.lifeFor(secassess.BoxRunMinutes), Isolation: isoAsk(r.row.Several, r.in.MinIsoRank),
		Profile: secassess.BoxProfileRun, AllowHosts: hosts,
	}
	if !r.makeBox(ctx, l, spec, ask) {
		return l
	}
	if !r.fillBox(l, nil) {
		l.sess = nil
	}
	return l
}

// runRunBoxStep runs tests or the app scan.
func (r *assessBoxRun) runRunBoxStep(ctx context.Context, step string) dashapi.BoxStepRaw {
	l := r.runBox(ctx)
	if l.sess == nil {
		return notReady(step, l)
	}
	if l.ctx.Err() != nil {
		return boxNotRun(step, "timeout")
	}
	if step == string(secassess.BoxTests) {
		if r.goModules && !boxReaches(l, secassess.BoxGoModuleHosts()) {
			// A Go project's tests would fail for want of their modules: the step says
			// the host is not allowed, and is never run into a result it could not have.
			return boxNotRun(step, secassess.BoxReasonHostNotAllowed)
		}
		return r.runTests(l.ctx, l.sess)
	}
	return r.runDAST(l.ctx, l.sess)
}

// runTests runs the person's test command in the box and keeps the tail of what it
// printed and its exit status.
func (r *assessBoxRun) runTests(ctx context.Context, s *boxSession) dashapi.BoxStepRaw {
	raw := dashapi.BoxStepRaw{Step: "tests", Ran: true}
	began := r.now()
	facts := s.Ex.Exec(ctx, extrun.Plan{
		Component: "security.assess.box", Path: "/bin/sh", Args: []string{"-c", r.in.TestCommand}, Dir: s.L.Src, Env: runBoxEnv(s),
		Limits: extrun.Limits{Wall: boxTestWall, StdoutBytes: boxStepOutBytes, StderrBytes: boxStepOutBytes},
	})
	raw.Seconds = int(r.now().Sub(began).Seconds())
	switch {
	case facts.StartErr != "":
		raw.Ran, raw.NotRunReason = false, "box_failed"
		return raw
	case facts.KillReason == extrun.KillTimeout:
		raw.Notes = append(raw.Notes, "The test command did not finish in "+strconv.Itoa(int(boxTestWall.Minutes()))+" minutes and was stopped.")
	case facts.KillReason == extrun.KillOutputCap:
		raw.Notes = append(raw.Notes, "The test command printed more than "+strconv.Itoa(boxStepOutBytes>>10)+" KiB and was stopped.")
	case facts.KillReason == extrun.KillCanceled:
		raw.Ran, raw.NotRunReason = false, "cancelled"
		return raw
	default:
		raw.Exit, raw.HasExit = facts.ExitCode, true
	}
	raw.Evidence = tailLines(append(append([]byte{}, facts.Stdout...), facts.Stderr...), secassess.BoxMaxEvidenceLines)
	return raw
}

// tailLines returns the last n non-empty lines of b.
func tailLines(b []byte, n int) []string {
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	var out []string
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			out = append(out, l)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// runDAST starts the app in the box, waits for its port, runs the pinned nuclei
// against it from inside the box with its update check and out-of-band server off, and
// reads the matches.
func (r *assessBoxRun) runDAST(ctx context.Context, s *boxSession) dashapi.BoxStepRaw {
	raw := dashapi.BoxStepRaw{Step: "dast", Engine: "nuclei"}
	nu, code := r.w.nucleiProgram()
	if code != "" {
		return boxNotRun("dast", code)
	}
	if err := s.uploadTool(ctx, nu.Path, path.Join(s.L.Bin, "nuclei"), nu.Digest, 0o755); err != nil {
		return boxNotRun("dast", "upload_failed")
	}
	tdir := path.Join(s.L.Root, "nuclei-templates")
	if err := s.uploadBytes(ctx, tdir, boxNucleiTemplates()); err != nil {
		return boxNotRun("dast", "upload_failed")
	}
	port := strconv.Itoa(r.in.AppPort)
	logPath := path.Join(s.L.Root, "app.log")
	// The app is started in the background in the box and keeps running until the box
	// is deleted. Its output goes to a file in the box, never to Observer.
	start := s.Ex.Exec(ctx, extrun.Plan{
		Component: "security.assess.box", Path: "/bin/sh",
		Args: []string{"-c", `(` + r.in.AppStart + `) >` + quoteSh(logPath) + ` 2>&1 </dev/null &`},
		Dir:  s.L.Src, Env: runBoxEnv(s, "PORT="+port), Limits: extrun.Limits{Wall: time.Minute, StdoutBytes: 4096, StderrBytes: 4096},
	})
	if start.StartErr != "" {
		return boxNotRun("dast", "box_failed")
	}
	ready := s.Ex.Exec(ctx, extrun.Plan{
		Component: "security.assess.box", Path: "/usr/bin/python3",
		Args: []string{"-c", `import socket,sys,time
p=int(sys.argv[1]); t=time.time()+` + strconv.Itoa(int(boxAppReadyWait.Seconds())) + `
while time.time()<t:
    try:
        socket.create_connection(("127.0.0.1",p),1).close(); sys.exit(0)
    except OSError: time.sleep(1)
sys.exit(1)`, port},
		Dir: s.L.Src, Env: runBoxEnv(s), Limits: extrun.Limits{Wall: boxAppReadyWait + 30*time.Second, StdoutBytes: 4096, StderrBytes: 4096},
	})
	if ready.StartErr != "" || ready.ExitCode != 0 || ready.KillReason != extrun.KillNone {
		raw.NotRunReason = "app_not_ready"
		raw.Notes = append(raw.Notes, "The app did not accept connections on port "+port+" within "+strconv.Itoa(int(boxAppReadyWait.Seconds()))+" seconds.")
		return raw
	}
	out := path.Join(s.L.Root, "nuclei.jsonl")
	target := "http://127.0.0.1:" + port + r.in.AppPath
	args := append([]string{"-u", target, "-t", tdir, "-o", out}, secengine.NucleiFlags()...)
	began := time.Now()
	scan := s.Ex.Exec(ctx, extrun.Plan{
		Component: "security.assess.box", Path: path.Join(s.L.Bin, "nuclei"), Args: args, Dir: s.L.Root, Env: runBoxEnv(s),
		Limits: extrun.Limits{Wall: boxDastWall, StdoutBytes: boxStepOutBytes, StderrBytes: boxStepOutBytes},
	})
	raw.Version, raw.Digest, raw.Seconds = secengine.NucleiVersion, nu.Digest, int(time.Since(began).Seconds())
	switch {
	case scan.StartErr != "":
		return boxNotRun("dast", "box_failed")
	case scan.KillReason == extrun.KillCanceled:
		return boxNotRun("dast", "cancelled")
	case scan.KillReason != extrun.KillNone:
		raw.NotRunReason = "timeout"
		return raw
	}
	data, err := s.readFile(out, boxStepOutBytes)
	if err != nil {
		// nuclei writes the file only when it has a match: no file after a clean exit
		// is no match; no file after an error exit is a run that failed.
		if scan.ExitCode != 0 {
			raw.NotRunReason = "engine_failed"
			return raw
		}
		data = nil
	}
	raw.Ran = true
	raw.Exit, raw.HasExit = scan.ExitCode, true
	raw.Findings = parseNucleiJSONL(data)
	raw.Notes = append(raw.Notes, fmt.Sprintf("Scanned %s from inside the box; the templates are Observer's own set of %d checks.", "http://127.0.0.1:"+port+r.in.AppPath, len(boxNucleiTemplates())))
	return raw
}

// quoteSh quotes one word for sh.
func quoteSh(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// parseNucleiJSONL reads nuclei's match lines into findings: the template's id and its
// own name and severity, and the path of the matched URL. The line is the box's word
// and is bounded; an unreadable line is dropped.
func parseNucleiJSONL(data []byte) []dashapi.BoxFinding {
	var out []dashapi.BoxFinding
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || len(out) >= 200 {
			continue
		}
		f, ok := nucleiMatch(line)
		if ok {
			out = append(out, f)
		}
	}
	return out
}
