package secassess

import (
	"fmt"
	"strings"
)

// Several addresses in one penetration test (lane A7). A kind with
// Kind.MultiTarget takes up to MaxTargets local addresses of one project. The
// prompt for such a run REPLACES the single-address text (it never adds to it),
// so TestPromptBudget keeps holding it to the same pin: the target section
// lists every address by name, the setup section has one start line per
// address, the helper section says how to reach an address other than the
// first, and the grounding digest is given a smaller budget (GroundingBudgetFor).
// A run of one address reads none of this and gets the prompt it always got.

// PromptStart is one address's start in the prompt of a run of several: the
// start command in force for it (the argv joined by spaces, "" none), the folder
// it runs in and where it came from (what PromptInput's StartCommand, StartCwd
// and StartSource say for a single address).
type PromptStart struct {
	Command string
	Cwd     string
	Source  string
}

// SeveralTargets says the prompt input is a run of several addresses.
func (in PromptInput) SeveralTargets() bool { return len(in.Targets) > 1 }

// GroundingBudgetFor is the byte budget the grounding digest is rendered with
// for a run of n addresses: MaxGroundingBytes for one, 2 KiB less for several,
// so the extra start lines and the helper line are paid for by the digest and
// not by the headroom under the prompt's pin.
func GroundingBudgetFor(n int) int {
	if n > 1 {
		return MaxGroundingBytes - 2<<10
	}
	return MaxGroundingBytes
}

// checkSeveralTargets is BuildPrompt's check of a run of several addresses.
func checkSeveralTargets(k Kind, in PromptInput) error {
	if len(in.Targets) <= 1 {
		return nil
	}
	switch {
	case !k.MultiTarget:
		return fmt.Errorf("secassess.BuildPrompt: %s tests one address", k.ID)
	case len(in.Targets) > MaxTargets:
		return fmt.Errorf("secassess.BuildPrompt: more than %d addresses", MaxTargets)
	case in.Target == nil || in.Target.String() != in.Targets[0].Target.String():
		return fmt.Errorf("secassess.BuildPrompt: the target is not the first address")
	case len(in.Starts) != 0 && len(in.Starts) != len(in.Targets):
		return fmt.Errorf("secassess.BuildPrompt: one start per address or none")
	}
	return nil
}

// writeSeveralTargets renders the target section of a run of several
// addresses, in place of the single TARGET block.
func writeSeveralTargets(b *strings.Builder, ts []NamedTarget) {
	fmt.Fprintf(b, "TARGETS (confirmed by the developer; %d addresses of one project, the first is the main one):\n", len(ts))
	for _, t := range ts {
		fmt.Fprintf(b, "  %s: %s\n", t.Name, t.Target.String())
	}
	b.WriteString("Each address is on the sandbox's own loopback; start the project's servers so that each listens on its own. Each is \"the target\" wherever this task says so; nothing else is in scope.\n\n")
}

// severalBoundaryLine is a boundary line for a run of several addresses: the
// line that names "the address given below" as the one target says there are
// several. Any other line is returned as it is, so a run of one address keeps
// the text it always had.
func severalBoundaryLine(line string) string {
	return strings.Replace(line, "The only target is the address given below.", "The only targets are the addresses given below.", 1)
}

// BoundaryLinesFor is BoundaryLines for a run of one address (several false) or
// of several. The plan lists the boundary lines the prompt carries, so a plan
// of several addresses lists the several-address wording the prompt will use.
func (k Kind) BoundaryLinesFor(several bool) []string {
	lines := k.BoundaryLines()
	if !several {
		return lines
	}
	for i, l := range lines {
		lines[i] = severalBoundaryLine(l)
	}
	return lines
}

// severalRole is a kind's role line for a run of several addresses.
func severalRole(role string) string {
	return strings.Replace(role, "the target below", "the addresses below", 1)
}

// severalSetupLines are the setup lines of a run of several addresses, in place
// of PentestSetupLines: one start line per address, the preparation steps once,
// one wait for all of them, and the lines every run shares.
func severalSetupLines(ts []NamedTarget, starts []PromptStart, in PTSetupInput) []string {
	var out []string
	for i, t := range ts {
		st := PromptStart{}
		if i < len(starts) {
			st = starts[i]
		}
		lines := ptStartLines(PTSetupInput{Start: st.Command, Cwd: st.Cwd, Source: st.Source})
		if len(lines) > 0 {
			lines[0] = "For " + t.Name + " (port " + t.Target.Port + "): " + lines[0]
		}
		out = append(out, lines...)
	}
	out = append(out, ptPrepareLines(in.Prepare)...)
	out = append(out,
		fmt.Sprintf("Wait for every address: poll each for up to %d seconds, one second apart, until it answers with any HTTP status. Record target.start.startup_seconds (the slowest) and target.start.health (path and status, of the main address). Set target.start.started to true only if every address answered. If one never answers, say so in the report and stop dynamic testing: Observer then reads every dynamic category as skipped (not started).", pollSeconds),
		"When you finish, stop every process you started.",
		"Accounts: create your own test accounts through the app's registration route or its seed command and list them in target.accounts (label and role only, never a password or token). Never use a real credential.",
		"Environment: start each app with `env -i` and only the variables you pass explicitly; never source .env* or .envrc files and never open an .env* or key file anywhere in the project; use the values in .env.example or the project's own test configuration. Copy any local database file into the box's private /tmp and never into the project; do not point HOME at a folder in the run directory. If an app cannot start without real credentials, say so in the report and stop.",
		ptModeLine,
	)
	if l := PentestEnvFilesLine(in.EnvFiles, in.SecretMode); l != "" {
		out = append(out, l)
	}
	return out
}

// severalHelperLine is the helper line added for a run of several addresses: a
// bare path goes to the first address, another is reached by its full URL, and
// the log says which address each request went to.
const severalHelperLine = "A path goes to the first address. To reach another, give its full URL (for example http://localhost:4000/path). The helper takes only the addresses under TARGETS, shares one budget and one pace across them, and logs the address of each request."
