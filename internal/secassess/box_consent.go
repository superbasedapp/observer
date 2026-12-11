package secassess

import (
	"fmt"
	"strings"
)

// box_consent.go is the words a person reads before the box assessment copies
// their project to a sandbox provider: the consent text of the plan and of the
// command line, the held card an agent's launch is parked with, and the sentence
// of each way a run ends. They are plain text built from the gate's own verdict, so
// the plan, the launch and the held card say the same thing and cannot drift apart.
// No word here names a backend: the provider is the label the sandbox row carries,
// shown to the person and never tested.

// BoxConsentLines says, in order, what leaves the machine, to whom, what is
// scanned, what the box is allowed to reach and what happens at the end. It is the
// text the person ticks and the command line prints before --consent counts.
func BoxConsentLines(g BoxGate, f BoxFacts, project string) []string {
	provider := boxRowName(g.Row)
	where := "the project"
	if project != "" {
		where = "the project " + CleanText(project, 80)
	}
	if g.Request.Subdir != "" {
		where += " (only its folder " + CleanText(g.Request.Subdir, 120) + ")"
	}
	repo := !boxIsLocal(g.Request)
	// A review-only run copies no file into a box: only the review's selection leaves.
	reviewOnly := g.ReviewBox && !g.Box && !g.RunBox
	var lines []string
	switch {
	case repo:
		lines = append(lines, "The repository "+CleanText(g.Request.RepoURL, 200)+" at commit "+CleanText(g.Request.Commit, 40)+" is named to the sandbox provider "+provider+", whose fetch box clones it from "+BoxRepoHost(g.Request.RepoURL)+" (a box that reaches only the git hosts and runs none of its code) and is deleted before the files go anywhere else; the files are brought back to this machine.")
		if g.Box || g.RunBox {
			lines = append(lines, "The fetched files then leave this machine for "+provider+" in the box or boxes below.")
		}
	case reviewOnly:
	default:
		copyLine := "a copy of " + where + " leaves this machine for the sandbox provider " + provider + ": " + boxCount(f.ManifestCount, "file") + ", " + boxBytes(f.ManifestBytes)
		if f.ManifestExcl > 0 {
			copyLine += "; " + boxCount(f.ManifestExcl, "file") + " left out (secrets files, keys, links and what the project's ignore rules and the upload rules exclude)"
		}
		lines = append(lines, copyLine+".")
	}
	if g.Box || (!g.RunBox && !g.ReviewBox) {
		lines = append(lines, "The copy is held by that provider, in a box that has no network and that your code never runs in; the scanner only reads the files.")
	}
	if g.RunBox {
		lines = append(lines, "Your project's own code runs in a separate run box, for the tests or the app scan; that box reaches only these hosts: "+boxJoin(g.RunAsk.AllowHosts)+". The code can print what it likes, so what it prints is kept as evidence of what it printed and never as a result.")
		if w := BoxExtraHostsWords(g.Hosts.Allowed); w != "" {
			lines = append(lines, "Extra hosts beyond the strict list are allowed for this run. "+w+". You can switch them off for this run, or in Settings.")
		}
	}
	if g.ReviewBox {
		lines = append(lines, "A bounded selection of the files, checked for secrets first, is sent through a separate review box to "+g.Review.Choice.Provider.Host+", the host of the model "+CleanText(g.Review.Choice.Model, 80)+", with your key for it bound to that host: the sandbox puts the real key in for requests to that host only, and the box never holds it. The model's words are kept apart from the scanners' findings and decide nothing.")
	}
	lines = append(lines,
		"The box's network and isolation are read back from the provider before any file goes in; a box that has more than was asked for is deleted and nothing is copied.",
		"What the scanner finds is brought back and written to this project's run folder on this machine.",
	)
	if g.RunBox || g.FetchBox || g.ReviewBox {
		lines = append(lines, fmt.Sprintf("Every box is deleted when the run ends, however it ends, and together they may use at most %d box minutes; if the sandbox does not report a box deleted it is listed under leftovers.", g.Minutes))
	} else {
		lines = append(lines, fmt.Sprintf("The box is deleted when the run ends, however it ends, and it may live at most %d minutes; if the sandbox does not report a box deleted it is listed under leftovers.", g.Minutes))
	}
	if BoxHasStep(g.Run, BoxSCA) {
		lines = append(lines, "The dependency step also sends the box the scanner program and the public vulnerability data this machine holds for the ecosystems the project's lock files need (not your code); the box has no network, so nothing is fetched there.")
	}
	if BoxHasStep(g.Run, BoxSecrets) {
		lines = append(lines, "The secrets step reads the same files on this machine and sends nothing.")
	}
	return lines
}

// BoxOffWords is the sentence a plan or a launch answers with while the box
// assessment is switched off.
func BoxOffWords() string {
	return "The box assessment is off. Turn on \"" + LabelBoxEnabled + "\" in " + WhereSettings + " to plan a run; with it off no box is created and no file leaves this machine."
}

func boxCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// BoxHeldRow is one row of the held card.
type BoxHeldRow struct {
	Label string
	Value string
	// Check marks a row the person should read twice.
	Check bool
}

// BoxHeld is the card an agent's launch is held with.
type BoxHeld struct {
	What string
	Rows []BoxHeldRow
}

// BoxHeldInput is what the card is built from.
type BoxHeldInput struct {
	Gate    BoxGate
	Facts   BoxFacts
	Project string
}

// BoxHeldCard says in plain words what a confirm of this launch would start. A
// launch the rules would refuse gets a card that says so, never a card that reads
// as if it would run.
func BoxHeldCard(in BoxHeldInput) BoxHeld {
	runs := BoxHeldRow{Label: "who runs it", Value: "superbased itself, from this machine, in a box on a remote sandbox. No agent and no terminal is started."}
	g := in.Gate
	if !g.OK {
		why := g.Reason
		if why == "" {
			why = "the rules do not accept this launch"
		}
		return BoxHeld{What: "Box assessment (no agent, no terminal)", Rows: []BoxHeldRow{runs, {Label: "launch", Value: "the run would be refused: " + why, Check: true}}}
	}
	out := BoxHeld{What: "Box assessment on " + boxRowName(g.Row) + " (no agent, no terminal)", Rows: []BoxHeldRow{runs}}
	add := func(label, value string, check bool) {
		out.Rows = append(out.Rows, BoxHeldRow{Label: label, Value: value, Check: check})
	}
	for i, l := range BoxConsentLines(g, in.Facts, in.Project) {
		label := "what happens"
		if i == 0 {
			label = "leaves this machine"
		}
		add(label, l, i == 0)
	}
	steps := make([]string, 0, len(g.Run))
	for _, s := range g.Run {
		if r, ok := BoxStepByID(string(s)); ok {
			steps = append(steps, r.Title)
		}
	}
	add("steps", strings.Join(steps, ", "), false)
	return out
}

// BoxStopWords is the sentence of the word a box run ended with ("" finished).
func BoxStopWords(why string) string {
	switch why {
	case "":
		return "every selected step was tried"
	case StopCancelled:
		return "you stopped the run"
	case StopDaemonStopped:
		return "the daemon stopped before the run was done"
	case BoxStopBoxFailed:
		return "the box could not be made or used"
	case BoxStopPostureRefused:
		return "the box got more network or less isolation than asked, so it was deleted before any file went in"
	}
	return strings.ReplaceAll(why, "_", " ")
}
