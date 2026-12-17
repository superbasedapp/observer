package secfeed

import (
	"strconv"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// words.go is THE plain-English wording of a package check (lane
// sec-install-gate item 4): one sentence per reason code, what was found,
// and the one next step a person can take when the check was not complete,
// so no "not checked" is a dead end. The dry run (`observer security deps
// check`) and the Scanners form both read it. Never "safe" or "known good":
// a popular name that is not listed says exactly that.

// The next steps a check can offer (CheckNext). Closed: a surface turns each
// into a button or a link.
const (
	// NextCheckOnline: ask the online check now (online checks are on).
	NextCheckOnline = "check_online"
	// NextTurnOnOnline: online checks are off; the surface links to the
	// switch.
	NextTurnOnOnline = "turn_on_online"
	// NextPickFolder: name the install's project folder, whose package
	// manager configuration decides whether the name may be sent online.
	NextPickFolder = "pick_folder"
	// NextSetUp: no usable package index; the surface links to the
	// package checks setup.
	NextSetUp = "set_up"
	// NextPrivateNames: the name is private by the package manager
	// configuration; the surface links to where that is explained.
	NextPrivateNames = "private_names"
)

// wordsRow is one reason's sentence and next step. next receives whether
// online checks are on (the daemon serves asks).
type wordsRow struct {
	text func(c policy.InstallCheck) string
	next func(online bool) string
}

func fixed(s string) func(policy.InstallCheck) string {
	return func(policy.InstallCheck) string { return s }
}

func always(n string) func(bool) string { return func(bool) string { return n } }

// askOrSwitch is the next step of a name the online check did not answer:
// ask it now, or turn online checks on.
func askOrSwitch(online bool) string {
	if online {
		return NextCheckOnline
	}
	return NextTurnOnOnline
}

// wordsTable is the wording, by InstallCheck.Reason.
var wordsTable = map[string]wordsRow{
	ReasonListedOffline: {fixed("On the malware list: this version is reported as malicious."), always("")},
	ReasonListedOnline:  {fixed("Reported as malicious by the online check."), always("")},
	ReasonListedVersion: {fixed("Some versions of this package are on the malware list, and this install may get one. Pin a version that is not listed."), always("")},
	ReasonPopular:       {fixed("Popular name, not on the malware list."), always("")},
	ReasonNearMiss: {func(c policy.InstallCheck) string {
		return "One small edit away from the popular package " + strconv.Quote(c.NearMiss) + ": check the spelling."
	}, always("")},
	ReasonNotFound:     {fixed("The registry does not know this name."), always("")},
	ReasonTooNew:       {fixed("First published less than the minimum package age ago."), always("")},
	ReasonExists:       {fixed("On the registry, old enough, and not on the malware list."), always("")},
	ReasonOnlineFailed: {fixed("Not on the malware list. The online check did not answer in time."), askOrSwitch},
	ReasonIndexUnusable: {fixed("Not checked: no usable package index is installed, and the online check gave no answer."), func(online bool) string {
		if online {
			return NextCheckOnline
		}
		return NextSetUp
	}},
	ReasonPrivateOffline: {fixed("Not on the malware list. Your package manager configuration marks this name private, so it is never sent online."), always(NextPrivateNames)},
	ReasonNoFolder:       {fixed("Not on the malware list. Not checked online: no project folder was given, so its package manager configuration could not be read."), always(NextPickFolder)},
	ReasonNotAsked:       {fixed("Not on the malware list. Not checked online."), askOrSwitch},
	ReasonInvalidLocation: {
		fixed("Not a registry package (a path, a URL or a git source), so there is nothing to look up."),
		always(""),
	},
	ReasonNotSetUp: {fixed("Not checked: package checks are not set up yet."), always(NextSetUp)},
	ReasonTooMany:  {fixed("Not checked online: the command names more packages than one check covers. Check fewer at a time."), always("")},
	"":             {fixed("Not checked."), always("")},
}

// PopularNotAsked is the sentence and next step of a popular name whose
// version needs the online check (AskPopular) and has no answer: the
// popular verdict stands, and the reader is told the version itself was not
// checked. folder reports whether the install's project folder is known.
func PopularNotAsked(folder, online bool) (text, next string) {
	text = "Popular name, not on the malware list. This version was not checked online."
	if !folder {
		return text, NextPickFolder
	}
	return text, askOrSwitch(online)
}

// CheckSentence is the one plain sentence a surface shows for c. A reason
// with no row (a newer code an older surface does not know) reads "Not
// checked", never as clean.
func CheckSentence(c policy.InstallCheck) string {
	if r, ok := wordsTable[c.Reason]; ok {
		return r.text(c)
	}
	return "Not checked."
}

// CheckNext is the next step c offers ("" for none), given whether online
// checks are on.
func CheckNext(c policy.InstallCheck, online bool) string {
	if r, ok := wordsTable[c.Reason]; ok {
		return r.next(online)
	}
	return ""
}
