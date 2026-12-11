package secassess

import "strconv"

// box_skip.go holds how a box step says it did not read every file it was given.
// A step that reports no findings in a project it only partly read must say so
// beside its status, with the counts as data (BoxStepResult.Files, FilesGiven and
// Skipped), not only as a sentence in the step's notes: the line reads "no findings
// reported in 9 of 12 files", never a bare "no findings reported".
//
// The reasons are a closed table: a step names why a file was not read in one of
// these words and nothing else, so a count never carries text a box or a file name
// could have chosen.

// The closed reasons a step did not read a file it was given.
const (
	// BoxSkipTooLarge: the file was over the step's read limit.
	BoxSkipTooLarge = "too_large"
	// BoxSkipBinary: the file held a NUL byte near its start, so it is not text.
	BoxSkipBinary = "binary"
	// BoxSkipUnreadable: the file could not be opened as a plain file (a link, or a
	// file that changed while it was read).
	BoxSkipUnreadable = "unreadable"
	// BoxSkipPartial: the program reported an error for the file (a parse error, a
	// timeout on one file), so it was not read in full.
	BoxSkipPartial = "partially_parsed"
)

// boxSkipReasons are the closed reasons, in the order a count is listed.
var boxSkipReasons = []string{BoxSkipTooLarge, BoxSkipBinary, BoxSkipUnreadable, BoxSkipPartial}

// BoxSkipReasons returns the closed reasons a step did not read a file.
func BoxSkipReasons() []string { return append([]string(nil), boxSkipReasons...) }

// BoxCleanSkipped keeps only the closed reasons with a positive count, each count
// bounded; nil when none is left. The map comes from the daemon's own step code, but
// the assembly judges everything it is handed, so a reason outside the table is
// dropped here rather than carried to the run row.
func BoxCleanSkipped(m map[string]int) map[string]int {
	var out map[string]int
	for _, reason := range boxSkipReasons {
		n := clampInt(m[reason], 0, 1<<30)
		if n == 0 {
			continue
		}
		if out == nil {
			out = map[string]int{}
		}
		out[reason] = n
	}
	return out
}

// BoxSkippedTotal is how many files a step did not read, over the closed reasons.
func BoxSkippedTotal(m map[string]int) int {
	n := 0
	for _, reason := range boxSkipReasons {
		n += clampInt(m[reason], 0, 1<<30)
	}
	return n
}

// BoxCoverageWords is the clause that follows a status when a step read fewer files
// than it was given: " in 9 of 12 files". It is "" when the step did not say how many
// it was given, or read every one of them (the status then stands as it was).
func BoxCoverageWords(read, given int) string {
	if given <= 0 || read < 0 || read >= given {
		return ""
	}
	return " in " + strconv.Itoa(read) + " of " + strconv.Itoa(given) + " files"
}

// boxCoverageRead is the same count for a status that is not a result (unknown):
// " (9 of 12 files read)".
func boxCoverageRead(read, given int) string {
	if given <= 0 || read < 0 || read >= given {
		return ""
	}
	return " (" + strconv.Itoa(read) + " of " + strconv.Itoa(given) + " files read)"
}

// BoxStatusWordsCover is BoxStatusWordsCount for a step that also says how many files
// it read of the files it was given. A step that read every file it was given, or did
// not say, reads exactly as BoxStatusWordsCount does. Otherwise the count is beside
// the status: "no findings reported in 9 of 12 files", "3 reported in 9 of 12 files",
// "unknown: ... (9 of 12 files read)". It never words a clearance: the count says
// what was read, not what is absent.
func BoxStatusWordsCover(status BoxStatus, reason string, findings, read, given int) string {
	switch status {
	case BoxStatusFound:
		return strconv.Itoa(findings) + " reported" + BoxCoverageWords(read, given)
	case BoxStatusNoneReported:
		return "no findings reported" + BoxCoverageWords(read, given)
	case BoxStatusUnknown:
		return "unknown: " + BoxReasonWords(reason) + boxCoverageRead(read, given)
	}
	return BoxStatusWordsCount(status, reason, findings)
}

// BoxStatusWordsCopied is BoxStatusWordsCover for a step that also says how many of the
// project's files were copied into the box. The copied count is a fact apart from the
// program's own, so the two are never merged into one "N of M": a file in a language the
// rules do not cover is copied and not looked at, and a reader of "no findings reported"
// has to be able to see how few files the program read of the many that were copied.
//
//   - a step that reports a result (found, none reported) with no "N of M" says how many
//     files the program read and how many were copied: "no findings reported; the program
//     read 41 files, 120 were copied", "3 reported; the program read 0 files, 120 were
//     copied";
//   - when the program read fewer files than it was given, the "N of M" stands and only the
//     copied count is added: "no findings reported in 38 of 40 files; 120 files were copied";
//   - a step that is unknown adds only the copied count ("; 120 files were copied"), never
//     the program's read count, because a run that did not finish read an unknown number;
//   - a step that did not run, or that did not say how many files were copied (copied 0:
//     the secrets step, a run recorded before the count existed), reads exactly as
//     BoxStatusWordsCover does.
//
// It never words a clearance: the counts say what was read and copied, not what is absent.
func BoxStatusWordsCopied(status BoxStatus, reason string, findings, read, given, copied int) string {
	words := BoxStatusWordsCover(status, reason, findings, read, given)
	if copied <= 0 {
		return words
	}
	switch status {
	case BoxStatusFound, BoxStatusNoneReported:
		if BoxCoverageWords(read, given) != "" {
			return words + "; " + boxFilesWereCopied(copied)
		}
		return words + "; the program read " + boxFileCount(max(read, 0)) + ", " + boxWereCopied(copied)
	case BoxStatusUnknown:
		return words + "; " + boxFilesWereCopied(copied)
	}
	return words
}

// boxFileCount is "1 file" or "N files".
func boxFileCount(n int) string {
	if n == 1 {
		return "1 file"
	}
	return strconv.Itoa(n) + " files"
}

// boxWereCopied is "1 was copied" or "N were copied".
func boxWereCopied(n int) string {
	if n == 1 {
		return "1 was copied"
	}
	return strconv.Itoa(n) + " were copied"
}

// boxFilesWereCopied is "1 file was copied" or "N files were copied".
func boxFilesWereCopied(n int) string {
	if n == 1 {
		return "1 file was copied"
	}
	return strconv.Itoa(n) + " files were copied"
}
