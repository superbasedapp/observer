package secassess

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// box_unscanned.go is the files of a fetched repository that the fetch unpack did
// not write. The unpack never writes a file whose name holds a backslash or a
// control character, is too long or is not a plain path inside the folder (the name
// would read as another name, or climb out). Such a file never reaches any step, so
// it is never skipped silently: the daemon counts every one, keeps the first
// BoxUnscannedKeep by name, at most BoxUnscannedBytes of them, and the run says its
// assessment is incomplete (the report, each step that found or reported nothing, and
// the run row). The names are kept and shown spelled out (BoxEscapePath), never raw.
// The list is bounded by size as well as by count because a hostile repository can make
// 500 names that spell out to a megabyte: a list the run record cannot hold must never
// be the reason the record holds no mark at all.

// BoxUnscannedKeep is how many of the files are kept by name. The count is always
// the whole number; a list cut at this bound says so.
const BoxUnscannedKeep = 500

// BoxUnscannedBytes is how many bytes of the kept names (as the run record stores them)
// one run keeps. A list cut at this bound says so, and the count stays whole.
const BoxUnscannedBytes = 64 << 10

// boxUnscannedNameMax is how many characters of a name are kept (a longer name is cut
// and ends in "...").
const boxUnscannedNameMax = 256

// The closed reasons a file is not unpacked (BoxUnscannedFile.Why).
const (
	BoxUnscannedControl   = "control_char"
	BoxUnscannedBackslash = "backslash"
	BoxUnscannedTooLong   = "name_too_long"
	BoxUnscannedUnsafe    = "unsafe_path"
)

// BoxUnscannedFile is one file that was not unpacked: its name as it is shown
// (spelled out) and the closed reason.
type BoxUnscannedFile struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// BoxUnscanned is every file of a repository that was not unpacked: Total is the
// whole number, Files the ones kept by name (at most BoxUnscannedKeep, in name order).
type BoxUnscanned struct {
	Total int                `json:"total"`
	Files []BoxUnscannedFile `json:"files,omitempty"`
}

// Any says a file was not unpacked, so the assessment is incomplete. A nil value is
// a run with none.
func (u *BoxUnscanned) Any() bool { return u != nil && u.Total > 0 }

// BoxUnscannedName is a file name as the run keeps it: cut at 256 characters (with
// "..." after the cut) and spelled out, so no raw control, direction or format
// character is ever stored or shown.
func BoxUnscannedName(raw string) string {
	cut := false
	n := 0
	for i := range raw {
		if n == boxUnscannedNameMax {
			raw, cut = raw[:i], true
			break
		}
		n++
	}
	shown, _ := BoxEscapePath(raw)
	if cut {
		shown += "..."
	}
	return shown
}

// NewBoxUnscanned makes the value a run keeps from a count and the names the
// daemon kept: each name spelled out (again: that changes nothing for one already
// spelled out), in name order, at most BoxUnscannedKeep of them and at most
// BoxUnscannedBytes of them as the record stores them, and a total never below the
// names the caller handed in.
func NewBoxUnscanned(total int, files []BoxUnscannedFile) BoxUnscanned {
	out := BoxUnscanned{Total: max(total, len(files))}
	for _, f := range files {
		shown, _ := BoxEscapePath(f.Name)
		out.Files = append(out.Files, BoxUnscannedFile{Name: shown, Why: f.Why})
	}
	sort.SliceStable(out.Files, func(i, j int) bool {
		if out.Files[i].Name != out.Files[j].Name {
			return out.Files[i].Name < out.Files[j].Name
		}
		return out.Files[i].Why < out.Files[j].Why
	})
	if n := boxUnscannedFit(out.Files); n < len(out.Files) {
		out.Files = out.Files[:n]
	}
	if len(out.Files) == 0 {
		out.Files = nil
	}
	return out
}

// boxUnscannedFit is how many of the names, from the first, stay within BoxUnscannedKeep
// names and BoxUnscannedBytes bytes as the run record stores them (JSON, where a
// spelled-out "<" costs six bytes).
func boxUnscannedFit(files []BoxUnscannedFile) int {
	size := 0
	for i, f := range files {
		b, err := json.Marshal(f)
		size += len(b) + 1
		if err != nil || i >= BoxUnscannedKeep || size > BoxUnscannedBytes {
			return i
		}
	}
	return len(files)
}

// BoxUnscannedWhy is the sentence of a closed reason; a code it does not know reads
// as the general one.
func BoxUnscannedWhy(code string) string {
	switch code {
	case BoxUnscannedControl:
		return "its name holds a control character or DEL"
	case BoxUnscannedBackslash:
		return "its name holds a backslash"
	case BoxUnscannedTooLong:
		return "its name is too long to unpack"
	case BoxUnscannedUnsafe:
		return "its name is not a plain path inside the repository"
	}
	return "its name could not be unpacked"
}

// BoxUnscannedWords is the sentence a run row and the report open with when files
// were not unpacked ("" when none were).
func BoxUnscannedWords(u BoxUnscanned) string {
	if u.Total <= 0 {
		return ""
	}
	subject, verb, pron := fmt.Sprintf("%d files of the repository", u.Total), "were", "them"
	if u.Total == 1 {
		subject, verb, pron = "1 file of the repository", "was", "it"
	}
	return fmt.Sprintf("The assessment is incomplete: %s %s not scanned. Observer does not unpack a file with such a name, so it was never copied into a box and no step read %s; a result of no findings says nothing about %s.", subject, verb, pron, pron)
}

// BoxUnscannedListNote says that the list holds fewer names than the count ("" when it
// holds them all).
func BoxUnscannedListNote(u BoxUnscanned) string {
	if u.Total <= len(u.Files) {
		return ""
	}
	if len(u.Files) == 0 {
		return "No names are listed; the count is all this run keeps of them."
	}
	return fmt.Sprintf("Only the first %d are listed by name; the other %d are counted and not named.", len(u.Files), u.Total-len(u.Files))
}

// BoxUnscannedSARIFText is the message of the warning findings.sarif carries when files
// were not unpacked: the sentence the report opens with, then the names kept (spelled
// out, at most BoxUnscannedKeep, each with its reason) and the note that the list holds
// fewer names than the count ("" for a run with none). It is bounded here, whatever the
// caller hands in.
func BoxUnscannedSARIFText(u BoxUnscanned) string {
	u = NewBoxUnscanned(u.Total, u.Files)
	words := BoxUnscannedWords(u)
	if words == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(words)
	if len(u.Files) > 0 {
		b.WriteString("\n\nFiles not scanned:")
		for _, f := range u.Files {
			// NewBoxUnscanned spelled the name out above: it is shown as it is kept.
			fmt.Fprintf(&b, "\n- %s: %s.", f.Name, BoxUnscannedWhy(f.Why))
		}
	}
	if note := BoxUnscannedListNote(u); note != "" {
		b.WriteString("\n\n" + note)
	}
	return b.String()
}

// boxSarifIncomplete is the invocation every run of findings.sarif carries when files
// were not unpacked: it did not succeed, and one warning says how many were not scanned
// and why. It is nil for a run with none, so such a file is what it always was.
func boxSarifIncomplete(u *BoxUnscanned) []boxSarifInvocation {
	if !u.Any() {
		return nil
	}
	return []boxSarifInvocation{{
		ExecutionSuccessful: false,
		Notifications:       []boxSarifNotification{{Level: "warning", Message: boxSarifText{Text: BoxUnscannedSARIFText(*u)}}},
	}}
}

// BoxUnscannedStepNote is the note a step that found or reported nothing carries
// when files were not unpacked: its result does not cover them.
func BoxUnscannedStepNote(total int) string {
	if total == 1 {
		return "1 file of the repository was not scanned, so this result does not cover it (see the list in this report)"
	}
	return fmt.Sprintf("%d files of the repository were not scanned, so this result does not cover them (see the list in this report)", total)
}

// BoxNoteUnscanned adds the note to every step whose status reads as an answer about
// the files (found, none reported, or reviewed by the model): a step that did not run,
// is unknown or only observed already says it is not a result. Nothing changes for a run
// with none.
func BoxNoteUnscanned(steps []BoxStepResult, u *BoxUnscanned) {
	if !u.Any() {
		return
	}
	note := BoxUnscannedStepNote(u.Total)
	for i := range steps {
		if st := steps[i].Status; st == BoxStatusFound || st == BoxStatusNoneReported || st == BoxStatusReviewed {
			steps[i].Notes = append(steps[i].Notes, note)
		}
	}
}

// boxWriteUnscanned writes the list of the files that were not unpacked, under their
// spelled-out names, each with its reason. It writes nothing for a run with none.
func boxWriteUnscanned(b *strings.Builder, d BoxDoc) {
	if !d.Unscanned.Any() {
		return
	}
	u := *d.Unscanned
	b.WriteString("## Files not scanned\n\n")
	b.WriteString(BoxUnscannedWords(u) + " Review them yourself, or rename them in a copy of the repository and run the assessment again.\n\n")
	for _, f := range u.Files {
		// The name is printed spelled out and never passed through boxFence or CleanText,
		// which would show another name; the spelled-out form has no backtick.
		fmt.Fprintf(b, "- `%s`: %s.\n", boxFencePath(f.Name), BoxUnscannedWhy(f.Why))
	}
	if note := BoxUnscannedListNote(u); note != "" {
		b.WriteString("\n" + note + "\n")
	}
	b.WriteString("\n")
}
