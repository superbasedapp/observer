package secrulepack

import (
	"regexp"
	"strings"
)

// sampleAnnotation marks a line of a rule's own samples (the fixtures under
// testdata): "ruleid: <id>" says the next line is a vulnerable sample the
// rule must report, "ok: <id>" that it is a safe look-alike the rule must
// not report.
var sampleAnnotation = regexp.MustCompile(`(?:#|//) (ruleid|ok): ([a-z0-9.\-]+)\s*$`)

// SampleMark is one annotated line of a sample file: the rule, the file's
// name and the 1-based line the annotation points at (the next line).
type SampleMark struct {
	Rule string
	File string
	Line int
}

// SampleMarks reads one sample file's annotations: the vulnerable samples
// the rule must report and the look-alikes it must not. The caller reads
// the file; this package opens none.
func SampleMarks(file string, src []byte) (samples, lookAlikes []SampleMark) {
	for i, l := range strings.Split(string(src), "\n") {
		m := sampleAnnotation.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		k := SampleMark{Rule: m[2], File: file, Line: i + 2}
		if m[1] == "ruleid" {
			samples = append(samples, k)
		} else {
			lookAlikes = append(lookAlikes, k)
		}
	}
	return samples, lookAlikes
}
