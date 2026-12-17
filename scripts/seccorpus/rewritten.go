package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// rewrittenFile lists the rules rewritten after their results were
// labelled (lane S3). Their labels judged the old rule text, so measure
// writes no figure for them and drops any spot-check: the pack and the
// doc show "not measured" until the new rule's results are labelled.
const rewrittenFile = "rewritten.tsv"

// rewrittenRule is one row of rewritten.tsv.
type rewrittenRule struct {
	// Date is the day of the rewrite, YYYY-MM-DD.
	Date string
	// Before and After are the rule's results on the precision corpus
	// with the old and the new rule text (After is a count of unlabelled
	// results, never a precision figure).
	Before, After int
	// Why says in plain words what the labels showed and what changed.
	Why string
}

// readRewritten reads rewritten.tsv: rule<TAB>date<TAB>results_before<TAB>
// results_after<TAB>why, with # comments and one header line. A missing
// file means no rule is rewritten.
func readRewritten(p paths) (map[string]rewrittenRule, error) {
	path := p.file(rewrittenFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]rewrittenRule{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]rewrittenRule{}
	header := false
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !header {
			if l != "rule\tdate\tresults_before\tresults_after\twhy" {
				return nil, fmt.Errorf("%s:%d: want the header rule, date, results_before, results_after, why", path, i+1)
			}
			header = true
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 5 || f[0] == "" || strings.TrimSpace(f[4]) == "" {
			return nil, fmt.Errorf("%s:%d: want rule<TAB>date<TAB>results_before<TAB>results_after<TAB>why", path, i+1)
		}
		if _, err := time.Parse("2006-01-02", f[1]); err != nil {
			return nil, fmt.Errorf("%s:%d: date %q: want YYYY-MM-DD", path, i+1, f[1])
		}
		before, err1 := strconv.Atoi(f[2])
		after, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil || before < 0 || after < 0 {
			return nil, fmt.Errorf("%s:%d: results_before and results_after must be counts", path, i+1)
		}
		if _, dup := out[f[0]]; dup {
			return nil, fmt.Errorf("%s:%d: %s is listed twice", path, i+1, f[0])
		}
		out[f[0]] = rewrittenRule{Date: f[1], Before: before, After: after, Why: f[4]}
	}
	return out, nil
}
