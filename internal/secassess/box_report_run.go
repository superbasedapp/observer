package secassess

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// box_report_run.go writes the parts of a box assessment's report that belong to the
// boxes beyond the scan box: what a step that ran the project's code printed (evidence
// from code that could have lied, never a result), the model-generated review (kept
// apart from every scanner finding), the other boxes' read-back and the extra hosts a
// run's boxes were allowed to reach.

// BoxObservedLimits are the sentences about code that ran.
var BoxObservedLimits = []string{
	"Tests and an app scan run the project's own code in a box. That code can print what it likes, so what it printed is evidence of what it printed and nothing more.",
}

// boxWriteObserved writes the steps that ran the project's code, as evidence.
func boxWriteObserved(b *strings.Builder, d BoxDoc, redact func(string) string) {
	observed := false
	for _, r := range d.Steps {
		if r.Status != BoxStatusObserved {
			continue
		}
		if !observed {
			b.WriteString("\n## Observed in the box (evidence from code that could have lied)\n\n")
			for _, l := range BoxObservedLimits {
				b.WriteString(l + "\n\n")
			}
			observed = true
		}
		fmt.Fprintf(b, "### %s\n\n", boxCell(boxStepTitle(r.Step)))
		if r.HasExit {
			fmt.Fprintf(b, "Exit status %d after %d s.\n\n", r.Exit, r.Seconds)
		}
		if len(r.Findings) > 0 {
			for _, f := range r.Findings {
				fmt.Fprintf(b, "- `%s` (%s) %s\n", boxFence(f.RuleID), boxCell(f.Level), boxCell(redact(f.Message)))
			}
			b.WriteString("\n")
		}
		if len(r.Evidence) > 0 {
			b.WriteString("```text\n")
			for _, l := range r.Evidence {
				b.WriteString(boxFence(redact(l)) + "\n")
			}
			b.WriteString("```\n\n")
		}
	}
}

// boxReviewOf returns the model review of a document: the review step's result, when
// the step carries one.
func boxReviewOf(d BoxDoc) *BoxReviewResult {
	for _, r := range d.Steps {
		if r.Step == BoxReview && r.Review != nil {
			return r.Review
		}
	}
	return nil
}

// boxDocRan reports whether the document holds a step in the place that did run.
func boxDocRan(d BoxDoc, where BoxWhere) bool {
	for _, r := range d.Steps {
		if row, ok := BoxStepByID(string(r.Step)); ok && row.Where == where && r.Status != BoxStatusNotRun {
			return true
		}
	}
	return false
}

// boxWriteReview writes the model-generated review, apart from everything above it:
// its own heading says a model wrote it, its comments are not findings, and what it
// cost is said as it is.
func boxWriteReview(b *strings.Builder, d BoxDoc, redact func(string) string) {
	var step *BoxStepResult
	for i := range d.Steps {
		if d.Steps[i].Step == BoxReview {
			step = &d.Steps[i]
		}
	}
	if step == nil {
		return
	}
	b.WriteString("\n## Model-generated review (not a scanner result)\n\n")
	r := step.Review
	if r == nil {
		b.WriteString("The review did not run: " + boxCell(BoxStatusWords(*step)) + ".\n")
		return
	}
	prov := boxCell(orWordBox(r.Provider, "a provider"))
	fmt.Fprintf(b, "A model wrote this section: `%s` through %s (%s). It is the model's opinion of the files it was shown, kept apart from the scanners' findings above, and it is not part of findings.sarif.\n\n", boxFence(r.Model), prov, boxCell(r.Host))
	if step.Status != BoxStatusReviewed {
		b.WriteString("The review gave no answer to keep: " + boxCell(BoxStatusWords(*step)) + ".\n\n")
		// Why the host refused, in its own words (made on this machine from the body the
		// box wrote to a file; the key and the placeholder are replaced).
		if w := BoxReviewHostWords(r.HTTP, r.HostMessage); w != "" {
			b.WriteString(boxCell(redact(w)) + " (an excerpt, cut to " + strconv.Itoa(BoxHostMessageMax) + " characters, with anything key-shaped replaced.)\n\n")
		}
	} else {
		if r.Summary != "" {
			b.WriteString("**Summary (written by the model):** " + boxCell(redact(r.Summary)) + "\n\n")
		}
		if len(r.Comments) == 0 {
			b.WriteString("The model made no comment that cites a place in the files it was shown.\n\n")
		}
		cs := append([]BoxReviewComment(nil), r.Comments...)
		sort.SliceStable(cs, func(i, j int) bool { return boxSeverityRank(cs[i].Severity) < boxSeverityRank(cs[j].Severity) })
		for _, c := range cs {
			fmt.Fprintf(b, "- `%s:%d` (%s, the model's rating) %s\n", boxFencePath(c.Path), c.Line, boxCell(c.Severity), boxCell(redact(c.Text)))
		}
		if len(cs) > 0 {
			b.WriteString("\n")
		}
		n := 0
		for _, c := range r.Dropped {
			n += c
		}
		if n > 0 {
			fmt.Fprintf(b, "%d model comments were dropped because they cited a file or line the model was not shown, or were too many.\n\n", n)
		}
		if r.Truncated {
			b.WriteString("The model's reply was cut at the length limit.\n\n")
		}
	}
	fmt.Fprintf(b, "Files the model saw: %d (%s of text, checked for secrets before sending).", len(r.Seen), boxBytes(r.Bytes))
	if r.Redacted > 0 {
		fmt.Fprintf(b, " %d of them had a secret-shaped value replaced first.", r.Redacted)
	}
	if len(r.Skipped) > 0 {
		var parts []string
		for k, v := range r.Skipped {
			parts = append(parts, fmt.Sprintf("%d %s", v, boxReviewSkipWords(k)))
		}
		sort.Strings(parts)
		b.WriteString(" Left out: " + boxCell(strings.Join(parts, "; ")) + ".")
	}
	b.WriteString("\n\n")
	for i, s := range r.Seen {
		if i == 40 {
			fmt.Fprintf(b, "- and %d more\n", len(r.Seen)-40)
			break
		}
		fmt.Fprintf(b, "- `%s`\n", boxFencePath(s.Path))
	}
	if len(r.Seen) > 0 {
		b.WriteString("\n")
	}
	b.WriteString("Cost: " + boxCell(BoxReviewCostWords(prov, r.Cost, d.ShowUSD)) + "\n")
}

// boxPostureSentence is the one line that says how a box was read back and whether
// the run accepted it. The scan box's line is the one the report has always had.
func boxPostureSentence(p BoxPostureRecord) string {
	label, sent, none := "The box", "were files copied", "no file was copied into it."
	switch p.Box {
	case "", "scan":
	case "review":
		label, sent, none = "The review box", "was the request put", "nothing was put into it."
	default:
		label, sent, none = "The "+boxCell(p.Box)+" box", "were files put", "no file was put into it."
	}
	line := "- " + label + " was read back as network " + orWordBox(boxCell(p.Network), "not stated") + " and isolation " + orWordBox(boxCell(BoxIsolationWords(p.Isolation)), "not stated")
	if len(p.Hosts) > 0 {
		line += " (hosts: " + boxCell(strings.Join(p.Hosts, ", ")) + ")"
	}
	if p.Accepted {
		return line + ", which is what the run asked for, and only then " + sent + " into it."
	}
	return line + ". It was refused (" + boxCell(orWordBox(p.Reason, BoxReasonWords(p.Code))) + ") and " + none
}

// BoxReportHostsLine is the report's line on the extra hosts: which ones the boxes
// were allowed to reach and why, or that they were switched off.
func BoxReportHostsLine(hosts []BoxExtraHost, off bool) string {
	switch {
	case len(hosts) > 0:
		return "- Extra hosts beyond the strict list that this run allowed: " + boxCell(boxHostsWhy(hosts)) + ". You can switch them off for a run, or in Settings (Code security)."
	case off:
		return "- Extra hosts were switched off for this run: every box reached only its strict list."
	}
	return "- No extra hosts: every box reached only its strict list."
}

// boxReviewReasonWords is the sentence of a closed reason of the review step.
func boxReviewReasonWords(code string) (string, bool) {
	switch code {
	case "key_absent":
		return "the review box has no key variable, so its profile does not link the model's secret", true
	case "key_not_placeholder":
		return "the review box held a real key, not the sandbox's placeholder, so nothing was sent", true
	case "model_unreachable":
		return "the model's host could not be reached from the review box", true
	case "model_key_refused":
		return "the model's host refused the key", true
	case "model_rate_limited":
		return "the model's host asked for fewer requests", true
	case "model_bad_request":
		return "the model's host did not accept the request (check the model id)", true
	case "model_unavailable":
		return "the model's host had an error", true
	case "model_unreadable":
		return "the model's answer could not be read", true
	case "model_refused":
		return "the model declined to answer", true
	case "review_no_model":
		return "the review had no model it could use", true
	case "model_empty_answer":
		return "the model answered with nothing to keep", true
	case "model_reasoning_limit":
		return "the reply limit ran out while the model was reasoning, so it wrote no answer", true
	case "model_reply_limit":
		return "the reply limit ran out before the model wrote an answer", true
	case "review_no_files":
		return "no file qualified for the review", true
	case BoxRefusalReviewProfile:
		return "the review profile is missing on the sandbox", true
	}
	return "", false
}
