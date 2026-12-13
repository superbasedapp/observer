//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/gitview"
	"github.com/marmutapp/superbased-observer/internal/llmwire"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secdetect"
)

// security_assess_box_review.go is the model review step of the box assessment: a
// model reads a bounded selection of the project's files and writes a review, in its
// own box.
//
// The shape of it, and why:
//
//   - This machine reads the files (it already holds them; nothing but the review
//     box's one request file goes anywhere), withholds a file the secrets detectors
//     flag, replaces secret-shaped values in the rest, builds the one request (the
//     pure core's prompt, llmwire's encoder) and only then makes the box.
//   - The review box is made from a profile that links ONE secret, the provider's
//     model key, bound to the provider's host. The box's environment holds a
//     placeholder; the row's egress gateway swaps in the real key for requests to
//     that host only. The box runs one fixed script (secassess.BoxReviewScript) that
//     checks it holds the placeholder, posts the request and writes the answer to a
//     file. No project code runs in it, and the scan, run and fetch boxes carry no
//     secret.
//   - The answer is read back by this machine, decoded by llmwire and parsed as data;
//     the trust path (secassess.BoxAssemble) cleans it and drops comments that cite
//     what the model was not shown. The key is never read by this process: it neither
//     holds it nor needs it.
//
// The selected files go to the model's provider, which is what the person ticked
// (the gate's B16) and what the consent says; nothing in this file widens it.
//
// Ported from the fork's security_assess_box_review.go. What changed: the box is made
// through the one maker (makeBox) asking for the model's host only and read back
// before the request goes in; the placeholder prefix is the row's own (the plan's
// setup facts carry it), not a name in this file; the files are read through
// boxReadRegular (the upload's own no-link reader) on every platform.

const (
	// boxReviewWall bounds the review box's one call (the script's own curl limit is
	// shorter).
	boxReviewWall = 6 * time.Minute
	// boxReviewOutBytes bounds what the script may print.
	boxReviewOutBytes = 4096
	// boxReviewResponseMax is the most of the answer this machine reads.
	boxReviewResponseMax = 1 << 20
	// boxReviewAttempts is how many times the request is sent: a second time only when
	// the host's own error says the request's shape was wrong (llmwire.CorrectedProfile).
	boxReviewAttempts = 2
	// boxReviewKeepComments bounds the comments kept in a checkpoint before the trust
	// path caps them.
	boxReviewKeepComments = 60
	// boxReviewHeadFiles is how many of the best-named files have their text read for
	// the ranking, boxReviewHeadBytes how much of each, and boxReviewRecentCommits how
	// many of the last commits say which files changed lately.
	boxReviewHeadFiles     = 1500
	boxReviewHeadBytes     = 8 << 10
	boxReviewRecentCommits = 150
)

// boxReviewPrep is the request this machine built before any box was made.
type boxReviewPrep struct {
	choice   secassess.BoxReviewChoice
	req      llmwire.Request
	shape    llmwire.Shape
	seen     []dashapi.BoxReviewSeen
	skipped  map[string]int
	bytes    int64
	redacted int
}

// noteFindings remembers where earlier steps reported something: the review reads
// those files first, and never sends a file the secrets step flagged.
func (r *assessBoxRun) noteFindings(step string, raw dashapi.BoxStepRaw) {
	if !raw.Ran {
		return
	}
	for _, f := range raw.Findings {
		if f.Path == "" {
			continue
		}
		if r.flagged == nil {
			r.flagged, r.withheld = map[string]bool{}, map[string]bool{}
		}
		r.flagged[f.Path] = true
		if step == string(secassess.BoxSecrets) {
			r.withheld[f.Path] = true
		}
	}
}

// reviewBox makes the review box and puts the working folder in it, once. It asks for
// the model's host and nothing else, from the provider's review profile.
func (r *assessBoxRun) reviewBox(ctx context.Context, choice secassess.BoxReviewChoice) *boxLeg {
	l := r.leg(boxKindReview)
	if l.sess != nil || l.code != "" {
		return l
	}
	if !r.ensureOpen(ctx, l) {
		return l
	}
	var hosts []string
	if slices.ContainsFunc(r.in.ReviewHosts, func(h string) bool { return strings.EqualFold(h, choice.Provider.Host) }) {
		hosts = []string{choice.Provider.Host}
	}
	ask := secassess.BoxPostureAsk{Net: secassess.BoxNetLimited, AllowHosts: hosts, MinIsoRank: r.in.MinIsoRank}
	spec := makeSpec{
		Kind: boxKindReview, Minutes: r.lifeFor(secassess.BoxReviewMinutes), Isolation: isoAsk(r.row.Several, r.in.MinIsoRank),
		Profile: secassess.BoxReviewProfileName(choice.Provider.ID), AllowHosts: hosts,
	}
	if !r.makeBox(ctx, l, spec, ask) {
		return l
	}
	if err := l.sess.mkdirs(l.ctx, path.Join(l.sess.L.Root, "review")); err != nil {
		r.failBox(l, secassess.BoxStopBoxFailed, "")
		l.sess = nil
	}
	return l
}

// runReview is the review step.
func (r *assessBoxRun) runReview(ctx context.Context) dashapi.BoxStepRaw {
	const step = "review"
	choice, bad := secassess.BoxParseReviewModel(r.in.ReviewModel)
	if bad != "" || choice.Provider.Free || choice.Provider.Secret == "" {
		return boxNotRun(step, "review_no_model")
	}
	if r.planCode != "" {
		return boxNotRun(step, r.planCode)
	}
	if l := r.legs[boxKindReview]; l != nil && l.code != "" {
		return notReady(step, l)
	}
	prep, perr := r.prepareReview(ctx, choice)
	switch {
	case ctx.Err() != nil:
		return boxNotRun(step, "cancelled")
	case perr != nil:
		return boxNotRun(step, "review_no_files")
	}
	l := r.reviewBox(ctx, choice)
	if l.sess == nil {
		return notReady(step, l)
	}
	sess, bctx := l.sess, l.ctx
	if bctx.Err() != nil {
		return boxNotRun(step, "timeout")
	}
	raw := dashapi.BoxStepRaw{Step: step, Ran: true, Engine: choice.Provider.Title}
	rv := &dashapi.BoxReview{
		Provider: choice.Provider.ID, Host: choice.Provider.Host, Model: choice.Model, Seen: prep.seen, Skipped: prep.skipped,
		Bytes: prep.bytes, Redacted: prep.redacted, Paid: !choice.Free(), Free: choice.Free(), Placeholder: r.in.PlaceholderPrefix,
	}
	raw.Review = rv
	dir := path.Join(sess.L.Root, "review")
	script, ok := secassess.BoxReviewScript(choice.Provider.Host, boxReviewRoute(choice.Provider), choice.Provider.Secret, r.in.PlaceholderPrefix)
	if !ok {
		return boxNotRun(step, "review_no_model")
	}
	shape := prep.shape
	for attempt := 0; attempt < boxReviewAttempts; attempt++ {
		body, err := llmwire.EncodeRequest(prep.req)
		if err != nil {
			return boxNotRun(step, "review_no_model")
		}
		if err := sess.uploadBytes(bctx, dir, map[string][]byte{"request.json": body}); err != nil {
			return r.reviewFailed(ctx, raw, "box_failed")
		}
		cctx, cancel := context.WithTimeout(bctx, boxReviewWall)
		out, code, err := sess.Ex.Output(cctx, []string{"/bin/sh", "-c", script, "sh", dir}, boxReviewOutBytes)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return boxNotRun(step, "cancelled")
			}
			return r.reviewFailed(ctx, raw, "model_unreachable")
		}
		ans := secassess.BoxReviewReadScript(string(out), code)
		rv.HTTP, rv.KeyIsPlaceholder = ans.HTTP, ans.Key == "ok"
		reason := secassess.BoxReviewReason(ans)
		body2, rerr := sess.readFile(path.Join(dir, "response.json"), boxReviewResponseMax)
		if reason == "model_bad_request" && attempt+1 < boxReviewAttempts && rerr == nil {
			if profile, again := llmwire.CorrectedProfile(ans.HTTP, string(body2), shape.Profile); again {
				shape = llmwire.ResolveShape(profile, "", choice.Model)
				prep.req = shape.Apply(prep.req)
				prep.req.MaxTokens = shape.RaiseReplyCap(prep.req.MaxTokens)
				continue
			}
		}
		if reason != "" {
			raw.EngineReason = reason
			// Say why the host refused, in its own words: the excerpt is made here from
			// the body the box wrote to a file (the box never prints it), with the
			// placeholder and anything key-shaped replaced (secassess.BoxReviewHostMessage).
			if rerr == nil && ans.HTTP >= 400 {
				rv.HostMessage = secassess.BoxReviewHostMessage(body2, r.in.PlaceholderPrefix)
			}
			return raw
		}
		if rerr != nil {
			raw.EngineReason = "model_unreadable"
			return raw
		}
		r.readReply(rv, body2, &raw)
		return raw
	}
	raw.EngineReason = "model_bad_request"
	return raw
}

// reviewFailed ends the step with the box's own reason, keeping what the step knows
// (the files it would have sent), so the report can say what did not happen.
func (r *assessBoxRun) reviewFailed(ctx context.Context, raw dashapi.BoxStepRaw, reason string) dashapi.BoxStepRaw {
	if ctx.Err() != nil {
		return boxNotRun("review", "cancelled")
	}
	raw.EngineReason = reason
	return raw
}

// readReply decodes the model's reply and keeps it, bounded, as data.
func (r *assessBoxRun) readReply(rv *dashapi.BoxReview, body []byte, raw *dashapi.BoxStepRaw) {
	resp, err := llmwire.DecodeResponse(body)
	if err != nil {
		raw.EngineReason = "model_unreadable"
		return
	}
	rv.Served = secassess.BoxReviewCut(resp.Model, 80)
	rv.Truncated = resp.Truncated()
	rv.PromptTokens, rv.CompletionTokens, rv.ReasoningTokens = resp.Usage.PromptTokens, resp.Usage.CompletionTokens, resp.Usage.ReasoningTokens
	if resp.Refused() {
		raw.EngineReason = "model_refused"
		return
	}
	ans := secassess.BoxReviewParse(resp.Content)
	rv.Summary, rv.Unstructured = secassess.BoxReviewCut(ans.Summary, 3000), ans.Unstructured
	for _, c := range ans.Comments {
		if len(rv.Comments) >= boxReviewKeepComments {
			break
		}
		rv.Comments = append(rv.Comments, dashapi.BoxReviewComment{
			Path: secassess.BoxReviewCut(c.Path, 300), Line: c.Line, Severity: secassess.BoxReviewCut(c.Severity, 12), Text: secassess.BoxReviewCut(c.Text, 1000),
		})
	}
}

// prepareReview selects, reads, checks and redacts the files and builds the request.
// It makes no box.
func (r *assessBoxRun) prepareReview(ctx context.Context, choice secassess.BoxReviewChoice) (boxReviewPrep, error) {
	prep := boxReviewPrep{choice: choice}
	cands := r.reviewCandidates(ctx)
	sel := secassess.BoxReviewSelect(cands, r.flagged, r.withheld, secassess.BoxReviewMaxFiles, secassess.BoxReviewMaxBytes, secassess.BoxReviewMaxFileBytes)
	prep.skipped = sel.Skipped
	if prep.skipped == nil {
		prep.skipped = map[string]int{}
	}
	sc := secdetect.Scanner{}
	redact := scrub.NewWithExtra(r.cfg.Observer.Secrets.ExtraPatterns).String
	var files []secassess.BoxReviewFile
	var total int64
	for _, pick := range sel.Picked {
		if ctx.Err() != nil {
			return prep, ctx.Err()
		}
		text, trunc, ok := readReviewFile(r.root, pick.Path, secassess.BoxReviewMaxFileBytes)
		if !ok {
			prep.skipped[secassess.SkipNotCode]++
			continue
		}
		// A file the detectors flag is not sent at all.
		res := sc.Scan(text, pick.Path, secdetect.Limits{MaxBytes: secassess.BoxReviewMaxFileBytes + 1, Deadline: boxSecretsFileDeadline})
		blocked := res.Status == secdetect.StatusIncomplete
		for _, h := range res.Hits {
			blocked = blocked || h.Blocking()
		}
		if blocked {
			prep.skipped[secassess.SkipWithheld]++
			continue
		}
		if red := redact(text); red != text {
			text = red
			prep.redacted++
		}
		// The file's name is shown in the prompt too, and spelled out it can be much longer
		// than the raw one: it counts against the same budget as the text.
		cost, fits := secassess.BoxReviewCharge(total, len(text), pick.Path)
		if !fits {
			prep.skipped[secassess.SkipOverBudget]++
			continue
		}
		total += cost
		files = append(files, secassess.BoxReviewFile{Path: pick.Path, Text: text, Truncated: trunc})
		prep.seen = append(prep.seen, dashapi.BoxReviewSeen{Path: pick.Path, Lines: secassess.BoxReviewLines(text)})
	}
	if len(files) == 0 {
		return prep, errors.New("no file qualified for the review")
	}
	prep.bytes = total
	flagged := map[string]bool{}
	for _, f := range files {
		flagged[f.Path] = r.flagged[f.Path]
	}
	source := "folder"
	if r.in.RepoURL != "" {
		source = "repository"
	}
	system, user := secassess.BoxReviewPrompt(secassess.BoxReviewPromptIn{
		Source: source, Commit: r.in.Commit, Files: files, Flagged: flagged, Nonce: r.in.Nonce, Skipped: prep.skipped,
	})
	temp := 0.2
	prep.shape = llmwire.ResolveShape(llmwire.ProfileAuto, "", choice.Model)
	prep.req = prep.shape.Apply(llmwire.Request{
		Model: choice.Model, System: system, Messages: []llmwire.Message{{Role: llmwire.RoleUser, Content: user}},
		MaxTokens: prep.shape.RaiseReplyCap(secassess.BoxReviewMaxReplyTokens), Temperature: &temp,
		ChatTemplateKwargs: reviewTemplateKwargs(choice.Provider),
	})
	return prep, nil
}

// reviewTemplateKwargs is the chat-template switch a provider's review request
// carries: thinking off for a provider whose models think by default (its table row
// says so), and nothing for every other provider, whose host may reject a field it
// does not know. Which provider decides it, never the model's name.
func reviewTemplateKwargs(p secassess.BoxReviewProvider) map[string]any {
	if p.ThinkingOff {
		return llmwire.ThinkingOffKwargs()
	}
	return nil
}

// reviewCandidates lists the project's files with what the selection ranks them by
// beyond their names and sizes: whether the repository's history says each one changed
// lately, and the kinds of risky handling (shell, SQL, requests, parsing,
// authentication, network) the head of its text shows. Only the best-named files of a
// large project have their text read.
func (r *assessBoxRun) reviewCandidates(ctx context.Context) []secassess.BoxReviewCand {
	cands := make([]secassess.BoxReviewCand, 0, len(r.m.Files))
	recent := boxRecentFiles(ctx, r.root, boxReviewRecentCommits)
	for _, f := range r.m.Files {
		cands = append(cands, secassess.BoxReviewCand{Path: f.Path, Size: f.Size, Recent: recent[f.Path]})
	}
	for _, i := range secassess.BoxReviewShortlist(cands, boxReviewHeadFiles) {
		if ctx.Err() != nil {
			break
		}
		cands[i].Signals = secassess.BoxReviewSignals(readReviewHead(r.root, cands[i].Path, boxReviewHeadBytes))
	}
	return cands
}

// boxRecentFiles are the files (relative to root) that the last commits (at most
// commits of them) touched; empty when root is not a working tree of a repository or
// the history cannot be read (a fetched tree has none). It is a read of history through
// the hardened read-only envelope and writes nothing.
func boxRecentFiles(ctx context.Context, root string, commits int) map[string]bool {
	out, _, err := gitview.RunReadOnlyEnv(ctx, root, 1<<20, 15*time.Second, extrun.GitHardeningEnv(""),
		"log", "-n", strconv.Itoa(commits), "--no-merges", "--no-renames", "--relative", "--name-only", "--pretty=format:", "--", ".")
	if err != nil {
		return nil
	}
	recent := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			recent[l] = true
		}
	}
	return recent
}

// readReviewHead reads the first max bytes of one regular file (no link followed); ""
// for a file that cannot be read or is binary. It cuts at max with no regard for a
// character: its text only feeds signals (which files to look at), and is never sent.
func readReviewHead(root, rel string, max int64) string {
	data, err := boxReadRegular(root, rel, max)
	if err != nil {
		return ""
	}
	if int64(len(data)) > max {
		data = data[:max]
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return ""
	}
	return string(data)
}

// readReviewFile reads one regular file (no link followed), at most max bytes of it. ok
// is false for a file that is binary or is not valid text. trunc says it was cut: at a
// line end when it can be, always at a character boundary.
func readReviewFile(root, rel string, max int64) (text string, trunc, ok bool) {
	data, err := boxReadRegular(root, rel, max)
	if err != nil || len(data) == 0 {
		return "", false, false
	}
	if strings.IndexByte(string(data[:min(len(data), 4096)]), 0) >= 0 {
		return "", false, false
	}
	if int64(len(data)) > max {
		trunc = true
		data = data[:max]
		if i := strings.LastIndexByte(string(data), '\n'); i > len(data)/2 {
			data = data[:i]
		}
	}
	s := string(data)
	if trunc {
		s = trimPartialRune(s)
	}
	if !isValidReviewText(s) {
		return "", false, false
	}
	return s, trunc, true
}

// trimPartialRune takes a character cut in two off the end of s: a cut made at a byte
// count can land inside one, so up to utf8.UTFMax-1 bytes. A string that ends on a whole
// character is returned as it is. Stray invalid bytes at the end are taken off the same
// way, up to that many (the text is then valid); more than that, or invalid bytes
// anywhere but the end, leave the string invalid and the caller refuses it.
func trimPartialRune(s string) string {
	for i := 0; i < utf8.UTFMax-1 && len(s) > 0; i++ {
		if r, size := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || size != 1 {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

// isValidReviewText: valid UTF-8 (a file in another encoding is not reviewed).
func isValidReviewText(s string) bool { return strings.ToValidUTF8(s, "") == s }

// boxReviewRoute is the chat route on the provider's host: the provider table's API
// prefix joined by llmwire, which owns the chat path (the table names no chat route of
// its own).
func boxReviewRoute(p secassess.BoxReviewProvider) string {
	origin := "https://" + p.Host
	return strings.TrimPrefix(llmwire.Endpoint(origin+p.Base), origin)
}
