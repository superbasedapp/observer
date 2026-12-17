//go:build !sbo_omit_security && !sbo_omit_security_secret_check

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secliveness"
	"github.com/marmutapp/superbased-observer/internal/secliveness/checkconsent"
	"github.com/marmutapp/superbased-observer/internal/seclivenessnet"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_secret_check.go is `observer security secret check|accept`
// (component security.secret-check, security gap closure plan lane S9):
// "does this leaked secret still work". A person starts every check, from
// here or a finding's drawer (security_secret_check_dashboard.go); an agent
// cannot (guard R-165 denies the verbs and the route). The value is read
// again from the file at that moment, sent once to the key's own issuer
// (internal/seclivenessnet, the issuer table's host only) and forgotten:
// only the verdict, why and when are stored (sec_secret_checks). Nothing
// here prints, logs or stores the value.

// secretCheckMaxFile bounds the file read to find the value again.
const secretCheckMaxFile = 16 << 20

// The refusals a check returns before anything is read or sent.
var (
	errSecretCheckNotSelected = fmt.Errorf("%s is not selected: add it under [components] in your config (observer components status)", secliveness.ComponentID)
	errSecretCheckNotAccepted = errors.New("the secret check is not accepted yet for this key's issuer")
	errSecretCheckBadIssuer   = errors.New("no such issuer: name one of github, aws, slack or stripe")
	errSecretCheckUnknown     = errors.New("no such finding")
	errSecretCheckNotOpen     = errors.New("only an open secret finding can be checked")
	errSecretCheckNoProject   = errors.New("the finding's project folder is not known on this machine (no AI tool has worked in it yet), so its file cannot be read: run `observer security secret check <finding id>` from that folder or with --project <folder>")
)

// secretCheckOrgOff is the refusal on a managed machine whose organization
// has not allowed the check.
type secretCheckOrgOff struct{ org string }

// secretCheckAcceptNeeded is the refusal of a check whose issuer the person
// has not accepted yet; it names the issuer so the CLI and the drawer can
// show that issuer's accept text. It matches errSecretCheckNotAccepted.
type secretCheckAcceptNeeded struct{ issuer secliveness.Issuer }

func (e secretCheckAcceptNeeded) Error() string {
	return fmt.Sprintf("the secret check is not accepted yet for %s: run `observer security secret accept %s` first", e.issuer.Name, e.issuer.ID)
}

func (e secretCheckAcceptNeeded) Is(target error) bool { return target == errSecretCheckNotAccepted }

func (e secretCheckOrgOff) Error() string {
	return fmt.Sprintf("the secret check is off on this machine until %s allows it: ask %s to allow the secret check on its dashboard's Node components page", e.org, e.org)
}

// secretCheckEnv is what a check opens: the security directory the accept
// record and the finding key live in.
type secretCheckEnv struct {
	dir string
}

// secretCheckGate answers whether the check may run under snap: selected,
// and on a managed machine allowed by the organization's own policy.
func secretCheckGate(snap componentstate.Snapshot) error {
	if !securitySelected(snap, secliveness.ComponentID) {
		return errSecretCheckNotSelected
	}
	if snap.Governed.OrgManaged && !snap.OrgAllows(secliveness.ComponentID) {
		return secretCheckOrgOff{org: snap.Governed.OrgLabel()}
	}
	return nil
}

func openSecretCheckEnvAt(configPath string) (secretCheckEnv, error) {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return secretCheckEnv{}, err
	}
	if err := secretCheckGate(componentSnapshotForConfig(cfg)); err != nil {
		return secretCheckEnv{}, err
	}
	resolved, err := config.ResolveGlobalPath(configPath)
	if err != nil {
		return secretCheckEnv{}, err
	}
	dir := secposture.LayoutFor(resolved).Dir
	if dir == "" {
		return secretCheckEnv{}, errors.New("no security directory for the secret check")
	}
	return secretCheckEnv{dir: dir}, nil
}

// keyPath is the node's posture key beside the security directory (the key
// the accept record is signed with).
func (e secretCheckEnv) keyPath() string {
	return filepath.Join(filepath.Dir(e.dir), guardposture.KeyFilename)
}

// consent is issuer's accept record (each issuer has its own).
func (e secretCheckEnv) consent(issuer string) checkconsent.Consent {
	key, err := guardposture.ReadKey(e.keyPath())
	if err != nil {
		return checkconsent.Consent{}
	}
	return checkconsent.Read(e.dir, issuer, key)
}

// accept records issuer's accept given on surface.
func (e secretCheckEnv) accept(issuer, surface string, now time.Time) error {
	if _, ok := secliveness.ByID(issuer); !ok {
		return errSecretCheckBadIssuer
	}
	if e.consent(issuer).Accepted() {
		return nil
	}
	key, err := guardposture.LoadOrCreateKeyBeforePosture(e.keyPath())
	if err != nil {
		return err
	}
	_, err = checkconsent.Record(e.dir, issuer, surface, secretCheckAccount(), now, key)
	return err
}

// identify is the node's secret identity under its finding key, the one the
// finding was stored with; nil when there is no key (then no secret finding
// can exist on this machine). It only reads the key.
func (e secretCheckEnv) identify() func(typ, value string) string {
	key, err := secposture.ReadKey(filepath.Join(e.dir, securityFindingKeyName))
	if err != nil || len(key) == 0 {
		return nil
	}
	return func(typ, value string) string {
		id, err := secfinding.SecretIdentity(key, typ, value)
		if err != nil {
			return ""
		}
		return id.Value
	}
}

// secretSender sends one request (seclivenessnet.Send; a test passes its own).
type secretSender func(ctx context.Context, iss secliveness.Issuer, r secliveness.Request) secliveness.Answer

// secretCheckResult is one check as the CLI and the drawer show it. It holds
// no value.
type secretCheckResult struct {
	FindingID  string `json:"finding_id"`
	Issuer     string `json:"issuer,omitempty"`
	IssuerName string `json:"issuer_name,omitempty"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	Sent       bool   `json:"sent"`
	Words      string `json:"words"`
	RevokeURL  string `json:"revoke_url,omitempty"`
	File       string `json:"file,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// check runs one check of an open secret finding: it finds the value again
// in the finding's file (then its other sightings), sends the issuer row's
// one request, judges the answer and records the verdict. The finding's
// issuer must be accepted first (secretCheckAcceptNeeded names it). A check
// that sent nothing (the value is gone, half an AWS pair is missing, the key
// is of a kind no row checks) answers "could not tell" and is not recorded.
//
// project is a folder the person named (the CLI's --project, or its working
// folder); it is used only when its root hash is the finding's.
func (e secretCheckEnv) check(ctx context.Context, st *store.Store, findingID, project, surface string, send secretSender, now time.Time) (secretCheckResult, error) {
	got, err := st.ListSecFindings(ctx, store.SecFindingFilter{ID: findingID, Limit: 1})
	if err != nil {
		return secretCheckResult{}, err
	}
	if findingID == "" || len(got) == 0 {
		return secretCheckResult{}, errSecretCheckUnknown
	}
	f := got[0]
	t := secliveness.Target{RootHash: f.Project.RootHash, Rule: f.Rule.ID, LocalKey: f.LocalKey}
	if f.Category != policy.FindingSecret || f.Status != policy.FindingStatusOpen || t.Type() == "" {
		return secretCheckResult{}, errSecretCheckNotOpen
	}
	res := secretCheckResult{FindingID: f.ID, Verdict: string(secliveness.VerdictUnknown), CheckedAt: now.UTC().Format(time.RFC3339)}
	answer := func(iss secliveness.Issuer, why secliveness.Reason) secretCheckResult {
		res.Reason, res.Sent, res.Words = string(why), why.Sent(), secliveness.Words(why, iss)
		return res
	}
	// A typed finding names its issuer before anything is read; a generic
	// assignment (SLACK_BOT_TOKEN=xoxb-...) only once its value is read
	// again. Either way that issuer's accept comes before anything is sent.
	iss, typed := secliveness.ForType(t.Type())
	if !typed && !secliveness.Generic(t.Type()) {
		return answer(secliveness.Issuer{}, secliveness.ReasonNotCheckable), nil
	}
	if typed && !e.consent(iss.ID).Accepted() {
		return secretCheckResult{}, secretCheckAcceptNeeded{issuer: iss}
	}
	root, err := secretCheckRoot(ctx, st, f.Project.RootHash, project)
	if err != nil {
		return secretCheckResult{}, err
	}
	paths := []string{f.Location.RelPath}
	if more, err := st.SecFindingSightings(ctx, f.ID); err == nil {
		paths = append(paths, more...)
	}
	found, path, why := secretCheckFind(root, paths, t, e.identify())
	if why == "" && typed && found.Issuer.ID != iss.ID {
		found, why = secliveness.Found{}, secliveness.ReasonNotCheckable
	}
	if why != "" {
		return answer(secliveness.Issuer{}, why), nil
	}
	if !e.consent(found.Issuer.ID).Accepted() {
		return secretCheckResult{}, secretCheckAcceptNeeded{issuer: found.Issuer}
	}
	res.File = path
	res.Issuer, res.IssuerName, res.RevokeURL = found.Issuer.ID, found.Issuer.Name, found.Issuer.RevokeURL
	ans := send(ctx, found.Issuer, found.Issuer.Build(found.Cred, now))
	found.Cred = secliveness.Credential{}
	verdict, why := secliveness.Judge(found.Issuer, ans)
	res.Verdict = string(verdict)
	res = answer(found.Issuer, why)
	if err := st.RecordSecSecretCheck(ctx, store.SecSecretCheck{
		FindingID: f.ID, RootHash: f.Project.RootHash, Issuer: found.Issuer.ID, Verdict: res.Verdict,
		Reason: res.Reason, Surface: surface, CheckedAt: now,
	}); err != nil {
		return res, err
	}
	return res, nil
}

// secretCheckRoot is the project root path of a findings root hash: the
// folder the person named when it is that project, else a project an AI
// tool worked in.
func secretCheckRoot(ctx context.Context, st *store.Store, rootHash, project string) (string, error) {
	if project != "" && secposture.ProjectRootHash(project) == rootHash {
		return project, nil
	}
	refs, err := st.SecProjectRefs(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range refs {
		if r.Root != "" && secposture.ProjectRootHash(r.Root) == rootHash {
			return r.Root, nil
		}
	}
	return "", errSecretCheckNoProject
}

// secretCheckReasonRank orders the "nothing sent" reasons of several files:
// the most telling one is shown.
var secretCheckReasonRank = map[secliveness.Reason]int{
	secliveness.ReasonGone:           0,
	secliveness.ReasonFileUnreadable: 1,
	secliveness.ReasonPairMissing:    2,
	secliveness.ReasonNotCheckable:   3,
}

// secretCheckFind reads each path under root (never outside it: os.Root
// refuses an escape, a symbolic link out included) and looks for the value;
// the first file that has it wins.
func secretCheckFind(root string, paths []string, t secliveness.Target, identify func(typ, value string) string) (secliveness.Found, string, secliveness.Reason) {
	why := secliveness.ReasonGone
	r, err := os.OpenRoot(root)
	if err != nil {
		return secliveness.Found{}, "", secliveness.ReasonFileUnreadable
	}
	defer func() { _ = r.Close() }()
	seen := map[string]bool{}
	for _, p := range paths {
		p = filepath.ToSlash(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		text, ok := secretCheckRead(r, p)
		if !ok {
			if secretCheckReasonRank[secliveness.ReasonFileUnreadable] > secretCheckReasonRank[why] {
				why = secliveness.ReasonFileUnreadable
			}
			continue
		}
		found, w := secliveness.Find(text, p, t, identify)
		if w == "" {
			return found, p, ""
		}
		if secretCheckReasonRank[w] > secretCheckReasonRank[why] {
			why = w
		}
	}
	return secliveness.Found{}, "", why
}

func secretCheckRead(r *os.Root, rel string) (string, bool) {
	f, err := r.Open(filepath.FromSlash(rel))
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > secretCheckMaxFile {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, secretCheckMaxFile+1))
	if err != nil || len(b) > secretCheckMaxFile {
		return "", false
	}
	return string(b), true
}

func securitySecretSubcommands() []*cobra.Command { return []*cobra.Command{newSecuritySecretCmd()} }

func newSecuritySecretCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "secret",
		Short: "Check whether a leaked secret still works, with one request to its own issuer (component security.secret-check)",
		Long: "Asks the key's own issuer (GitHub, AWS, Slack or Stripe) whether a secret finding's key still works:\n" +
			"one harmless request, only when you start it. The value is read again from the file, used once and\n" +
			"forgotten. Off until chosen, with a one-time accept (`accept`); an agent cannot run it (guard R-165).",
	}
	var asJSON, yes bool
	var projectDir string
	check := &cobra.Command{
		Use:   "check <finding id>",
		Short: "Ask the key's issuer whether an open secret finding's key still works",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			e, err := openSecretCheckEnvAt(configPath)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			_, database, cleanup, err := loadConfigAndDB(cmd.Context(), configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			st := store.New(database)
			// The named folder, or the working one, when it is a git project;
			// used only if it is the finding's own project.
			project, _ := securityProjectRoot(projectDir)
			res, err := e.check(cmd.Context(), st, args[0], project, "cli", seclivenessnet.Send, time.Now())
			var need secretCheckAcceptNeeded
			if errors.As(err, &need) && term.IsTerminal(int(os.Stdin.Fd())) {
				if aerr := runSecretCheckAccept(w, cmd.InOrStdin(), e, need.issuer, false, true, time.Now()); aerr != nil {
					return aerr
				}
				if !e.consent(need.issuer.ID).Accepted() {
					return errors.New("nothing was checked: the secret check is not accepted for " + need.issuer.Name)
				}
				res, err = e.check(cmd.Context(), st, args[0], project, "cli", seclivenessnet.Send, time.Now())
			}
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			printSecretCheck(w, res)
			return nil
		},
	}
	check.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	check.Flags().StringVar(&projectDir, "project", "", "the finding's project folder, when no AI tool has worked in it (default: the working folder)")
	accept := &cobra.Command{
		Use:   "accept <github|aws|slack|stripe>",
		Short: "Accept, once per issuer, what a secret check sends to that issuer",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			configPath, _ := cmd.Flags().GetString("config")
			iss, ok := secliveness.ByID(strings.ToLower(strings.TrimSpace(args[0])))
			if !ok {
				return errSecretCheckBadIssuer
			}
			e, err := openSecretCheckEnvAt(configPath)
			if err != nil {
				return err
			}
			return runSecretCheckAccept(cmd.OutOrStdout(), cmd.InOrStdin(), e, iss, yes, term.IsTerminal(int(os.Stdin.Fd())), time.Now())
		},
	}
	accept.Flags().BoolVar(&yes, "yes", false, "record the accept without asking (you read the text above)")
	c.AddCommand(check, accept)
	return c
}

// runSecretCheckAccept shows iss's accept text and records iss's accept on a
// yes: asked on a terminal, recorded with --yes, never otherwise.
func runSecretCheckAccept(w io.Writer, in io.Reader, e secretCheckEnv, iss secliveness.Issuer, yes, isTerminal bool, now time.Time) error {
	fmt.Fprintln(w, secliveness.AcceptText(iss))
	if c := e.consent(iss.ID); c.Accepted() {
		fmt.Fprintf(w, "\nAlready accepted %s (%s).\n", c.AcceptedAt.Local().Format(time.RFC3339), c.Surface)
		return nil
	}
	if !yes && isTerminal {
		fmt.Fprintf(w, "\nLet a secret check send this request to %s when you start one? [y/N] ", iss.Name)
		yes = secretCheckReadYes(in)
	}
	if !yes {
		fmt.Fprintln(w, "\nNothing recorded. Re-run with --yes, or answer y on a terminal.")
		return nil
	}
	if err := e.accept(iss.ID, "cli", now); err != nil {
		return err
	}
	fmt.Fprintf(w, "\nRecorded for %s. `observer security secret check <finding id>` now asks %s when you start it.\n", iss.Name, iss.Name)
	return nil
}

// secretVerdictWords are the short verdict labels.
var secretVerdictWords = map[string]string{"works": "still works", "refused": "refused", "unknown": "could not tell"}

func printSecretCheck(w io.Writer, r secretCheckResult) {
	who := r.IssuerName
	if who == "" {
		who = "No issuer asked"
	}
	fmt.Fprintf(w, "Finding %s: %s: %s (%s)\n", r.FindingID, who, secretVerdictWords[r.Verdict], r.CheckedAt)
	if r.File != "" {
		fmt.Fprintf(w, "Read from: %s\n", r.File)
	}
	fmt.Fprintln(w, r.Words)
	if r.Verdict == string(secliveness.VerdictWorks) && r.RevokeURL != "" {
		fmt.Fprintf(w, "Revoke it here: %s\n", r.RevokeURL)
	}
}

// secretCheckReadYes reads one answer line: y or yes.
func secretCheckReadYes(r io.Reader) bool {
	b := make([]byte, 64)
	n, _ := r.Read(b)
	line, _, _ := strings.Cut(string(b[:n]), "\n")
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// secretCheckAccount is the local account the accepting process runs as.
func secretCheckAccount() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, k := range []string{"USER", "USERNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}
