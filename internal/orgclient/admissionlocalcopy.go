package orgclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/policyfam"
	"github.com/marmutapp/superbased-observer/internal/policyfam/admission"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// admissionlocalcopy.go is the sign-out's admission_local_copy step (apps
// seam build contract 2.8, decisions D5/D6, ledger APPSEAM-4): before the
// organization's admission.input layer is cleared, the last accepted org
// body becomes the machine's local [observability.admission] policy, minus
// what a signed-out machine cannot run (the judged criteria need the org's
// judge). The local copy is written through the caller-injected copier (the
// cmd/observer config-writer seam); orgclient never writes config.toml.

// AdmissionLocalCopy is what the sign-out copies: the org's policy body with
// the judged criteria and secret_remote_judge removed, at the org body's
// mode.
type AdmissionLocalCopy struct {
	// Org is the organization's name; Version the copied policy version.
	Org     string
	Version int64
	// Managed is true when the machine's enrolment is managed (the leave
	// dialog then says the organization is alerted).
	Managed bool
	// Body is the policy to write locally.
	Body admission.BodyV1
	// JudgedRemoved names the judged criteria left out (name, else id).
	JudgedRemoved []string
	// NotCopied names other body settings a local policy cannot hold or
	// that need the org's judge (secret_remote_judge, order, chain).
	NotCopied []string
}

// AdmissionLocalCopier writes cp as the machine's local admission policy.
type AdmissionLocalCopier func(ctx context.Context, cp AdmissionLocalCopy) error

// SetAdmissionLocalCopier injects the config-writer seam the sign-out's
// admission_local_copy step writes through. Unset, the step reports that
// nothing was written (best effort, the leave continues).
func (c *Client) SetAdmissionLocalCopier(fn AdmissionLocalCopier) { c.admissionLocalCopier = fn }

// LocalCopyOfOrgAdmission is the pure stripping rule: every judged criterion
// (CriterionType.Judged) and secret_remote_judge are dropped, the mode is
// the org body's, and the evaluation order and chaining (which a local
// policy cannot hold) are named as not copied.
func LocalCopyOfOrgAdmission(org string, version int64, body admission.BodyV1) AdmissionLocalCopy {
	out := AdmissionLocalCopy{Org: org, Version: version, Body: body}
	out.Body.Criteria = nil
	for _, cr := range body.Criteria {
		if admission.CriterionType(cr.Type).Judged() {
			label := strings.TrimSpace(cr.Name)
			if label == "" {
				label = cr.ID
			}
			out.JudgedRemoved = append(out.JudgedRemoved, label)
			continue
		}
		out.Body.Criteria = append(out.Body.Criteria, cr)
	}
	if out.Body.SecretRemoteJudge != "" {
		out.NotCopied = append(out.NotCopied, "secret_remote_judge")
		out.Body.SecretRemoteJudge = ""
	}
	if len(out.Body.Order) > 0 {
		out.NotCopied = append(out.NotCopied, "order")
		out.Body.Order = nil
	}
	if out.Body.Chain {
		out.NotCopied = append(out.NotCopied, "chain")
		out.Body.Chain = false
	}
	return out
}

// errNoOrgAdmissionHeld marks a machine that holds no org admission body:
// the step is skipped, not failed.
var errNoOrgAdmissionHeld = errors.New("no organization admission policy is held on this machine")

// heldOrgAdmission reads the last accepted admission.input envelope of the
// enrolment generation from the policy-resource cache and decodes its body.
// A withdrawal, a missing cache or an unset cache directory is
// errNoOrgAdmissionHeld.
func (c *Client) heldOrgAdmission(orgKey string, generation int64) (orgcontract.SignedPolicyResource, admission.BodyV1, error) {
	if c.policyResourceCacheDir == "" || orgKey == "" {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, errNoOrgAdmissionHeld
	}
	path := filepath.Join(c.policyResourceCacheDir, orgKey, strconv.FormatInt(generation, 10), policyfam.FamilyAdmissionInput+".json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, errNoOrgAdmissionHeld
	}
	if err != nil {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, fmt.Errorf("read held admission policy: %w", err)
	}
	var res orgcontract.SignedPolicyResource
	if err := json.Unmarshal(raw, &res); err != nil {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, fmt.Errorf("decode held admission policy: %w", err)
	}
	if orgcontract.IsPolicyResourceTombstone(res) || strings.TrimSpace(res.Body) == "" {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, errNoOrgAdmissionHeld
	}
	body, err := admission.DecodeBody([]byte(res.Body), 4<<20)
	if err != nil {
		return orgcontract.SignedPolicyResource{}, admission.BodyV1{}, fmt.Errorf("decode held admission body: %w", err)
	}
	return res, body, nil
}

// AdmissionLocalCopyPreview is what the sign-out would copy now (the leave
// dialog's warning): nil when the machine is not enrolled or holds no org
// admission policy. It does no network call and writes nothing.
func (c *Client) AdmissionLocalCopyPreview(ctx context.Context) (*AdmissionLocalCopy, error) {
	enr, err := c.store.LoadEnrolment(ctx)
	if err != nil || enr == nil {
		return nil, err
	}
	orgKey := OrgKey(enr.OrgServerURL, enr.OrgID)
	gen, ok, err := c.store.LoadEnrolmentGeneration(ctx, orgKey)
	if err != nil || !ok {
		return nil, err
	}
	res, body, err := c.heldOrgAdmission(orgKey, gen.Generation)
	if errors.Is(err, errNoOrgAdmissionHeld) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	managed, _ := NodeManagedFor(ctx, c.store, enr) //nolint:errcheck // a read error reads as individual for the warning text
	cp := LocalCopyOfOrgAdmission(enr.OrgName, res.Version, body)
	cp.Managed = managed
	return &cp, nil
}

// runAdmissionLocalCopy is the step body: copy, or skip when nothing is held.
// The detail names the version copied and the judged criteria removed.
func (c *Client) runAdmissionLocalCopy(ctx context.Context, r *unenrolRun) (detail string, skipped bool, err error) {
	if r.enr == nil {
		return "", true, nil
	}
	res, body, err := c.heldOrgAdmission(r.orgKey, r.generation)
	if errors.Is(err, errNoOrgAdmissionHeld) {
		return "skipped: " + err.Error(), true, nil
	}
	if err != nil {
		return "", false, err
	}
	if c.admissionLocalCopier == nil {
		return "", false, errors.New("this process cannot write the local policy; the organization's policy was not copied")
	}
	cp := LocalCopyOfOrgAdmission(r.enr.OrgName, res.Version, body)
	cp.Managed = r.managed
	if err := c.admissionLocalCopier(ctx, cp); err != nil {
		return "", false, err
	}
	return AdmissionLocalCopyDetail(cp), false, nil
}

// AdmissionLocalCopyDetail is the one-line result of a copy: the version
// copied and what it left out.
func AdmissionLocalCopyDetail(cp AdmissionLocalCopy) string {
	org := cp.Org
	if org == "" {
		org = "the organization"
	}
	msg := fmt.Sprintf("local admission policy is now a copy of %s's policy version %d", org, cp.Version)
	if len(cp.JudgedRemoved) > 0 {
		msg += "; judged rules removed (they need the org's judge): " + strings.Join(cp.JudgedRemoved, ", ")
	}
	if len(cp.NotCopied) > 0 {
		msg += "; not copied: " + strings.Join(cp.NotCopied, ", ")
	}
	return msg
}

// copiedAtNow is the copy's timestamp (a seam for tests).
var copiedAtNow = func() time.Time { return time.Now().UTC() }

// CopiedAt is the RFC 3339 time the copier should record.
func CopiedAt() string { return copiedAtNow().Format(time.RFC3339) }

// enrolmentGenerationFor reads the generation an unenrol walk captures
// before the fence (the cache directory is keyed by it).
func enrolmentGenerationFor(ctx context.Context, st *store.Store, orgKey string) int64 {
	g, ok, err := st.LoadEnrolmentGeneration(ctx, orgKey)
	if err != nil || !ok {
		return 0
	}
	return g.Generation
}
