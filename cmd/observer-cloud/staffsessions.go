package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/staffauth"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// staffsessions.go is the operator's session list and end (fork review
// CLD-1): a CLI device sign-in lives as long as a browser session and sits
// in a file on a laptop, so the operator can see a member's live sessions by
// how they were minted and end them (all, or only the CLI ones) without
// revoking the passkey that approved them. Like revoke-credential these run
// on the box with the staff database login: they must work when the member
// has no passkey to hand.

func newStaffSessionsCmd() *cobra.Command {
	var staffID string
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "list a staff member's live sessions (browser and CLI sign-ins)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(staffID) == "" {
				return fmt.Errorf("--staff-id is required")
			}
			ctx := cmd.Context()
			s, err := openOperatorStaffStore(ctx)
			if err != nil {
				return err
			}
			defer s.Pool().Close()
			return runStaffSessions(ctx, s, strings.TrimSpace(staffID), time.Now(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&staffID, "staff-id", "", "the staff member")
	return cmd
}

// staffSessionLister is the store method runStaffSessions needs.
type staffSessionLister interface {
	ListStaffSessions(ctx context.Context, staffID string, now time.Time) ([]store.StaffSessionRow, error)
}

// staffSessionMethodWords names a session's method for the operator.
var staffSessionMethodWords = map[string]string{
	staffauth.MethodWebAuthn: "browser",
	staffauth.MethodDevice:   "cli",
}

// runStaffSessions prints one line per live session: how it was minted, the
// passkey tag, and its times.
func runStaffSessions(ctx context.Context, s staffSessionLister, staffID string, now time.Time, out io.Writer) error {
	rows, err := s.ListStaffSessions(ctx, staffID, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no staff member %s", staffID)
		}
		return err
	}
	for _, r := range rows {
		method := staffSessionMethodWords[r.Method]
		if method == "" {
			method = r.Method
		}
		fmt.Fprintf(out, "%-7s  passkey %s  started %s  last seen %s  ends %s\n", method, r.Credential,
			r.CreatedAt.UTC().Format(time.RFC3339), r.LastSeenAt.UTC().Format(time.RFC3339),
			earlier(r.IdleExpiresAt, r.ExpiresAt).UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(out, "observer-cloud: %d live session(s) for staff member %s\n", len(rows), staffID)
	return nil
}

// earlier returns the earlier of a and b.
func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// staffEndSessionsFlags are the end-sessions command's inputs.
type staffEndSessionsFlags struct {
	staffID string
	method  string
	reason  string
}

// staffEndMethods maps --method onto the stored session method ("" ends
// every method).
var staffEndMethods = map[string]string{
	"cli":     staffauth.MethodDevice,
	"browser": staffauth.MethodWebAuthn,
	"all":     "",
}

func newStaffEndSessionsCmd() *cobra.Command {
	f := staffEndSessionsFlags{method: "cli"}
	cmd := &cobra.Command{
		Use:   "end-sessions",
		Short: "end a staff member's live sessions (by default only their CLI sign-ins)",
		Long: "End a staff member's live sessions: --method cli (the default) ends the CLI\n" +
			"sign-ins only, browser the browser ones, all every one. The passkeys stay\n" +
			"valid, so the member can sign in again; to stop a lost or stolen passkey use\n" +
			"`observer-cloud staff revoke-credential`. Each call writes one row to the\n" +
			"staff action log.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			s, err := openOperatorStaffStore(ctx)
			if err != nil {
				return err
			}
			defer s.Pool().Close()
			return runStaffEndSessions(ctx, s, f, time.Now(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&f.staffID, "staff-id", "", "the staff member")
	cmd.Flags().StringVar(&f.method, "method", f.method, "which sessions: cli, browser or all")
	cmd.Flags().StringVar(&f.reason, "reason", "", "why (required; written to the staff action log)")
	return cmd
}

// staffSessionEnder is the store method runStaffEndSessions needs.
type staffSessionEnder interface {
	EndStaffSessions(ctx context.Context, staffID, method, reason string, now time.Time) (int, error)
}

// runStaffEndSessions validates the flags and ends the sessions.
func runStaffEndSessions(ctx context.Context, s staffSessionEnder, f staffEndSessionsFlags, now time.Time, out io.Writer) error {
	staffID := strings.TrimSpace(f.staffID)
	if staffID == "" {
		return fmt.Errorf("--staff-id is required")
	}
	word := strings.ToLower(strings.TrimSpace(f.method))
	method, ok := staffEndMethods[word]
	if !ok {
		return fmt.Errorf("--method must be cli, browser or all")
	}
	if _, err := staffauth.ValidateReason(f.reason); err != nil {
		return fmt.Errorf("--reason: %w", err)
	}
	n, err := s.EndStaffSessions(ctx, staffID, method, f.reason, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("no staff member %s", staffID)
		}
		return err
	}
	fmt.Fprintf(out, "observer-cloud: ended %d %s session(s) of staff member %s; their passkeys stay valid\n", n, word, staffID)
	return nil
}
