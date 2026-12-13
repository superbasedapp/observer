package store_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/tenantctx"
	"github.com/marmutapp/superbased-observer/internal/tenantctx/attacktest"
)

// Row-level security on the link and view-token reads (cloud fork-track step
// F006, made to run under F005's install-scoped row-level security at the
// v1.49.2 merge): what a view-token context and a link-group context open on
// the real tables, with no filter of the store's own in the query.

// TestTelemetryViewAndLinkContextIsolation: a view-token context shows the
// telemetry tables exactly the installs telemetry_view_scope returns for its
// token (one install, or the minting install's group) and writes nothing; a
// link-group context shows that group's members and their telemetry, may
// remove a member and change the group's row, and can add no member nor
// write any install's telemetry; neither opens another group or install.
func TestTelemetryViewAndLinkContextIsolation(t *testing.T) {
	s := newTelemetryStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var ids []string
	for i := range 3 {
		pub, _, _ := ed25519.GenerateKey(nil)
		ex := telemetryExchange(t, s, pub, now)
		batch := fmt.Sprintf("0b5c3d1e-1111-4222-8333-44445555%04d", 7200+i)
		if _, err := s.IngestTelemetry(ctx, ex.InstallID, goldenEnvelope(t, ex.InstallID, batch, 1), now); err != nil {
			t.Fatalf("ingest %s: %v", ex.InstallID, err)
		}
		ids = append(ids, ex.InstallID)
	}
	a, b, c := ids[0], ids[1], ids[2]
	// A and B are linked; C is in a group of its own.
	code, err := s.IssueLinkCode(ctx, a, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.JoinLinkGroup(ctx, b, code, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueLinkCode(ctx, c, now); err != nil {
		t.Fatal(err)
	}
	mint := func(install, scope string) string {
		tok, _, err := s.MintViewToken(ctx, install, scope, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		return store.HashViewToken(tok)
	}
	viewA, groupA, viewC := mint(a, store.ViewScopeInstall), mint(a, store.ViewScopeGroup), mint(c, store.ViewScopeInstall)
	revoked := mint(b, store.ViewScopeInstall)
	if _, err := s.RevokeViewTokens(ctx, b, revoked[:store.ViewTokenIDLen], now); err != nil {
		t.Fatal(err)
	}

	sorted := func(v ...string) []string { slices.Sort(v); return v }
	owners := func(tx pgx.Tx, table, col string) []string {
		t.Helper()
		var got string
		if err := tx.QueryRow(ctx, fmt.Sprintf(
			`SELECT coalesce(string_agg(DISTINCT %s::text, ',' ORDER BY %s::text), '') FROM %s`, col, col, table)).Scan(&got); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		if got == "" {
			return nil
		}
		return strings.Split(got, ",")
	}
	refused := func(tx pgx.Tx, what, sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT x`); err != nil {
			t.Fatal(err)
		}
		ct, err := tx.Exec(ctx, sql, args...)
		if err == nil && ct.RowsAffected() != 0 {
			t.Errorf("%s: changed %d rows, want a refusal", what, ct.RowsAffected())
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT x`); err != nil {
			t.Fatal(err)
		}
	}
	groupOf := func(install string) string {
		var gid string
		if err := s.WithTelemetryInstall(ctx, install, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT group_id::text FROM telemetry_link_members WHERE install_id = $1`, install).Scan(&gid)
		}); err != nil {
			t.Fatal(err)
		}
		return gid
	}
	gAB, gC := groupOf(a), groupOf(c)

	// View-token contexts: reads only, of exactly the token's scope.
	for _, tc := range []struct {
		name, hash string
		want       []string
	}{
		{"install token", viewA, []string{a}},
		{"group token", groupA, sorted(a, b)},
		{"another install's token", viewC, []string{c}},
		{"revoked token", revoked, nil},
		{"unknown token", strings.Repeat("ab", 32), nil},
	} {
		if err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := s.SetTelemetryViewContext(ctx, tx, tc.hash); err != nil {
				return err
			}
			for _, table := range []string{"telemetry_installs", "telemetry_batches", "telemetry_events"} {
				if got := owners(tx, table, "install_id"); !slices.Equal(got, tc.want) {
					t.Errorf("%s: %s shows %v, want %v", tc.name, table, got, tc.want)
				}
			}
			for _, table := range []string{"telemetry_tokens", "telemetry_pop_replay", "telemetry_quarantine", "telemetry_view_tokens", "telemetry_link_members"} {
				if got := owners(tx, table, "install_id"); len(got) != 0 {
					t.Errorf("%s: %s shows %v, want nothing", tc.name, table, got)
				}
			}
			if got := owners(tx, "telemetry_link_groups", "group_id"); len(got) != 0 {
				t.Errorf("%s: telemetry_link_groups shows %v, want nothing", tc.name, got)
			}
			refused(tx, tc.name+": update an install", `UPDATE telemetry_installs SET tier = 'off'`)
			refused(tx, tc.name+": delete events", `DELETE FROM telemetry_events`)
			refused(tx, tc.name+": insert a quarantine row", `INSERT INTO telemetry_quarantine (install_id, reason, body_bytes) VALUES ($1, 'x', 1)`, a)
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}

	// A membership is written only under the install's own context AND the
	// link context of the group it names (review S6): the install context
	// alone adds nothing, and neither does another group's context.
	if err := s.WithTelemetryInstall(ctx, c, func(ctx context.Context, tx pgx.Tx) error {
		refused(tx, "C moves itself into A and B's group with its install context alone",
			`UPDATE telemetry_link_members SET group_id = $1::uuid WHERE install_id = $2`, gAB, c)
		if err := s.SetTelemetryLinkContext(ctx, tx, gC); err != nil {
			return err
		}
		refused(tx, "C moves itself into A and B's group under its own group's context",
			`UPDATE telemetry_link_members SET group_id = $1::uuid WHERE install_id = $2`, gAB, c)
		if _, err := tx.Exec(ctx, `SAVEPOINT y`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO telemetry_link_members (install_id, group_id) VALUES ($1, $2::uuid)`, a, gC); err == nil {
			t.Error("C's contexts added A to C's group")
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT y`); err != nil {
			return err
		}
		if err := s.SetTelemetryLinkContext(ctx, tx, gAB); err != nil {
			return err
		}
		ct, err := tx.Exec(ctx, `UPDATE telemetry_link_members SET group_id = $1::uuid WHERE install_id = $2`, gAB, c)
		if err != nil || ct.RowsAffected() != 1 {
			t.Errorf("C's move under its install context and A and B's group context = %v, %v; want 1 row", ct.RowsAffected(), err)
		}
		return errRollback
	}); !errors.Is(err, errRollback) {
		t.Fatal(err)
	}

	// Link-group contexts: the group's row, its members and their telemetry.
	for _, tc := range []struct {
		name, gid string
		want      []string
	}{
		{"A and B's group", gAB, sorted(a, b)},
		{"C's group", gC, []string{c}},
		{"no such group", "7d1e0c2a-1111-4222-8333-444455556666", nil},
	} {
		if err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := s.SetTelemetryLinkContext(ctx, tx, tc.gid); err != nil {
				return err
			}
			for _, table := range []string{"telemetry_installs", "telemetry_batches", "telemetry_events", "telemetry_link_members"} {
				if got := owners(tx, table, "install_id"); !slices.Equal(got, tc.want) {
					t.Errorf("%s: %s shows %v, want %v", tc.name, table, got, tc.want)
				}
			}
			wantGroups := []string{tc.gid}
			if tc.want == nil {
				wantGroups = nil
			}
			if got := owners(tx, "telemetry_link_groups", "group_id"); !slices.Equal(got, wantGroups) {
				t.Errorf("%s: telemetry_link_groups shows %v, want %v", tc.name, got, wantGroups)
			}
			for _, table := range []string{"telemetry_tokens", "telemetry_pop_replay", "telemetry_quarantine", "telemetry_view_tokens"} {
				if got := owners(tx, table, "install_id"); len(got) != 0 {
					t.Errorf("%s: %s shows %v, want nothing", tc.name, table, got)
				}
			}
			// No member can be added by the group's context alone (a member
			// joins only under its own install context).
			refused(tx, tc.name+": add C as a member", `UPDATE telemetry_link_members SET group_id = $1::uuid WHERE install_id = $2`, tc.gid, c)
			refused(tx, tc.name+": move a member out", `UPDATE telemetry_link_members SET joined_at = now()`)
			refused(tx, tc.name+": update an install", `UPDATE telemetry_installs SET tier = 'off'`)
			refused(tx, tc.name+": delete events", `DELETE FROM telemetry_events`)
			refused(tx, tc.name+": delete another group", `DELETE FROM telemetry_link_groups WHERE group_id <> $1::uuid`, tc.gid)
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	// A link context may remove one of its own members, and only those.
	if err := s.WithSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.SetTelemetryLinkContext(ctx, tx, gAB); err != nil {
			return err
		}
		refused(tx, "remove C from A and B's group", `DELETE FROM telemetry_link_members WHERE install_id = $1`, c)
		ct, err := tx.Exec(ctx, `DELETE FROM telemetry_link_members WHERE install_id = $1`, b)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			t.Errorf("removing B under its group's context removed %d rows, want 1", ct.RowsAffected())
		}
		return errRollback
	}); !errors.Is(err, errRollback) {
		t.Fatal(err)
	}
	// Both contexts at once never widen the install context's writes: an
	// install context plus another group's link context still writes only
	// the install's own rows.
	if err := s.WithTelemetryInstall(ctx, c, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.SetTelemetryLinkContext(ctx, tx, gAB); err != nil {
			return err
		}
		refused(tx, "C writes A's quarantine", `INSERT INTO telemetry_quarantine (install_id, reason, body_bytes) VALUES ($1, 'x', 1)`, a)
		refused(tx, "C changes A's install", `UPDATE telemetry_installs SET tier = 'off' WHERE install_id = $1`, a)
		refused(tx, "C deletes A's events", `DELETE FROM telemetry_events WHERE install_id = $1`, a)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// errRollback rolls a test transaction back on purpose.
var errRollback = errors.New("rollback")

// TestTelemetryViewAndLinkContextAttackKits run the shared attack-test kit
// against sbci_current_telemetry_view() and sbci_current_telemetry_link() as
// a runtime login in sbci_app, the install kit's cases for each kind: forged,
// expired and wrong-kind tokens (an install, account or the other telemetry
// kind's), reuse across transactions, a raw set_config of a bare subject,
// RESET and DISCARD ALL, and a missing context all see and write nothing.
func TestTelemetryViewAndLinkContextAttackKits(t *testing.T) {
	t.Parallel()
	for _, k := range []struct {
		kind  tenantctx.Kind
		check string
		a, b  string
	}{
		{
			tenantctx.KindTelemetryView, "sbci_current_telemetry_view()",
			strings.Repeat("0123456789abcdef", 4), strings.Repeat("fedcba9876543210", 4),
		},
		{
			tenantctx.KindTelemetryLink, "sbci_current_telemetry_link()::text",
			"7d1e0c2a-1111-4222-8333-444455556666", "7d1e0c2a-aaaa-4bbb-8ccc-ddddeeeeffff",
		},
	} {
		t.Run(k.kind.String(), func(t *testing.T) {
			f := newKitFixture(t)
			ctx := t.Context()
			for _, stmt := range []string{
				`CREATE TABLE telemetryctx_probe (
					subject text NOT NULL DEFAULT ` + k.check + `,
					body    text NOT NULL DEFAULT '')`,
				`ALTER TABLE telemetryctx_probe ENABLE ROW LEVEL SECURITY`,
				`ALTER TABLE telemetryctx_probe FORCE ROW LEVEL SECURITY`,
				`CREATE POLICY telemetryctx_probe_subject ON telemetryctx_probe
					USING (subject = ` + k.check + `) WITH CHECK (subject = ` + k.check + `)`,
				`GRANT SELECT, INSERT, UPDATE, DELETE ON telemetryctx_probe TO sbci_app`,
				`INSERT INTO telemetryctx_probe (subject, body) VALUES ('` + k.a + `', 'a'), ('` + k.b + `', 'b')`,
			} {
				if _, err := f.admin.Exec(ctx, stmt); err != nil {
					t.Fatalf("fixture: %v\n%s", err, stmt)
				}
			}
			attacktest.Run(t, attacktest.Harness{
				Kind:  k.kind,
				Key:   kitKey(),
				A:     k.a,
				B:     k.b,
				Begin: []string{"BEGIN", "SET LOCAL ROLE sbci_app"},
				Open: func(ctx context.Context) (attacktest.Session, error) {
					conn, err := pgx.ConnectConfig(ctx, f.login)
					if err != nil {
						return nil, err
					}
					return &subjectKitSession{conn: conn, check: k.check}, nil
				},
			})
		})
	}
}

// subjectKitSession is one runtime-login connection over a probe keyed by a
// telemetry context's subject.
type subjectKitSession struct {
	conn  *pgx.Conn
	check string
}

func (s *subjectKitSession) Exec(ctx context.Context, query string, args ...any) error {
	_, err := s.conn.Exec(ctx, query, args...)
	return err
}

func (s *subjectKitSession) Visible(ctx context.Context) ([]string, error) {
	var ids string
	if err := s.conn.QueryRow(ctx,
		`SELECT coalesce(string_agg(DISTINCT subject, ',' ORDER BY subject), '') FROM telemetryctx_probe`).Scan(&ids); err != nil {
		return nil, err
	}
	if ids == "" {
		return nil, nil
	}
	return strings.Split(ids, ","), nil
}

func (s *subjectKitSession) Current(ctx context.Context) (string, error) {
	var id string
	err := s.conn.QueryRow(ctx, `SELECT coalesce(`+s.check+`, '')`).Scan(&id)
	return id, err
}

func (s *subjectKitSession) Insert(ctx context.Context, subject string) error {
	_, err := s.conn.Exec(ctx, `INSERT INTO telemetryctx_probe (subject, body) VALUES ($1, 'attacktest')`, subject)
	return err
}

func (s *subjectKitSession) Close() error { return s.conn.Close(context.Background()) }
