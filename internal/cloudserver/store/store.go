package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/deletionjournal"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/orgdeletion"
	"github.com/marmutapp/superbased-observer/internal/tenantctx"
)

// Role is the non-login Postgres role a Store's transactions assume via
// `SET LOCAL ROLE`. Only the three constants below are valid; a Store is never
// constructed with any other value (New defaults to RoleApp, NewForRole
// validates), so the role always maps to a fixed, compile-time-constant SQL
// literal (setLocalRoleSQL) and no caller-supplied string ever reaches SQL.
type Role string

const (
	// RoleApp is the shared application role (operator/admin paths, and the
	// dev/test single-role fallback). It is the default for New.
	RoleApp Role = "sbci_app"
	// RoleAPI is the front-door (serve) least-privilege role (E2 / W6rs).
	RoleAPI Role = "sbci_api"
	// RoleWorker is the inference-worker least-privilege role (E2 / W6rs).
	RoleWorker Role = "sbci_worker"
	// RoleAggregator is the cross-tenant community-aggregation read role (W5).
	// It holds EXECUTE on ONLY the SECURITY DEFINER banding function and no
	// direct table grants, so the sole thing it can do is call
	// sbci_community_bands (floored + k-suppressed cells). The worker assumes it
	// for that one read via WithAggregator; it is deliberately NOT a valid()
	// construction role (a Store is never bound to it), so no ordinary tenant or
	// system path can ever run as the aggregator.
	RoleAggregator Role = "sbci_aggregator"
)

// valid reports whether r is one of the four constructable roles. RoleAggregator
// is intentionally excluded: it is reachable only through WithAggregator, never
// as a Store's standing appRole. RoleStaff is constructable for the staff
// process only (staff.go): its every transaction then runs as sbci_staff,
// which reaches the staff tables and nothing else.
func (r Role) valid() bool {
	switch r {
	case RoleApp, RoleAPI, RoleWorker, RoleStaff:
		return true
	default:
		return false
	}
}

// setLocalRoleSQL returns the fixed `SET LOCAL ROLE ...` statement for r as a
// compile-time constant string — the role name is NEVER interpolated, so the
// statement can never be an injection vector. Construction guarantees r is
// valid; the default arm returns the sbci_app literal purely as a fail-safe.
func (r Role) setLocalRoleSQL() string {
	switch r {
	case RoleAPI:
		return `SET LOCAL ROLE sbci_api`
	case RoleWorker:
		return `SET LOCAL ROLE sbci_worker`
	case RoleAggregator:
		return `SET LOCAL ROLE sbci_aggregator`
	case RoleStaff:
		return `SET LOCAL ROLE sbci_staff`
	case RoleApp:
		return `SET LOCAL ROLE sbci_app`
	default:
		return `SET LOCAL ROLE sbci_app`
	}
}

// Store wraps the pgx pool. It holds no per-request state; tenant scope is
// established per transaction. It also owns the evidence-blob Encryptor seam
// (default AES-256-GCM); SetEvidenceEncryptor swaps it (e.g. a shared
// SBCI_EVIDENCE_KEY across the api + worker processes, or a Key Vault path).
type Store struct {
	pool    *pgxpool.Pool
	enc     Encryptor
	appRole Role
	// deletionJournal is the append-only, restore-domain-external record of
	// account deletions (W6d). It is a HARD dependency of the deletion path:
	// CreateDeletionRequest* refuse to run with it unset, so a deletion can
	// never reach 'done' without a durable record that survives a PITR restore.
	deletionJournal deletionjournal.Journal
	// deletionBilling cancels an account deletion's live Paddle
	// subscriptions before it purges them (ORGDEL-7; SetDeletionBilling).
	// nil: a deletion that must cancel one is refused.
	deletionBilling orgdeletion.Billing
	// deletionCredits is the account deletion's usage-credits final charge
	// (SetDeletionCredits): run once the deletion is decided, before the
	// Usage subscriptions are canceled and the cards removed. nil: none.
	deletionCredits func(ctx context.Context, accountID string) error
	// paddlePrices maps a Paddle price id to the W4 plan it grants (W9). Empty
	// until SetPaddlePriceMap wires the deploy config, so every activation
	// fail-closes as unknown-price until real pri_* ids are provisioned.
	paddlePrices map[string]PaddlePlan
	// paddlePastDueGrace is the dunning window of the account path (FR-9);
	// zero means DefaultPaddlePastDueGrace. Set by SetPaddlePastDueGrace.
	paddlePastDueGrace time.Duration
	// spendCeilings maps a budget pool to its USD ceilings (T-946). Every
	// Store starts with DefaultSpendCeilings, so a process that never calls
	// SetSpendCeilings still bounds the Free pool.
	spendCeilings map[string]SpendCeiling
	// tenant signs the per-transaction tenant context (tenantctx.go). New
	// gives every Store a process-random key; SetTenantContextKey replaces it
	// with the deployment's key.
	tenant *tenantContext
	// txRetry retries a whole transaction on a deadlock or serialization
	// failure (CLOUD-LOCK-1). The zero value uses the real clock.
	txRetry txRetrier
}

// New returns a Store over pool bound to the default sbci_app role, with the
// default (process-random) evidence encryptor and tenant context key.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, enc: newDefaultEncryptor(), appRole: RoleApp, spendCeilings: DefaultSpendCeilings(), tenant: newAutoTenantContext()}
}

// NewForRole returns a Store whose transactions assume role (E2 / W6rs). role
// MUST be one of RoleApp, RoleAPI, RoleWorker, RoleStaff; any other value is
// rejected so a mis-wired process fails loudly at construction rather than
// emitting an unexpected SET ROLE.
func NewForRole(pool *pgxpool.Pool, role Role) (*Store, error) {
	if !role.valid() {
		return nil, fmt.Errorf("cloudserver/store.NewForRole: invalid role %q (want sbci_app, sbci_api, sbci_worker, or sbci_staff)", role)
	}
	s := New(pool)
	s.appRole = role
	return s, nil
}

// Role returns the application role this Store's transactions assume.
func (s *Store) Role() Role { return s.appRole }

// SetEvidenceEncryptor replaces the evidence-blob encryptor. Call it before any
// blob Put/Get (e.g. at service bootstrap from SBCI_EVIDENCE_KEY).
func (s *Store) SetEvidenceEncryptor(enc Encryptor) {
	if enc != nil {
		s.enc = enc
	}
}

// SetDeletionJournal wires the account-deletion journal (W6d). It must be called
// at service bootstrap (and in tests) before any deletion; the deletion path
// fails closed when it is unset.
func (s *Store) SetDeletionJournal(j deletionjournal.Journal) {
	s.deletionJournal = j
}

// Pool exposes the underlying pool for lifecycle management (Close, Ping).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// ErrNotFound is returned by lookups that resolve nothing.
var ErrNotFound = errors.New("cloudserver/store: not found")

// WithAccount runs fn inside a transaction scoped to account: it drops to the
// store's application role and sets the account's tenant context, a MAC'd
// token (internal/tenantctx, kind account) in the sbci.account_id setting
// that sbci_current_account() verifies (migration 0067). Both are SET LOCAL,
// so both reset when the transaction ends, whether it commits, rolls back, or
// the connection is returned to the pool. fn's error rolls the transaction
// back.
//
// accountID must be a UUID (SetAccountContext). An empty accountID is
// rejected so a caller can never accidentally open a tenant transaction with
// a missing context (which would silently match no rows).
func (s *Store) WithAccount(ctx context.Context, accountID string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if accountID == "" {
		return errors.New("cloudserver/store.WithAccount: empty accountID")
	}
	return s.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, s.appRole.setLocalRoleSQL()); err != nil {
			return fmt.Errorf("cloudserver/store.WithAccount: set role: %w", err)
		}
		if err := s.SetAccountContext(ctx, tx, accountID); err != nil {
			return fmt.Errorf("cloudserver/store.WithAccount: set tenant: %w", err)
		}
		if err := clearTelemetryContexts(ctx, tx, "WithAccount"); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

// WithTelemetryInstall runs fn as the store's application role under the
// telemetry-install context of installID and NO account context: the six
// telemetry tables (cloud fork-track F001, row-level security from F005) show
// and take exactly that install's rows, and every account table matches no
// row. installID is always the one a verified telemetry token or device key
// names, never a request field.
func (s *Store) WithTelemetryInstall(ctx context.Context, installID string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if installID == "" {
		return errors.New("cloudserver/store.WithTelemetryInstall: empty installID")
	}
	return s.telemetryTx(ctx, "WithTelemetryInstall", func(ctx context.Context, tx pgx.Tx) error {
		if err := s.SetTelemetryInstallContext(ctx, tx, installID); err != nil {
			return fmt.Errorf("cloudserver/store.WithTelemetryInstall: set install: %w", err)
		}
		return fn(ctx, tx)
	})
}

// withTelemetryView runs fn in a READ ONLY transaction as the store's
// application role under the view-token context of tokenHash alone (fork
// step F006): the telemetry tables show only the installs, batches and events
// telemetry_view_scope returns for that token now, and nothing is writable.
// tokenHash is always the hash of the token a bearer presented.
func (s *Store) withTelemetryView(ctx context.Context, tokenHash string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return s.telemetryTx(ctx, "withTelemetryView", func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); err != nil {
			return fmt.Errorf("cloudserver/store.withTelemetryView: read only: %w", err)
		}
		if err := s.SetTelemetryViewContext(ctx, tx, tokenHash); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

// telemetryTx runs fn as the store's application role with NO account and
// NO telemetry context: fn sets the telemetry contexts it has proved (an
// install a verified device key or token names, the view token a bearer
// presented, the link group a code or a membership names; fork steps F005
// and F006), so every telemetry row it reaches is one of theirs. Until it
// sets one, every telemetry table matches no row.
func (s *Store) telemetryTx(ctx context.Context, caller string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return s.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, s.appRole.setLocalRoleSQL()); err != nil {
			return fmt.Errorf("cloudserver/store.%s: set role: %w", caller, err)
		}
		if err := clearAndAssertNoTenantTx(ctx, tx, caller); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

// WithSystem runs fn as the store's application role WITHOUT any tenant context
// — for the system/control-plane tables (accounts, nonces, route registry, kill
// switches, budget, audit) and the SECURITY DEFINER bootstrap functions. It
// deliberately does NOT set a tenant context, so any RLS-protected table touched
// here matches no rows (missing-context-deny) — a guard against accidentally
// reaching tenant data on the system path.
func (s *Store) WithSystem(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return s.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, s.appRole.setLocalRoleSQL()); err != nil {
			return fmt.Errorf("cloudserver/store.WithSystem: set role: %w", err)
		}
		// Clear any pre-existing session-level tenant GUC (FB2): a DSN carrying
		// options=-c sbci.account_id=<victim>, or any prior session-level
		// set_config(..., is_local=false) left on a pooled connection, would
		// otherwise make this "system" transaction read that victim's RLS rows
		// instead of the promised missing-context deny.
		if err := clearAndAssertNoTenantTx(ctx, tx, "WithSystem"); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

// WithAggregator runs fn as sbci_aggregator with NO tenant context — the single
// cross-tenant community-aggregation read (W5). Unlike WithAccount/WithSystem it
// ignores the store's standing appRole and always emits the fixed
// `SET LOCAL ROLE sbci_aggregator` literal: in production the WORKER store
// (bound to sbci_worker) assumes the aggregator role only for this read, which
// PostgreSQL permits because SET ROLE is authorized against the SESSION login
// role's memberships (granted to the deploy's login principals), not the current
// role. It clears any tenant GUC and asserts none survives, so the aggregation
// can never accidentally run under a tenant scope. The aggregator holds EXECUTE
// on ONLY sbci_community_bands and no table grants, so fn can do nothing but call
// that one floored/suppressed function — a compromised or buggy caller cannot
// read a raw contribution.
func (s *Store) WithAggregator(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return s.inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, RoleAggregator.setLocalRoleSQL()); err != nil {
			return fmt.Errorf("cloudserver/store.WithAggregator: set role: %w", err)
		}
		// Transaction-scoped clear of any lingering session-level tenant GUC
		// (same fail-closed guard as WithSystem, FB2).
		if err := clearAndAssertNoTenantTx(ctx, tx, "WithAggregator"); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
}

// clearAndAssertNoTenantTx is the fail-closed no-tenant guard WithSystem and
// WithAggregator share (FB2). It clears the account tenant GUC with a
// transaction-scoped set_config(..., true), which overrides any lingering
// session-level value for the life of tx and resets when tx ends, then reads
// sbci_current_account() back and refuses to continue unless it is NULL.
// caller names the public method in the error text
// ("cloudserver/store.<caller>: ...").
func clearAndAssertNoTenantTx(ctx context.Context, tx pgx.Tx, caller string) error {
	if _, err := tx.Exec(ctx, tenantctx.KindAccount.ClearLocalSQL()); err != nil {
		return fmt.Errorf("cloudserver/store.%s: clear tenant: %w", caller, err)
	}
	// The telemetry contexts too (install F005, view token and link group
	// F006): a session-level value left on a pooled connection must not open
	// telemetry rows to a system transaction. set_config(..., '', true) is
	// itself the guarantee, so no read-back is needed.
	if err := clearTelemetryContexts(ctx, tx, caller); err != nil {
		return err
	}
	var noTenant bool
	if err := tx.QueryRow(ctx, `SELECT sbci_current_account() IS NULL`).Scan(&noTenant); err != nil {
		return fmt.Errorf("cloudserver/store.%s: verify no tenant: %w", caller, err)
	}
	if !noTenant {
		return fmt.Errorf("cloudserver/store.%s: tenant context still set after clear (fail closed)", caller)
	}
	return nil
}

// inTx is the store's one transaction primitive. Before it begins, a Store on
// the process-random tenant key installs that key once (ensureTenantKey; on
// its own connection, so a one-connection pool cannot deadlock), so every
// transaction that sets a tenant context can rely on the database holding the
// key.
func (s *Store) inTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if err := s.ensureTenantKey(ctx); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("cloudserver/store: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful Commit
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("cloudserver/store: commit: %w", err)
	}
	return nil
}
