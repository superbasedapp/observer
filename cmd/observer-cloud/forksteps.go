package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"

	clouddb "github.com/marmutapp/superbased-observer/internal/cloudserver/db"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// checkServeStartup runs serve's start-up refusals in order: the staff
// refusal (ruling A3, checkServeIsNotStaff), then the fork-step check.
func checkServeStartup(ctx context.Context, log *slog.Logger, s *store.Store, getenv func(string) string) error {
	if err := checkServeIsNotStaff(ctx, log, s, getenv); err != nil {
		return err
	}
	return requireForkSteps(ctx, "serve", s.WithSystem)
}

// requireForkSteps refuses to start serve or staff serve while a fork step
// this binary embeds is missing from sbci_fork_migrations (v1.49.2 review
// S8): such a process would serve routes, and run sweeps, over tables that
// do not exist yet. inTx runs its function as the process's own role
// (Store.WithSystem for serve, Store.WithStaff for staff serve); the role
// reads the ledger through F006's grant, so before F006 the read is denied,
// which refuses the same way.
func requireForkSteps(ctx context.Context, what string, inTx func(context.Context, func(context.Context, pgx.Tx) error) error) error {
	err := inTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		missing, err := clouddb.MissingForkSteps(ctx, tx)
		if err != nil {
			return fmt.Errorf("%w (run `observer-cloud migrate` against this database first)", err)
		}
		if len(missing) > 0 {
			return fmt.Errorf("fork step(s) %s embedded in this image are not applied; run `observer-cloud migrate` against this database first",
				clouddb.DescribeForkSteps(missing))
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("observer-cloud %s: %w", what, err)
	}
	return nil
}
