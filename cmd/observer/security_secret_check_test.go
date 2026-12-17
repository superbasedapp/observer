//go:build !sbo_omit_security && !sbo_omit_security_secret_check

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secdetect"
	"github.com/marmutapp/superbased-observer/internal/secliveness"
	"github.com/marmutapp/superbased-observer/internal/secposture"
)

// TestSecretCheckValueNeverLeaves runs one check end to end below the
// network (a recording sender stands in for internal/seclivenessnet): the
// value reaches the sender only in the Authorization header of a request to
// the issuer row's own host, and appears nowhere else: not in the result,
// its JSON, an error, the logs, or any column of any table. A value no
// longer in the file sends nothing.
func TestSecretCheckValueNeverLeaves(t *testing.T) {
	ctx := context.Background()
	value := "ghp_" + "ZZ0000fakefakefakefakefake0000ZZ00" // made up, correctly shaped
	cfg := filepath.Join(t.TempDir(), "home", "config.toml")
	e := secretCheckEnv{dir: secposture.LayoutFor(cfg).Dir}
	identify := securityIdentify(cfg)
	if identify == nil {
		t.Fatal("no finding key")
	}
	st, database := openTestStore(t)
	root := t.TempDir()
	if _, err := st.UpsertProject(ctx, root, ""); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "config", "app.env")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("NAME=x\nGITHUB_TOKEN="+value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, ok := secdetect.SecretFinding(secdetect.FindingInput{
		ProjectRootHash: secposture.ProjectRootHash(root), Path: "config/app.env", Line: 2,
		Hit:   secdetect.Hit{Type: "github_pat", Line: 2, Confidence: secdetect.ConfidenceHigh, Identity: identify("github_pat", value)},
		Scope: policy.FindingScopePostWrite,
	})
	if !ok {
		t.Fatal("no finding")
	}
	now := time.Now()
	id, _, err := st.UpsertSecFinding(ctx, f, now)
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)

	var sent []secliveness.Request
	send := func(_ context.Context, iss secliveness.Issuer, r secliveness.Request) secliveness.Answer {
		sent = append(sent, r)
		if r.Host != iss.Host {
			t.Errorf("sent to %s, not the row's host %s", r.Host, iss.Host)
		}
		return secliveness.Answer{Status: 200}
	}
	if _, err := e.check(ctx, st, id, "", "cli", send, now); err == nil || !strings.Contains(err.Error(), "not accepted") {
		t.Fatalf("a check before the accept: %v", err)
	}
	// Each issuer has its own accept: AWS's does not let a GitHub key go.
	if err := e.accept("aws", "cli", now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.check(ctx, st, id, "", "cli", send, now); err == nil || !strings.Contains(err.Error(), "not accepted yet for GitHub") || len(sent) != 0 {
		t.Fatalf("a GitHub check with only AWS accepted: %v, %d sent", err, len(sent))
	}
	if err := e.accept("github", "cli", now); err != nil {
		t.Fatal(err)
	}
	res, err := e.check(ctx, st, id, "", "cli", send, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "works" || res.Issuer != "github" || !res.Sent || len(sent) != 1 {
		t.Fatalf("result %+v, %d sent", res, len(sent))
	}
	r := sent[0]
	if r.Host != "api.github.com" || strings.Contains(r.Path, value) || strings.Contains(r.Body, value) {
		t.Fatalf("request %s carries the value outside its header", r)
	}
	for _, h := range r.Header {
		if strings.Contains(h.Value, value) != (h.Name == "Authorization") {
			t.Errorf("header %s: value present = %v", h.Name, strings.Contains(h.Value, value))
		}
	}

	// The value is gone from the file: nothing is sent, nothing recorded
	// over the last answer.
	if err := os.WriteFile(file, []byte("NAME=x\nGITHUB_TOKEN=${GITHUB_TOKEN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gone, err := e.check(ctx, st, id, "", "dashboard", send, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if gone.Sent || gone.Reason != string(secliveness.ReasonGone) || len(sent) != 1 {
		t.Fatalf("value gone: %+v, %d sent", gone, len(sent))
	}
	if c, ok, _ := st.SecSecretCheck(ctx, id); !ok || c.Verdict != "works" {
		t.Fatalf("the stored answer: %+v %v", c, ok)
	}

	// Nowhere else: the results and their JSON, the logs, every table.
	js, _ := json.Marshal([]secretCheckResult{res, gone})
	var dump strings.Builder
	tables, err := database.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		_ = tables.Scan(&n)
		names = append(names, n)
	}
	_ = tables.Close()
	for _, n := range names {
		rows, err := database.QueryContext(ctx, `SELECT * FROM "`+n+`"`)
		if err != nil {
			continue
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			fmt.Fprintf(&dump, "%s %v\n", n, vals)
		}
		_ = rows.Close()
	}
	for where, s := range map[string]string{"result": fmt.Sprintf("%+v %+v", res, gone), "json": string(js), "logs": logs.String(), "database": dump.String()} {
		if strings.Contains(s, value) {
			t.Errorf("the value is in the %s", where)
		}
	}
	if !strings.Contains(dump.String(), "sec_secret_checks") {
		t.Error("the answer was not recorded")
	}
}
