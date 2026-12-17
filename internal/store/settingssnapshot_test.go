package store

import (
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestComposeSettingsSnapshotChangeTracking pins the settings snapshot seam
// (headless plan O2): no provider composes nothing (a byte-identical
// envelope); a key or value outside the allow-list is dropped before the
// wire; a snapshot is attached until it is delivered; a delivered, unchanged
// one is NOT attached again until the resend bound; a changed one is.
func TestComposeSettingsSnapshotChangeTracking(t *testing.T) {
	s := &Store{}
	if row := s.composeSettingsSnapshot(); row != nil {
		t.Fatal("no provider must compose nothing")
	}
	values := map[string]string{
		"compression.conversation.enabled": "true",
		"compression.conversation.mode":    "/home/dev/project", // not a closed spelling
		"observer.db_path":                 "/home/dev/.observer/observer.db",
		"proxy.port":                       "8820",
	}
	s.SetSettingsSnapshotProvider(func() (orgcontract.SettingsSnapshotRow, bool) {
		return orgcontract.SettingsSnapshotRow{Values: values}, true
	})
	row := s.composeSettingsSnapshot()
	if row == nil || len(row.Values) != 1 || row.Values["compression.conversation.enabled"] != "true" {
		t.Fatalf("first compose = %+v, want only the allow-listed bool", row)
	}
	if s.composeSettingsSnapshot() == nil {
		t.Fatal("an undelivered snapshot must stay attached")
	}
	s.commitSettingsSnapshotDigest()
	if row := s.composeSettingsSnapshot(); row != nil {
		t.Fatalf("a delivered, unchanged snapshot must not ride along: %+v", row)
	}
	// Committing after a compose that attached nothing promotes nothing.
	s.commitSettingsSnapshotDigest()
	s.settingsSnapshotCommittedAt = time.Now().Add(-settingsSnapshotResendEvery)
	if s.composeSettingsSnapshot() == nil {
		t.Fatal("a snapshot delivered longer ago than the resend bound must be attached again")
	}
	s.commitSettingsSnapshotDigest()
	values["compression.conversation.enabled"] = "false"
	if row := s.composeSettingsSnapshot(); row == nil || row.Values["compression.conversation.enabled"] != "false" {
		t.Fatalf("a changed snapshot must be attached: %+v", row)
	}
	s.SetSettingsSnapshotProvider(func() (orgcontract.SettingsSnapshotRow, bool) {
		return orgcontract.SettingsSnapshotRow{Values: map[string]string{"proxy.port": "8820"}}, true
	})
	if row := s.composeSettingsSnapshot(); row != nil {
		t.Fatalf("a snapshot with nothing allow-listed must compose nothing: %+v", row)
	}
	s.SetSettingsSnapshotProvider(func() (orgcontract.SettingsSnapshotRow, bool) { return orgcontract.SettingsSnapshotRow{}, false })
	if row := s.composeSettingsSnapshot(); row != nil {
		t.Fatal("ok=false must compose nothing")
	}
}

// TestSettingsSnapshotForcesAPush: an attached snapshot is a posture, so a
// batch carrying only it still pushes (hasPostures), the SF-19 rule.
func TestSettingsSnapshotForcesAPush(t *testing.T) {
	b := PushBatch{SettingsSnapshot: &orgcontract.SettingsSnapshotRow{Values: map[string]string{"cloud.auto_sync": "true"}}}
	if !b.hasPostures() || !b.hasAggregates() {
		t.Fatal("a batch carrying only a settings snapshot must push")
	}
	if (PushBatch{}).hasPostures() {
		t.Fatal("an empty batch must not push")
	}
}
