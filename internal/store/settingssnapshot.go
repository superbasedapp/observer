package store

import (
	"encoding/json"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/settingsnap"
)

// settingssnapshot.go is the org-wire seam for the per-machine settings
// snapshot (headless plan O2, ruling L-490). There is no node table: the
// snapshot is read live from the machine's config by cmd/observer
// (settings_snapshot.go) and handed to this file through a func seam, so
// orgpush.go names nothing it is derived from. It is normalized here against
// the closed allow-list (internal/settingsnap) before it can reach the wire.
//
// Unlike the component posture, which is small and rides every push, the
// snapshot is attached only when it changed since the last snapshot the
// server accepted, or when the last one is older than
// settingsSnapshotResendEvery. An attached snapshot forces a push until it is
// delivered, so a change reaches the org at the next push interval.

// settingsSnapshotResendEvery bounds how long an unchanged snapshot is
// suppressed: a re-enrolment to another org (the digest is in-process and
// identity-blind) or a server that lost the row converges without waiting
// for a settings change.
const settingsSnapshotResendEvery = 6 * time.Hour

// SettingsSnapshotProvider returns this machine's current settings snapshot.
// ok=false means "nothing to report", and no snapshot ships.
type SettingsSnapshotProvider func() (orgcontract.SettingsSnapshotRow, bool)

// SetSettingsSnapshotProvider wires the snapshot seam. nil restores "no
// snapshot reported" (a byte-identical envelope).
func (s *Store) SetSettingsSnapshotProvider(p SettingsSnapshotProvider) {
	s.settingsSnapshotMu.Lock()
	defer s.settingsSnapshotMu.Unlock()
	s.settingsSnapshot = p
}

// composeSettingsSnapshot resolves the snapshot for one push envelope. It
// returns nil when there is no provider, nothing to report, or the snapshot
// is unchanged since the last accepted one and not yet due for a resend.
func (s *Store) composeSettingsSnapshot() *orgcontract.SettingsSnapshotRow {
	s.settingsSnapshotMu.Lock()
	p := s.settingsSnapshot
	s.settingsSnapshotMu.Unlock()
	if p == nil {
		return nil
	}
	row, ok := p()
	if !ok {
		return nil
	}
	row = orgcontract.NormalizeSettingsSnapshot(row, settingsnap.ValueAllowed, settingsnap.MaxEntries)
	if len(row.Values) == 0 {
		return nil
	}
	key, err := json.Marshal(row)
	if err != nil {
		return nil
	}
	s.settingsSnapshotMu.Lock()
	defer s.settingsSnapshotMu.Unlock()
	stale := s.settingsSnapshotCommittedAt.IsZero() || time.Since(s.settingsSnapshotCommittedAt) >= settingsSnapshotResendEvery
	if !stale && string(key) == s.settingsSnapshotDigest {
		s.settingsSnapshotDigestPending = ""
		return nil
	}
	s.settingsSnapshotDigestPending = string(key)
	return &row
}

// commitSettingsSnapshotDigest promotes the pending snapshot to delivered.
func (s *Store) commitSettingsSnapshotDigest() {
	s.settingsSnapshotMu.Lock()
	defer s.settingsSnapshotMu.Unlock()
	if s.settingsSnapshotDigestPending != "" {
		s.settingsSnapshotDigest = s.settingsSnapshotDigestPending
		s.settingsSnapshotDigestPending = ""
		s.settingsSnapshotCommittedAt = time.Now()
	}
}
