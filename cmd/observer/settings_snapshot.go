package main

import (
	"reflect"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/configschema"
	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/settingsnap"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// Per-machine settings snapshot on the org wire (headless plan O2,
// docs/plans/headless-node-and-online-dashboard-parity-2026-12-14.md section
// 4.3, ruling L-490). Only the allow-listed plain-tier bools and closed enums
// of internal/settingsnap leave the machine: see
// orgcontract.SettingsSnapshotRow.

// settingsSnapshotProvider returns the store seam. Each push loads the config
// as it is now (the same load every hook and new process does, governance
// sidecar applied), through overlay (the daemon's component inert overlay,
// so a switch of an inactive component reads as the daemon runs it; nil =
// none). A config that does not load reports the last one that did (the
// daemon's start config at first), never a guess.
func settingsSnapshotProvider(configPath string, start config.Config, overlay func(config.Config) config.Config) store.SettingsSnapshotProvider {
	var mu sync.Mutex
	last := start
	return func() (orgcontract.SettingsSnapshotRow, bool) {
		mu.Lock()
		defer mu.Unlock()
		if cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath}); err == nil {
			if overlay != nil {
				cfg = overlay(cfg)
			}
			last = cfg
		}
		values := settingsSnapshotValues(&last)
		if len(values) == 0 {
			return orgcontract.SettingsSnapshotRow{}, false
		}
		return orgcontract.SettingsSnapshotRow{Values: values}, true
	}
}

// settingsSnapshotValues reads every allow-listed key out of cfg through the
// settings inventory (configschema owns "what a dotted key means") and spells
// it through settingsnap (which owns "what may be said about it"). Neither
// half can widen the wire on its own: a key settingsnap does not list is
// never read, and a value it cannot spell is never reported.
func settingsSnapshotValues(cfg *config.Config) map[string]string {
	return settingsnap.Compose(func(path string) (any, bool) {
		leaf, ok := configschema.Lookup(path)
		if !ok {
			return nil, false
		}
		return plainScalar(configschema.Get(cfg, leaf))
	})
}

// plainScalar unwraps a named bool or string type (a config field declared
// as `type Mode string`) to the plain Go value settingsnap spells. Any other
// shape reads as not readable.
func plainScalar(v any) (any, bool) {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Bool:
		return rv.Bool(), true
	case reflect.String:
		return rv.String(), true
	}
	return nil, false
}
