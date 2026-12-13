package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/BurntSushi/toml"

	"github.com/marmutapp/superbased-observer/internal/config/migrate"
)

// MigrateFile is the I/O boundary for the config auto-migration rail:
// it reads the config.toml at path, runs the pure text migrator
// (internal/config/migrate), and — only when a real migration happened
// and nothing was skipped — writes the result back through the shared
// atomic writer (a path+".bak" backup, then temp-file + rename).
//
// It is safe to call unconditionally at daemon startup and from the
// `observer config migrate` CLI: a missing file, a pristine file, or an
// already-current file all return a zero-change Result and touch
// nothing. A file the migrator cannot edit safely comes back
// Skipped=true, again untouched, and so does one whose migrated text would
// not load (MigrateText, loadGuard): a migration never corrupts the file.
//
// path must be the already-resolved global config path (callers use
// ResolveGlobalPath). MigrateFile is the ONLY writer on this rail, so
// backup + atomicity semantics match WriteToml exactly.
func MigrateFile(path string) (migrate.Result, error) {
	if path == "" {
		return migrate.Result{}, errors.New("config.MigrateFile: empty path")
	}
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return migrate.Result{}, nil
	}
	if err != nil {
		return migrate.Result{}, fmt.Errorf("config.MigrateFile: read %s: %w", path, err)
	}
	res, err := MigrateText(string(body))
	if err != nil {
		return res, fmt.Errorf("config.MigrateFile: apply %s: %w", path, err)
	}
	if res.Migrated && !res.Skipped {
		if err := writeBytesAtomic(path, []byte(res.Text)); err != nil {
			return res, fmt.Errorf("config.MigrateFile: write %s: %w", path, err)
		}
	}
	return res, nil
}

// MigrateText runs the pure text migrator on body, then loadGuard: the
// migrated text must decode the way Load reads a config file, or the result
// comes back Skipped with body as its text, so no caller writes it. One
// guard for every step, whatever a future step does (v1.49.2 M1, where
// step 7 could leave a comma that made the file unloadable and the daemon
// unable to start). MigrateFile and the dry run of `observer config migrate`
// both use it.
func MigrateText(body string) (migrate.Result, error) {
	res, err := migrate.Apply(body)
	if err != nil {
		return res, err
	}
	return loadGuard(body, res), nil
}

// loadGuard returns res unchanged unless it migrated body into a text the
// loader would reject; then it returns a Skipped result that carries body,
// no change and the decoder's reason. A body that already did not load is
// named as such: the migrator did not break it.
func loadGuard(body string, res migrate.Result) migrate.Result {
	if !res.Migrated || res.Skipped {
		return res
	}
	derr := decodesLikeLoad(res.Text)
	if derr == nil {
		return res
	}
	reason := "the migrated file would not load (" + derr.Error() + "); nothing was written and the file is unchanged"
	if ierr := decodesLikeLoad(body); ierr != nil {
		reason = "the file does not load as it is (" + ierr.Error() + "); nothing was migrated"
	}
	return migrate.Result{
		Text:        body,
		FromVersion: res.FromVersion,
		ToVersion:   res.FromVersion,
		Skipped:     true,
		SkipReason:  reason,
	}
}

// decodesLikeLoad decodes text into a Config the way Load does (after the
// same legacy index_download normalization) and returns the decoder's
// error.
func decodesLikeLoad(text string) error {
	var probe Config
	_, err := toml.Decode(string(normalizeLegacyIndexDownload([]byte(text))), &probe)
	return err
}
