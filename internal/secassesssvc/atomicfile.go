package secassesssvc

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeFileAtomic writes data to path atomically: a same-directory temp file
// (named by tempPattern, as os.CreateTemp reads it), mode 0600, then a rename
// over path. A directory it has to create is 0700. On any failure the temp file
// is removed, so a failed write leaves no partial artifact.
//
// It is the plain case of internal/fsatomic.WriteFile (no fsync, no owner-only
// descriptor), kept here because fsatomic's Windows build links
// golang.org/x/sys/windows, which links net, and this package may link no
// network package on any OS (tests/invariant/secassess_llmrt_egress_test.go).
func writeFileAtomic(path string, data []byte, tempPattern string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("secassesssvc.writeFileAtomic: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return fmt.Errorf("secassesssvc.writeFileAtomic: create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("secassesssvc.writeFileAtomic: write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("secassesssvc.writeFileAtomic: close: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("secassesssvc.writeFileAtomic: chmod: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("secassesssvc.writeFileAtomic: rename: %w", err)
	}
	return nil
}
