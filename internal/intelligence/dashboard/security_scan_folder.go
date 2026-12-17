//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/marmutapp/superbased-observer/internal/git"
	"github.com/marmutapp/superbased-observer/internal/scanroot"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/termcore"
)

// security_scan_folder.go: the Scan dialog's "Scan a folder". A folder no AI
// tool has had a session in is no project yet, so before this nothing could
// be scanned from the dashboard on a new machine. The folder is checked with
// the same rules a New Terminal folder gets (termcore.ValidateProjectRoot:
// absolute, no network or device path, a real directory, symlinks resolved),
// against the person's own home folder plus the launch allow-list, and is
// registered as a project through the one project seam (store.UpsertProject)
// so every page lists it and later scans find it.

// errScanFolderHome refuses the home folder itself: a scan of everything in
// it is not a project scan.
var errScanFolderHome = errors.New("pick a project folder, not your whole home folder")

// errScanFolderRoot refuses a filesystem root for the same reason.
var errScanFolderRoot = errors.New("pick a project folder, not a whole drive")

// scanFolderPartOfError: the folder is part of a project (a git working
// tree or a project already known), so scanning it alone would record its
// findings a second time beside the project's. The dialog says so and
// offers the project instead.
type scanFolderPartOfError struct {
	Folder, Root string
}

func (e *scanFolderPartOfError) Error() string { return e.Words() }

// Words is the dialog's line: "web is part of shop: scan shop".
func (e *scanFolderPartOfError) Words() string {
	name := filepath.Base(e.Root)
	return fmt.Sprintf("%s is part of %s: scan %s", filepath.Base(e.Folder), name, name)
}

// scanFolderAllowed is where a scanned folder may be: the person's home
// folder and the folders the launch policy allows.
func (s *Server) scanFolderAllowed() (home string, allowed []string) {
	if h, err := os.UserHomeDir(); err == nil {
		home = h
		allowed = append(allowed, h)
	}
	if cfg, err := loadConfigForDashboard(s.opts.ConfigPath); err == nil {
		allowed = append(allowed, resolveAllowedProjectRoots(cfg.Terminal.Launch.AllowedProjectRoots)...)
	}
	return home, allowed
}

// securityScanFolderTarget checks folder, registers it and returns it as the
// job's one target.
func (s *Server) securityScanFolderTarget(ctx context.Context, st *store.Store, folder string) ([]securityScanTarget, error) {
	home, allowed := s.scanFolderAllowed()
	canonical, err := termcore.ValidateProjectRoot(folder, allowed)
	if err != nil {
		if errors.Is(err, termcore.ErrProjectRootDenied) {
			return nil, fmt.Errorf("this folder cannot be scanned: it must be an existing folder inside your home folder or a folder the launch policy allows (%w)", err)
		}
		return nil, err
	}
	if canonical == "" {
		return nil, errors.New("name a folder to scan")
	}
	d, err := decideScanRoot(ctx, st, canonical, home)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Reason == scanroot.ReasonHome:
		return nil, errScanFolderHome
	case !d.Register:
		return nil, errScanFolderRoot
	case d.PartOf(canonical):
		return nil, &scanFolderPartOfError{Folder: canonical, Root: d.Root}
	}
	id, err := st.UpsertProject(ctx, d.Root, "")
	if err != nil {
		return nil, err
	}
	return []securityScanTarget{{hash: secposture.ProjectRootHash(d.Root), root: d.Root, id: id, name: filepath.Base(d.Root)}}, nil
}

// decideScanRoot applies the one scan-root rule (internal/scanroot) to a
// resolved folder: the home folder (symlinks resolved), the git working
// tree containing it and the projects already known.
func decideScanRoot(ctx context.Context, st *store.Store, canonical, home string) (scanroot.Decision, error) {
	in := scanroot.Input{Folder: canonical}
	if home != "" {
		if h, err := filepath.EvalSymlinks(home); err == nil {
			in.Home = filepath.Clean(h)
		}
	}
	if r, ok := git.FindRoot(canonical); ok {
		in.GitRoot = r
	}
	roots, err := st.ProjectRoots(ctx)
	if err != nil {
		return scanroot.Decision{}, err
	}
	in.Projects = roots
	return scanroot.Decide(in), nil
}
