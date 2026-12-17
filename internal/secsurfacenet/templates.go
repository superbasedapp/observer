package secsurfacenet

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// maxTemplateFile caps one template file (the largest at the pin is about
// 10 MB); a longer file is cut, so the digest check refuses it.
const maxTemplateFile = 32 << 20

// templateHosts are the only hosts the template download reaches.
var templateHosts = map[string]bool{"github.com": true, "codeload.github.com": true}

// TemplatesInstalled is a checked template tree on this machine.
type TemplatesInstalled struct {
	Dir    string
	Files  int
	Digest string
}

// ErrTemplatesMismatch: the templates are not the pinned release.
var ErrTemplatesMismatch = errors.New("the templates are not the pinned release")

// DownloadTemplates fetches the pinned release archive (github.com and
// codeload.github.com only, capped at secsurface.TemplatesMaxArchive),
// keeps only the template files the two ticks run and the licence, and
// installs them at dest only when their digest is the pinned one.
func DownloadTemplates(ctx context.Context, dest string) (TemplatesInstalled, error) {
	client := &http.Client{
		Timeout: 10 * time.Minute,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         fixedHostDial(secsurface.TemplatesArchiveURL, http.ProxyFromEnvironment),
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: RequestTimeout,
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || r.URL.Scheme != "https" || !templateHosts[r.URL.Hostname()] {
				return fmt.Errorf("%w: redirect to %s", ErrRefused, r.URL.Hostname())
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, secsurface.TemplatesArchiveURL, nil)
	if err != nil {
		return TemplatesInstalled{}, err
	}
	req.Header.Set("User-Agent", secsurface.UserAgent)
	res, err := client.Do(req)
	if err != nil {
		return TemplatesInstalled{}, fmt.Errorf("the download did not finish: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return TemplatesInstalled{}, fmt.Errorf("the download answered %s", res.Status)
	}
	gz, err := gzip.NewReader(io.LimitReader(res.Body, secsurface.TemplatesMaxArchive))
	if err != nil {
		return TemplatesInstalled{}, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".templates-stage-*")
	if err != nil {
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return TemplatesInstalled{}, err
		}
		if stage, err = os.MkdirTemp(filepath.Dir(dest), ".templates-stage-*"); err != nil {
			return TemplatesInstalled{}, err
		}
	}
	defer func() { _ = os.RemoveAll(stage) }()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return TemplatesInstalled{}, fmt.Errorf("reading the archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		i := strings.IndexByte(name, '/')
		if i < 0 {
			continue
		}
		rel := name[i+1:]
		if !secsurface.TemplateWanted(rel) && rel != secsurface.TemplatesLicense {
			continue
		}
		if err := writeStaged(stage, rel, io.LimitReader(tr, maxTemplateFile)); err != nil {
			return TemplatesInstalled{}, err
		}
	}
	return promote(stage, dest)
}

// InstallTemplatesFromDir installs the templates from a copy of the pinned
// release on this machine (a checkout at secsurface.TemplatesCommit), with
// the same digest check. Nothing is fetched.
func InstallTemplatesFromDir(src, dest string) (TemplatesInstalled, error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return TemplatesInstalled{}, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".templates-stage-*")
	if err != nil {
		return TemplatesInstalled{}, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !secsurface.TemplateWanted(rel) && rel != secsurface.TemplatesLicense {
			return nil
		}
		f, err := os.Open(p) //nolint:gosec // G304: a file under the directory the person named
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return writeStaged(stage, rel, io.LimitReader(f, maxTemplateFile))
	})
	if err != nil {
		return TemplatesInstalled{}, err
	}
	return promote(stage, dest)
}

// CheckTemplates checks an installed tree against the pin again (before a
// tick runs).
func CheckTemplates(dir string) (TemplatesInstalled, error) {
	files, err := treeOf(dir)
	if err != nil {
		return TemplatesInstalled{}, err
	}
	got := secsurface.TreeDigest(files)
	if got != secsurface.TemplatesTreeDigest {
		return TemplatesInstalled{}, fmt.Errorf("%w (%d files, digest %s)", ErrTemplatesMismatch, len(files), got)
	}
	return TemplatesInstalled{Dir: dir, Files: len(files), Digest: got}, nil
}

func writeStaged(stage, rel string, r io.Reader) error {
	p := filepath.Join(stage, filepath.FromSlash(rel))
	if !strings.HasPrefix(p, filepath.Clean(stage)+string(filepath.Separator)) {
		return fmt.Errorf("%w: archive path %q", ErrRefused, rel)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // G304: inside the staging directory, checked above
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func promote(stage, dest string) (TemplatesInstalled, error) {
	got, err := CheckTemplates(stage)
	if err != nil {
		return TemplatesInstalled{}, fmt.Errorf("nothing was installed: %w", err)
	}
	_ = os.RemoveAll(dest)
	if err := os.Rename(stage, dest); err != nil {
		return TemplatesInstalled{}, err
	}
	got.Dir = dest
	return got, nil
}

func treeOf(dir string) ([]secsurface.TreeFile, error) {
	var files []secsurface.TreeFile
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if !secsurface.TemplateWanted(rel) {
			return nil
		}
		f, err := os.Open(p) //nolint:gosec // G304: inside the templates directory
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return err
		}
		files = append(files, secsurface.TreeFile{Path: rel, SHA256: hex.EncodeToString(h.Sum(nil))})
		return nil
	})
	return files, err
}
