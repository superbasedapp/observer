package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secengine"
	"github.com/marmutapp/superbased-observer/internal/seciac"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// fetch.go is the publish step that gathers every engine binary a
// security.engine manifest pins (lane S1b): for each release platform
// (secengine.ReleasePlatforms) and each engine, the asset this tree's pin
// tables name (secengine.CompiledPins for Opengrep, seciac.CompiledPins for
// Trivy; the versions are read from them, never copied here) is downloaded
// with its signature from the vendor's release, checked against the
// compiled digest where the tree records one, verified offline and then
// online with cosign (verifyAsset), and written as the feed lays a kind
// out:
//
//	<out>/security.engine/<asset>   the verified bytes, beside the manifest
//	                                `vendorsign engine` writes next
//	<out>/entries/<asset>.json      the unsigned entry vendorsign signs
//
// With -from DIR it reads the assets and their signature files from DIR
// (named as the release names them) instead of downloading: the
// disconnected path. Nothing is written for an asset that does not verify,
// and the step fails naming every asset it refused.

// getFunc downloads url into w, refusing more than limit bytes. Tests
// replace it.
type getFunc func(ctx context.Context, url string, limit int64, w io.Writer) error

// httpGet is the release download: HTTPS only, redirects followed (the
// release host hands the bytes to its object store), the proxy settings
// of the environment honoured.
func httpGet(ctx context.Context, url string, limit int64, w io.Writer) error {
	if !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("%s is not an https URL", url)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	c := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("refused redirect")
		}
		return nil
	}}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%s is over %d bytes", url, limit)
	}
	return nil
}

// fetchItem is one asset to gather: where it and its signature files come
// from, and what the tree pins for it.
type fetchItem struct {
	in    verifyInput
	files map[string]string // file name -> release URL (asset first)
}

// fetchItems lists every asset of the release set for engines.
func fetchItems(engines []string) ([]fetchItem, error) {
	var out []fetchItem
	for _, eng := range engines {
		for _, plat := range secengine.ReleasePlatforms {
			switch eng {
			case engineOpengrep:
				p, ok := secengine.CompiledPin(plat.OS, plat.Arch)
				if !ok {
					return nil, fmt.Errorf("no Opengrep pin row for %s/%s", plat.OS, plat.Arch)
				}
				it := fetchItem{in: verifyInput{Engine: eng, Version: p.Version, OS: p.OS, Arch: p.Arch, Asset: p.Asset,
					Sig: p.Asset + ".sig", Cert: p.Asset + ".cert"}}
				if p.Status == secengine.PinPinned {
					it.in.PinSHA256 = p.SHA256
				}
				it.files = map[string]string{p.Asset: p.URL(), p.Asset + ".sig": p.URL() + ".sig", p.Asset + ".cert": p.URL() + ".cert"}
				out = append(out, it)
			case engineTrivy:
				var pin seciac.Pin
				found := false
				for _, p := range seciac.CompiledPins(seciac.Trivy) {
					if p.OS == plat.OS && p.Arch == plat.Arch {
						pin, found = p, true
					}
				}
				if !found || pin.URL() == "" {
					return nil, fmt.Errorf("no Trivy pin row for %s/%s", plat.OS, plat.Arch)
				}
				it := fetchItem{in: verifyInput{Engine: eng, Version: pin.Version, OS: pin.OS, Arch: pin.Arch, Asset: pin.Asset,
					Bundle: pin.Asset + ".sigstore.json"}}
				if pin.Status == seciac.PinPinned {
					it.in.PinSHA256 = pin.AssetSHA256
				}
				it.files = map[string]string{pin.Asset: pin.URL(), pin.Asset + ".sigstore.json": pin.BundleURL()}
				out = append(out, it)
			default:
				return nil, fmt.Errorf("-engines: unknown engine %q (want opengrep, trivy)", eng)
			}
		}
	}
	return out, nil
}

func runFetch(ctx context.Context, args []string, out io.Writer, cosign cosignFunc, now func() time.Time, get getFunc) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outDir := fs.String("out", "", "the feed directory to write")
	from := fs.String("from", "", "read the release files from this directory instead of downloading them")
	engines := fs.String("engines", engineOpengrep+","+engineTrivy, "comma-separated engines")
	cosignPath := fs.String("cosign", "", "the cosign binary")
	cosignPin := fs.String("cosign-sha256", cosignSHA256, "the cosign binary's expected sha256")
	where := fs.String("where", "release_pipeline", "release_pipeline or org_mirror_import")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, usage)
	}
	if *outDir == "" || *cosignPath == "" {
		return errors.New(usage)
	}
	var names []string
	for _, e := range strings.Split(*engines, ",") {
		if e = strings.TrimSpace(e); e != "" {
			names = append(names, e)
		}
	}
	items, err := fetchItems(names)
	if err != nil {
		return err
	}
	kindDir := filepath.Join(*outDir, string(content.Engine))
	entryDir := filepath.Join(*outDir, "entries")
	for _, d := range []string{kindDir, entryDir} {
		if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // G301: public feed files
			return err
		}
	}
	tmp, err := os.MkdirTemp(*outDir, ".fetch-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	var refused []error
	for _, it := range items {
		e, err := fetchOne(ctx, it, tmp, *from, *cosignPath, *cosignPin, *where, cosign, now, get)
		if err != nil {
			refused = append(refused, fmt.Errorf("%s %s/%s (%s): %w", it.in.Engine, it.in.OS, it.in.Arch, it.in.Asset, err))
			continue
		}
		b, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(tmp, e.Name), 0o644); err != nil { //nolint:gosec // G302: a public feed file
			return err
		}
		if err := os.Rename(filepath.Join(tmp, e.Name), filepath.Join(kindDir, e.Name)); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(entryDir, e.Name+".json"), append(b, '\n'), 0o644); err != nil { //nolint:gosec // G306: public feed files
			return err
		}
		fmt.Fprintf(out, "verified %s %s %s/%s: %s (%d bytes)\n", it.in.Engine, e.Version, e.OS, e.Arch, e.Name, e.SizeBytes)
	}
	if len(refused) > 0 {
		return fmt.Errorf("secengine fetch: %d of %d assets refused:\n%w", len(refused), len(items), errors.Join(refused...))
	}
	fmt.Fprintf(out, "all %d assets verified; sign with: vendorsign engine -key KEY -out %s -manifest-version N %s/*.json\n", len(items), *outDir, entryDir)
	return nil
}

// fetchOne gathers and verifies one asset into tmp.
func fetchOne(ctx context.Context, it fetchItem, tmp, from, cosignPath, cosignPin, where string, cosign cosignFunc, now func() time.Time, get getFunc) (content.Entry, error) {
	for name, url := range it.files {
		dst := filepath.Join(tmp, name)
		if from != "" {
			if err := copyFile(filepath.Join(from, name), dst, maxAssetBytes); err != nil {
				return content.Entry{}, err
			}
			continue
		}
		limit := int64(64 << 10)
		if name == it.in.Asset {
			limit = maxAssetBytes
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return content.Entry{}, err
		}
		err = get(ctx, url, limit, f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return content.Entry{}, err
		}
	}
	in := it.in
	in.Where, in.Cosign, in.CosignPin = where, cosignPath, cosignPin
	in.Asset = filepath.Join(tmp, in.Asset)
	if in.Sig != "" {
		in.Sig = filepath.Join(tmp, in.Sig)
	}
	if in.Cert != "" {
		in.Cert = filepath.Join(tmp, in.Cert)
	}
	if in.Bundle != "" {
		in.Bundle = filepath.Join(tmp, in.Bundle)
	}
	return verifyAsset(ctx, in, cosign, now)
}

// copyFile copies a regular file (never through a symlink) of at most limit
// bytes.
func copyFile(src, dst string, limit int64) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return fmt.Errorf("%s is not a regular file within %d bytes", src, limit)
	}
	in, err := os.Open(src) //nolint:gosec // G304: the operator names the directory
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, limit))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
