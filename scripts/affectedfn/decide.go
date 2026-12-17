package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// decide.go turns the verdict files into records, writes the third packet
// on a disagreement, gathers the records into the feed file, and checks a
// signed publish the way a node would.

// decideResult is one advisory's state after decide.
type decideResult struct {
	ID      string
	State   string // recorded, waiting, third_written
	Rule    string
	Record  *secaffected.Record
	Unknown []string // listed entries not among the package's public units
	// Untraced are listed attributes the trace did not reach: a reviewer
	// named them from the advisory or from knowledge of the package.
	Untraced []string
}

// decideOne reads id's verdicts and records the decision when there is one.
func decideOne(w work, id string) (decideResult, error) {
	res := decideResult{ID: id}
	var pr prepared
	if err := readJSON(w.prepared(id), &pr); err != nil {
		return res, err
	}
	if pr.Reason != "" {
		var r secaffected.Record
		if err := readJSON(w.record(id), &r); err != nil {
			return res, err
		}
		res.State, res.Rule, res.Record = "recorded", "nothing_to_review", &r
		return res, nil
	}
	verdicts := map[string]*secaffected.Verdict{}
	for _, side := range secaffected.Sides {
		raw, err := readCapped(w.verdict(id, side), secaffected.MaxVerdictBytes)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return res, err
		}
		v, err := secaffected.DecodeVerdict(raw, secaffected.PacketID(id, side), side)
		if err != nil {
			return res, err
		}
		verdicts[side] = &v
	}
	if verdicts["a"] == nil || verdicts["b"] == nil {
		res.State = "waiting"
		return res, nil
	}
	d := secaffected.Combine(*verdicts["a"], *verdicts["b"], verdicts["c"])
	res.Rule = d.Rule
	if d.NeedThird {
		if _, err := os.Stat(w.packet(id, "c")); errors.Is(err, fs.ErrNotExist) {
			if err := writePackets(w, &pr, []string{"c"}); err != nil {
				return res, err
			}
			if err := writeJSON(w.prepared(id), pr); err != nil {
				return res, err
			}
			res.State = "third_written"
			return res, nil
		}
		res.State = "waiting"
		return res, nil
	}
	d = secaffected.ApplyBar(d, pr.Surface)
	res.Rule = d.Rule
	r := recordFor(pr, d)
	if err := writeRecord(w, r); err != nil {
		return res, err
	}
	res.State, res.Record = "recorded", &r
	public := map[string]bool{}
	for _, p := range pr.Public {
		public[p] = true
	}
	traced := map[string]bool{}
	for _, c := range pr.Candidates {
		traced[c.Attribute] = true
	}
	for _, im := range r.Imports {
		if !traced[im.Attribute] {
			res.Untraced = append(res.Untraced, im.Attribute)
		}
		for _, m := range im.Modules {
			if !public[m+":"+im.Attribute] {
				res.Unknown = append(res.Unknown, m+":"+im.Attribute)
			}
		}
	}
	return res, nil
}

// readCapped reads p, refusing a file over limit bytes.
func readCapped(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // a work-directory file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("affectedfn: %s: %w", p, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("affectedfn: %s is over %d bytes", p, limit)
	}
	return b, nil
}

// advisoryIDs lists the advisories prepared in the work directory.
func (w work) advisoryIDs() ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(string(w), "adv"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("affectedfn: %w", err)
	}
	var out []string
	for _, e := range ents {
		if _, err := os.Stat(filepath.Join(string(w), "adv", e.Name(), "prepare.json")); err == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// buildFeed gathers every record into the feed file.
func buildFeed(w work, now time.Time) ([]byte, int, error) {
	ids, err := w.advisoryIDs()
	if err != nil {
		return nil, 0, err
	}
	var records []secaffected.Record
	for _, id := range ids {
		var r secaffected.Record
		err := readJSON(w.record(id), &r)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		records = append(records, r)
	}
	if len(records) == 0 {
		return nil, 0, errors.New("affectedfn: no records yet")
	}
	b, err := secaffected.Encode(now.UTC().Format(time.RFC3339), records)
	return b, len(records), err
}

// checkPublish verifies dir/<kind>/manifest.json with the content-feed
// public key pubB64, checks the artifact's digest, and decodes the feed.
func checkPublish(dir, pubB64 string, now time.Time) (secaffected.Feed, content.Result, error) {
	pubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return secaffected.Feed{}, content.Result{}, errors.New("affectedfn check: -pub is not a base64 Ed25519 public key")
	}
	kdir := filepath.Join(dir, string(content.AffectedFunctions))
	env, err := readCapped(filepath.Join(kdir, "manifest.json"), content.MaxEnvelopeBytes)
	if err != nil {
		return secaffected.Feed{}, content.Result{}, err
	}
	res, err := content.Verify(content.VerifyInput{
		Envelope: env, Kind: content.AffectedFunctions,
		FeedKeys: []ed25519.PublicKey{ed25519.PublicKey(pubRaw)}, Now: now,
	})
	if err != nil {
		return secaffected.Feed{}, res, fmt.Errorf("affectedfn check: the manifest did not verify: %w", err)
	}
	entry, err := content.EntryFor(res.Manifest, secaffected.Artifact, "", "")
	if err != nil {
		return secaffected.Feed{}, res, fmt.Errorf("affectedfn check: %w", err)
	}
	data, err := readCapped(filepath.Join(kdir, secaffected.Artifact), secaffected.MaxArtifactBytes)
	if err != nil {
		return secaffected.Feed{}, res, err
	}
	if err := content.CheckArtifact(entry, data); err != nil {
		return secaffected.Feed{}, res, fmt.Errorf("affectedfn check: %w", err)
	}
	feed, err := secaffected.Decode(data)
	if err != nil {
		return secaffected.Feed{}, res, fmt.Errorf("affectedfn check: %w", err)
	}
	return feed, res, nil
}
