package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
	"github.com/marmutapp/superbased-observer/internal/update/content"
)

// affectedfn.go is the `vendorsign affectedfn` verb, the publisher of the
// security.affected_functions content kind (security gap closure plan
// section 3, S6). It reads the feed file scripts/affectedfn writes (local
// files only), checks it with secaffected.Decode (schema, every record,
// the sources credited), re-encodes it canonically and publishes it as one
// artifact signed with the content-feed key through the shared small-feed
// path (feedsingle.go). Nothing publishes it yet: the publisher's schedule
// and the node's matcher are later waves.

const (
	// affectedFnSourceURL is where the derived lists' upstream advisories
	// are published (the OSV export of both databases).
	affectedFnSourceURL = "https://osv-vulnerabilities.storage.googleapis.com/"
	// affectedFnMaxInput caps the feed file.
	affectedFnMaxInput = secaffected.MaxArtifactBytes
)

// affectedFnSource is the entry's source statement: the credited databases
// by name and licence, and what was changed. Names are a plain source
// statement, never a logo or a claim of endorsement.
func affectedFnSource() (source, license string) {
	var names, lics []string
	seen := map[string]bool{}
	for _, s := range secaffected.Sources() {
		names = append(names, s.Name+" ("+s.URL+")")
		if !seen[s.License] {
			seen[s.License] = true
			lics = append(lics, s.License)
		}
	}
	return "Affected functions derived by superbased from the " + strings.Join(names, " and ") +
		", each under " + strings.Join(lics, ", ") + "; changed from the originals", strings.Join(lics, " AND ")
}

func runAffectedFn(args []string, out *os.File) error {
	fs := flag.NewFlagSet("affectedfn", flag.ContinueOnError)
	in := fs.String("in", "", "the feed file scripts/affectedfn wrote (affected-functions.json)")
	src := fs.String("source-url", affectedFnSourceURL, "the https URL the advisories were read from")
	done := singleFeedFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("vendorsign affectedfn: -key, -in, -state and -out are required")
	}
	o, err := done("affectedfn")
	if err != nil {
		return err
	}
	if err := checkSourceURL("affectedfn", *src); err != nil {
		return err
	}
	raw, err := readInputFile("affectedfn", *in, affectedFnMaxInput)
	if err != nil {
		return err
	}
	feed, err := secaffected.Decode(raw)
	if err != nil {
		return fmt.Errorf("vendorsign affectedfn: %s: %w", *in, err)
	}
	data, err := secaffected.Encode(feed.GeneratedAt, feed.Records)
	if err != nil {
		return fmt.Errorf("vendorsign affectedfn: %s: %w", *in, err)
	}
	source, license := affectedFnSource()
	res, err := publishSingleFeed(o, "affectedfn", content.AffectedFunctions, []singleFeedArtifact{{
		name: secaffected.Artifact, data: data, version: feed.GeneratedAt,
		source: source, license: license, object: *src,
	}})
	if err != nil {
		return err
	}
	printSingleFeed(out, "affectedfn", res, []string{
		fmt.Sprintf("%d records, %s %d bytes", len(feed.Records), secaffected.Artifact, len(data)),
	})
	return nil
}
