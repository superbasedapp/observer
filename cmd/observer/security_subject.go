//go:build !sbo_omit_security

package main

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secscan"
	"github.com/marmutapp/superbased-observer/internal/secsubject"
	"github.com/marmutapp/superbased-observer/internal/secsvc"
)

// security_subject.go records the scans whose findings are about something
// that is not a repository (lane T0) through the one seam,
// secsvc.RecordSubjectRun.

// recordImageRun records an image scan under its key ("image:<digest>")
// as an image subject named after the file or folder the person scanned.
// partOf is how the run's parts are read (the caller's, which links the
// dependency checks).
func recordImageRun(ctx context.Context, st secsvc.SubjectRunStore, key, in string, res secscan.Result, started time.Time, partOf secsvc.PartOf) error {
	sub := secsubject.Subject{
		Kind:     secsubject.KindImage,
		ID:       strings.TrimPrefix(key, string(secsubject.KindImage)+":"),
		Label:    filepath.Base(in),
		Settings: map[string]string{"path": in},
	}
	_, err := secsvc.RecordSubjectRun(ctx, st, sub, res, started, time.Since(started), securityRT.notify, partOf)
	return err
}
