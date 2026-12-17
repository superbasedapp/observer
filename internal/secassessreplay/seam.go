package secassessreplay

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// Seam is the dashboard's view of this box: the plain-value port
// (dashapi.Replay) the replay route reaches the machine through. ctx is the
// daemon-lifetime context a replay runs under. The dashboard package never
// imports this package; cmd (and the end-to-end check) hand it the seam.
func (b *Boxer) Seam(ctx context.Context) *dashapi.Replay {
	return &dashapi.Replay{
		Ctx: ctx,
		Platform: func(ctx context.Context) *dashapi.ReplayFailure {
			return seamFailure(b.Platform(ctx))
		},
		Start: func(ctx context.Context, spec dashapi.ReplaySpec) (dashapi.ReplayBox, *dashapi.ReplayFailure) {
			start := Spec{
				Workspace: spec.Workspace, Argv: spec.Argv, Cwd: spec.Cwd, Prepare: spec.Prepare, Port: spec.Port,
				ReadyWait: spec.ReadyWait, CopyMaxBytes: spec.CopyMaxBytes,
			}
			for _, m := range spec.More {
				start.More = append(start.More, App{Argv: m.Argv, Cwd: m.Cwd, Prepare: m.Prepare, Port: m.Port})
			}
			s, f := b.Start(ctx, start)
			if f != nil {
				return dashapi.ReplayBox{}, seamFailure(f)
			}
			return dashapi.ReplayBox{
				Mode: s.Mode(), ReadyMS: s.ReadyMS(), Close: s.Close,
				Do: func(ctx context.Context, r dashapi.ReplayRequest) (dashapi.ReplayAnswer, error) {
					a, err := s.Do(ctx, Request{Host: r.Host, Port: r.Port, Method: r.Method, Path: r.Path, Headers: r.Headers, Body: r.Body})
					if err != nil {
						return dashapi.ReplayAnswer{}, err
					}
					return dashapi.ReplayAnswer{Status: a.Status, Headers: a.Headers, Body: a.Body, BodyTruncated: a.BodyTruncated, MS: a.MS}, nil
				},
			}, nil
		},
	}
}

func seamFailure(f *Failure) *dashapi.ReplayFailure {
	if f == nil {
		return nil
	}
	return &dashapi.ReplayFailure{Code: f.Code, Detail: f.Detail}
}
