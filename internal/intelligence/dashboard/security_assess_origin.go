//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"net/url"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessclose"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// Which assessment run found a finding (F6). The findings the assessments'
// own import recorded carry Observer's title and the rule pack
// secfinding.AssessmentPack; which run they came from is read from the run
// records by the one rule the close path already uses
// (securityAssessImportedPlaces: the run's derivation, its local keys), so
// there is no second matching rule and nothing new is stored. A run that saw
// the same finding again is the newest one that holds its key.

// securityFindingAssessmentJS is the drawer's answer: the assessment run that
// found the finding, newest first, and the finding's id in that run's result.
type securityFindingAssessmentJS struct {
	// Run is the run's id; Kind its kind id and KindTitle the card's title.
	Run       string `json:"run"`
	Kind      string `json:"kind"`
	KindTitle string `json:"kind_title"`
	// Maker says who made the run (secassess.Maker): "agent" or "observer".
	Maker string `json:"maker"`
	// At is when the run's findings were imported (RFC3339).
	At string `json:"at"`
	// Item is the finding's id in the run's result, where the run's own view
	// shows its requests, Replay and Close.
	Item string `json:"item"`
}

// securityAssessRunPlaces is where each finding of an imported run stands in
// findings, from the run's stored model; nil for a run that was not imported
// from a model.
func securityAssessRunPlaces(side *secassesssvc.SideData, run secassesssvc.Run) map[string]secassessclose.Place {
	if run.Import == nil {
		return nil
	}
	rec, ok := secassesssvc.ReadModel(side, run.ID)
	if !ok {
		return nil
	}
	return securityAssessImportedPlaces(run, rec)
}

// securityAssessOrigin finds the newest run of the finding's project whose
// imported findings hold the finding's row; nil for any finding the
// assessments' own import did not record, and for one no run record still
// explains (its run was deleted).
func (s *Server) securityAssessOrigin(f secfinding.Finding) *securityFindingAssessmentJS {
	if f.Rule.Pack != secfinding.AssessmentPack || s.opts.DBPath == "" {
		return nil
	}
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	for _, run := range runs.Recent(1 << 12) {
		if run.ProjectRootHash != f.Project.RootHash {
			continue
		}
		for item, p := range securityAssessRunPlaces(runs.Side(), run) {
			if p.Key != f.LocalKey && !(p.RuleID == f.Rule.ID && p.Path == f.Location.RelPath && p.Line == f.Location.StartLine) {
				continue
			}
			k, _ := secassess.KindByID(run.Kind)
			out := &securityFindingAssessmentJS{Run: run.ID, Kind: run.Kind, KindTitle: k.Title, Maker: string(k.Maker()), Item: item}
			if run.Import != nil {
				out.At = run.Import.At.UTC().Format("2006-01-02T15:04:05Z07:00")
			}
			return out
		}
	}
	return nil
}

// securityFindingsFilterOf is securityFindingsFilter for a request: when the
// search text is exactly the id of an assessment run ("See these findings" on
// the run), the list is that run's findings, named by the keys of the run's own
// derivation, and not the rows whose text holds the id. A run that is gone, or
// was not imported from a model, keeps the text search it always had.
func (s *Server) securityFindingsFilterOf(_ context.Context, q url.Values) store.SecFindingFilter {
	f := securityFindingsFilter(q)
	id := strings.TrimSpace(q.Get("q"))
	if id == "" || s.opts.DBPath == "" || !secassess.ValidRunID(id) {
		return f
	}
	runs := secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath))
	run, ok := runs.Get(id)
	if !ok {
		return f
	}
	places := securityAssessRunPlaces(runs.Side(), run)
	if places == nil {
		return f
	}
	f.Query, f.OnlyLocalKeys = "", true
	f.LocalKeys = make([]string, 0, len(places))
	for _, p := range places {
		f.LocalKeys = append(f.LocalKeys, p.Key)
	}
	return f
}
