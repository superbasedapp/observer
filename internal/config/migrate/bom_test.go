package migrate

import (
	"strconv"
	"strings"
	"testing"
)

// tableAt walks m down path and returns the table there, nil when any
// segment is missing.
func tableAt(m map[string]any, path ...string) map[string]any {
	for _, seg := range path {
		next, _ := m[seg].(map[string]any)
		if next == nil {
			return nil
		}
		m = next
	}
	return m
}

// bomStepCases is one row per registry step: a table holding the step's
// pending edit, which the BOM tests put on the file's first line, and a
// check of the decoded result.
var bomStepCases = []struct {
	step  int
	table string
	check func(t *testing.T, m map[string]any)
}{
	{1, "[compression.code_graph]\nenabled = true\nauto_index = false\n", func(t *testing.T, m map[string]any) {
		if m["compression"] != nil || tableAt(m, "codeintel")["enabled"] != true || tableAt(m, "codeintel", "index")["on_start"] != false {
			t.Errorf("step 1: want codeintel.enabled=true, codeintel.index.on_start=false and no [compression]: %v", m)
		}
	}},
	{2, "[org_client.share]\nobs_summary = true\n", func(t *testing.T, m map[string]any) {
		share := tableAt(m, "org_client", "share")
		if share["obs_summary"] != nil || tableAt(share, "obs")["summary"] != true {
			t.Errorf("step 2: want org_client.share.obs.summary=true only: %v", share)
		}
	}},
	{3, "[codeintel.index]\ndisk_budget_mb = 100\non_start = true\n", func(t *testing.T, m map[string]any) {
		idx := tableAt(m, "codeintel", "index")
		if idx["disk_budget_mb"] != nil || idx["on_start"] != true {
			t.Errorf("step 3: want disk_budget_mb gone and on_start kept: %v", idx)
		}
	}},
	{4, "[compression.code_graph]\nenabled = true\n", func(t *testing.T, m map[string]any) {
		if m["compression"] != nil {
			t.Errorf("step 4: want [compression.code_graph] gone: %v", m)
		}
	}},
	{5, "[org_client.share]\nobs_traces = true\n", func(t *testing.T, m map[string]any) {
		share := tableAt(m, "org_client", "share")
		if share["obs_traces"] != nil || tableAt(share, "obs")["traces"] != true {
			t.Errorf("step 5: want org_client.share.obs.traces=true only: %v", share)
		}
	}},
	{6, "[aggregate_share]\nenabled = false\nendpoint = \"https://example.invalid\"\n", func(t *testing.T, m map[string]any) {
		if m["aggregate_share"] != nil {
			t.Errorf("step 6: want [aggregate_share] gone: %v", m)
		}
	}},
	{7, "[components]\ndistro = \"developer\"\nadd = [\"egress.aggregate-share\", \"codeintel\"]\n", func(t *testing.T, m map[string]any) {
		if got := strs(tableAt(m, "components")["add"]); strings.Join(got, ",") != "codeintel" {
			t.Errorf("step 7: want add = [codeintel], got %v", got)
		}
	}},
}

// TestApply_BOM pins v1.49.2 R3-S1 on every step: a file that starts
// with a UTF-8 byte order mark (Windows Notepad, PowerShell 5.1) migrates
// exactly like the same file without one, and keeps the mark. The step's
// table sits on the first line, right after the mark, with the version
// stamp either after it or before it on that first line (where the mark
// used to hide the [observer] header, so a second one was appended and
// the result never loaded). LF and CRLF files both.
func TestApply_BOM(t *testing.T) {
	for _, c := range bomStepCases {
		stamp := "[observer]\nconfig_version = " + strconv.Itoa(c.step-1) + "\n"
		layouts := map[string]string{
			"table first":    c.table + "\n" + stamp,
			"observer first": stamp + "\n" + c.table,
		}
		for name, body := range layouts {
			for _, eol := range []string{"\n", "\r\n"} {
				plain := strings.ReplaceAll(body, "\n", eol)
				t.Run("step "+strconv.Itoa(c.step)+"/"+name+"/"+strconv.Quote(eol), func(t *testing.T) {
					want, err := Apply(plain)
					if err != nil || !want.Migrated || want.Skipped {
						t.Fatalf("fixture: the file without a mark must migrate: %+v, %v", want, err)
					}
					got, err := Apply(utf8BOM + plain)
					if err != nil {
						t.Fatalf("Apply: %v", err)
					}
					if got.Text != utf8BOM+want.Text {
						t.Fatalf("want the result without a mark, with the mark in front:\n%q\ngot:\n%q", utf8BOM+want.Text, got.Text)
					}
					if !got.Migrated || got.Skipped || got.FromVersion != c.step-1 || got.ToVersion != LatestVersion() || len(got.Changes) != len(want.Changes) {
						t.Errorf("want Migrated %d -> %d with %d changes, got %+v", c.step-1, LatestVersion(), len(want.Changes), got)
					}
					if strings.Count(got.Text, utf8BOM) != 1 || strings.Count(got.Text, "[observer]") != 1 {
						t.Errorf("want one mark and one [observer] table:\n%q", got.Text)
					}
					m := mustValidTOML(t, got.Text)
					if v := tableAt(m, "observer")["config_version"]; v != int64(LatestVersion()) {
						t.Errorf("config_version = %v, want %d", v, LatestVersion())
					}
					c.check(t, m)
					if eol == "\r\n" {
						for _, l := range strings.SplitAfter(got.Text, "\n") {
							if strings.HasSuffix(l, "\n") && !strings.HasSuffix(l, "\r\n") {
								t.Errorf("line %q lost its CRLF ending in:\n%q", l, got.Text)
							}
						}
					}
					again, err := Apply(got.Text)
					if err != nil || again.Migrated || again.Text != got.Text {
						t.Errorf("a second run must change nothing: %+v, %v", again, err)
					}
				})
			}
		}
	}
}

// TestApply_BOM_Step7ComponentsOnTheFirstLine: an unstamped file whose
// first line, after the mark, is the [components] header. Step 7 drops
// the retired id, one [observer] table is added with the stamp, and the
// mark stays in front; where the id is the block's only selection the
// file is left byte for byte as it is.
func TestApply_BOM_Step7ComponentsOnTheFirstLine(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		in := utf8BOM + strings.ReplaceAll("[components]\nadd = [\"egress.aggregate-share\", \"codeintel\"]\nremove = [\"egress.aggregate-share\"]\n", "\n", eol)
		res, err := Apply(in)
		if err != nil || !res.Migrated || res.Skipped {
			t.Fatalf("%q: want Migrated, got %+v, %v", eol, res, err)
		}
		if !strings.HasPrefix(res.Text, utf8BOM+"[components]"+eol) || strings.Count(res.Text, utf8BOM) != 1 || strings.Count(res.Text, "[observer]") != 1 {
			t.Errorf("%q: want the mark kept once, [components] still first and one [observer]:\n%q", eol, res.Text)
		}
		c := componentsOf(t, res.Text)
		if got := strs(c["add"]); strings.Join(got, ",") != "codeintel" || c["remove"] != nil {
			t.Errorf("%q: want add = [codeintel] and no remove, got %v", eol, c)
		}

		sole := utf8BOM + strings.ReplaceAll("[components]\nadd = [\"egress.aggregate-share\"]\n", "\n", eol)
		res, err = Apply(sole)
		if err != nil || res.Migrated || res.Skipped || res.Text != sole {
			t.Errorf("%q: a sole selection must leave the file as it is: %+v, %v", eol, res, err)
		}
	}
}

// TestApply_BOMOnly: a file that holds the mark and nothing else, or the
// mark and a current file, is not rewritten.
func TestApply_BOMOnly(t *testing.T) {
	for _, in := range []string{
		utf8BOM,
		utf8BOM + "\n",
		utf8BOM + "[observer]\nconfig_version = 7\n",
		utf8BOM + "[observer]\r\nconfig_version = 7\r\n",
	} {
		res, err := Apply(in)
		if err != nil || res.Migrated || res.Skipped || res.Text != in {
			t.Errorf("%q: want no change, got %+v, %v", in, res, err)
		}
	}
}
