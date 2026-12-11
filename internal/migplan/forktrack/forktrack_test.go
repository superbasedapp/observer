package forktrack

import (
	"strings"
	"testing"
	"testing/fstest"
)

func mapFS(names ...string) fstest.MapFS {
	out := fstest.MapFS{}
	for _, n := range names {
		out[n] = &fstest.MapFile{Data: []byte("SELECT 1;\n")}
	}
	return out
}

func TestSteps(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
		want  string // joined files, or the error substring after "err:"
	}{
		{"empty", nil, ""},
		{"contiguous", []string{"F002_b.sql", "F001_a.sql", "doc.txt"}, "F001_a.sql,F002_b.sql"},
		{"gap", []string{"F001_a.sql", "F003_c.sql"}, "err:want F002"},
		{"starts above one", []string{"F002_b.sql"}, "err:want F001"},
		{"repeat", []string{"F001_a.sql", "F001_b.sql"}, "err:want F002"},
		{"upstream-style name", []string{"262_x.sql"}, "err:not named"},
		{"bad name", []string{"F001_Bad.sql"}, "err:not named"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps, err := Steps(mapFS(tc.files...))
			if want, isErr := strings.CutPrefix(tc.want, "err:"); isErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("Steps = %v, %v; want error %q", steps, err, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range steps {
				got = append(got, s.File)
			}
			if strings.Join(got, ",") != tc.want {
				t.Fatalf("Steps = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestKeysAndRecords(t *testing.T) {
	if Key(3) != "fork_migration:3" {
		t.Fatal(Key(3))
	}
	for _, k := range []string{"fork_migration:0", "fork_migration:01", "fork_migration:x", "migration:3", "fork_migration_transition", "forkXmigration:3"} {
		if _, ok := ParseKey(k); ok {
			t.Errorf("ParseKey(%q) accepted", k)
		}
	}
	recs, err := Records(map[string]string{"fork_migration:1": "applied", "fork_migration:2": "adopted", "migration:262": "applied", TransitionKey: "262->F001", "version": "261"})
	if err != nil || len(recs) != 2 || recs[1] != RecordApplied || recs[2] != RecordAdopted {
		t.Fatalf("Records = %v, %v", recs, err)
	}
	if _, err := Records(map[string]string{"fork_migration:1": "done"}); err == nil {
		t.Fatal("Records accepted an invalid value")
	}
	steps := []Step{{1, "F001_a.sql"}, {2, "F002_b.sql"}, {3, "F003_c.sql"}}
	p := Pending(steps, map[int]string{1: RecordApplied, 3: RecordApplied, 9: RecordApplied})
	if len(p) != 1 || p[0].Number != 2 {
		t.Fatalf("Pending = %v", p)
	}
}

func TestTransitionPlan(t *testing.T) {
	tr := Transition{Base: 261, Moves: []Move{{From: 262, To: 1}, {From: 263, To: 2}}}
	if tr.Max() != 263 {
		t.Fatal(tr.Max())
	}
	for _, tc := range []struct {
		name        string
		version     int
		steps       map[int]string
		moved       int
		wantVersion int // 0: no version write
	}{
		{"nothing recorded", 261, map[int]string{261: "applied"}, 0, 0},
		{"deployed store", 263, map[int]string{261: "applied", 262: "applied", 263: "applied"}, 2, 261},
		{"interrupted at 262", 262, map[int]string{262: "applied"}, 1, 261},
		{"plain upstream ran later steps", 270, map[int]string{262: "applied", 263: "applied", 270: "applied"}, 2, 0},
		{"adopted record keeps its value", 263, map[int]string{262: "adopted", 263: "applied"}, 2, 261},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tr.Plan(tc.version, tc.steps)
			if len(p.Moved) != tc.moved {
				t.Fatalf("moved = %v, want %d", p.Moved, tc.moved)
			}
			for _, mv := range p.Moved {
				if p.Records[mv.To] != tc.steps[mv.From] {
					t.Errorf("record F%03d = %q, want %q", mv.To, p.Records[mv.To], tc.steps[mv.From])
				}
			}
			if tc.wantVersion == 0 && p.WriteVersion || tc.wantVersion != 0 && (!p.WriteVersion || p.Version != tc.wantVersion) {
				t.Errorf("version write = %v %d, want %d", p.WriteVersion, p.Version, tc.wantVersion)
			}
		})
	}
	if got := tr.Describe(tr.Moves); got != "262->F001,263->F002" {
		t.Fatal(got)
	}
}
