package autoroute

import (
	"fmt"
	"strings"
)

// Task is one item of a task set: what is sent and what the judge reads.
type Task struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Prompt   string `json:"prompt"`
	// Difficulty in [0, 1) is a synthetic task's scripted hardness; a real
	// task set leaves it 0 and its judge ignores it.
	Difficulty float64 `json:"difficulty,omitempty"`
	// Expected is the reference answer, when the task set has one.
	Expected string `json:"expected,omitempty"`
}

// TaskSet is the task-set adapter: the T16 / D2 harness reads tasks only
// through it. RouterArena's format would sit behind an adapter named
// RouterArenaName; that adapter is not built (plan decision D-24, the
// RouterArena licence, is not taken, and nothing is downloaded or
// vendored). Synthetic is the only adapter in the repository.
type TaskSet interface {
	// Name is the set's identity in every output ("synthetic",
	// "routerarena", ...). A T16 verdict is given only when it is
	// RouterArenaName.
	Name() string
	// Licence states where the tasks come from and on what terms.
	Licence() string
	// Tasks lists the set, in a fixed order.
	Tasks() ([]Task, error)
}

// RouterArenaName is the one task-set name T16 is compared on.
const RouterArenaName = "routerarena"

// Synthetic is the in-repo task set: N tasks, each "easy" or "hard" with a
// scripted difficulty ("easy" in [0, 0.5), "hard" in [0.5, 1)), all derived
// from Seed. It proves the plumbing against the mock; its success rates
// mean nothing about any model.
type Synthetic struct {
	N    int
	Seed uint64
	// HardShare is the share of hard tasks (default 0.5).
	HardShare float64
}

// Name is "synthetic".
func (s Synthetic) Name() string { return "synthetic" }

// Licence says the set is generated in-repo.
func (s Synthetic) Licence() string {
	return "generated in-repo from a seed (no dataset is downloaded or vendored)"
}

// Tasks generates the set.
func (s Synthetic) Tasks() ([]Task, error) {
	if s.N <= 0 {
		return nil, fmt.Errorf("autoroute: synthetic task set needs N > 0")
	}
	share := s.HardShare
	if share <= 0 || share > 1 {
		share = 0.5
	}
	out := make([]Task, 0, s.N)
	for i := 0; i < s.N; i++ {
		h := splitmix(s.Seed + uint64(i)*0x9E3779B97F4A7C15)
		u := float64(h>>11) / float64(1<<53)
		v := float64(splitmix(h)>>11) / float64(1<<53)
		cat, diff := "easy", v*0.5
		if u < share {
			cat, diff = "hard", 0.5+v*0.5
		}
		id := fmt.Sprintf("syn-%04d", i)
		out = append(out, Task{
			ID: id, Category: cat, Difficulty: diff,
			Prompt: fmt.Sprintf("gwbench synthetic task %s (category %s): reply with one short sentence about %s.", id, cat, topics[int(h%uint64(len(topics)))]),
		})
	}
	return out, nil
}

var topics = []string{"rivers", "prime numbers", "bridges", "tides", "compilers", "maps", "clocks", "seeds"}

// CategoryOf reads the "(category X)" tag a synthetic prompt carries, or "".
// The stand-in gateway's category objective uses it.
func CategoryOf(prompt string) string {
	_, rest, ok := strings.Cut(prompt, "(category ")
	if !ok {
		return ""
	}
	cat, _, ok := strings.Cut(rest, ")")
	if !ok {
		return ""
	}
	return cat
}

// Answer is what an arm returned for one task.
type Answer struct {
	Model  string `json:"model"`
	Status int    `json:"status"`
	OK     bool   `json:"ok"`
	Text   string `json:"-"`
}

// Judge scores one answer.
type Judge interface {
	Name() string
	Pass(t Task, a Answer) bool
}

// ScriptedJudge passes an answer when the call succeeded and the task's
// scripted difficulty is below the serving model's scripted skill. It reads
// no text: it proves the plumbing (which model served which task, and the
// success interval), nothing about any model.
type ScriptedJudge struct {
	Skill map[string]float64
}

// Name is "scripted".
func (j ScriptedJudge) Name() string { return "scripted (difficulty < skill of the serving model)" }

// Pass applies the script.
func (j ScriptedJudge) Pass(t Task, a Answer) bool {
	if !a.OK {
		return false
	}
	s, ok := j.Skill[a.Model]
	return ok && t.Difficulty < s
}

func splitmix(x uint64) uint64 {
	x += 0x9E3779B97F4A7C15
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	return x ^ (x >> 31)
}
