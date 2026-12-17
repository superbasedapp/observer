package secassess

import (
	"slices"
	"strings"
)

// runtier.go decides the network tier a run's box really gets (F8). A machine
// left on the default tier, internet, used to refuse every assessment that needs
// a confined box and send the person to set the whole machine to proxy only.
// The box can narrow for itself instead: the run starts its own box on proxy
// only and the machine's setting stays as it is. One ordered table decides it,
// so the verdict, the plan, the launch and everything that reads "the tier of
// this run" (the confinement rules, the backends' capture level, the secret
// mode, the preflight, the recording, the stored run, the isolation record)
// read the same answer and never the machine's setting by accident.

// NarrowProxyOnly is the one value a launch carries to say "start this run's box
// on proxy only": the closed value of the narrowing, which can only narrow
// internet (sandbox.NarrowedEgress holds the other half of the table).
const NarrowProxyOnly = confinedTier

// TierNarrowedWords is the one line a plan and a run say when its box was
// narrowed for itself. It names no setting to change: nothing has to be.
const TierNarrowedWords = "This run's box reaches only the model connection. Your sandbox network setting stays as it is."

// RunTier is the tier a run's box really gets and how it got there.
type RunTier struct {
	// Live is the tier of the box: the machine's own, or proxy_only when the run
	// narrows it for itself. "" is the machine's default, internet.
	Live string
	// Relaxed: the person's tick keeps the wider tier for this run (plan section
	// 13.9), with the box's hosts narrowed to a list.
	Relaxed bool
	// Narrowed: the box starts on proxy_only while the machine's setting is
	// internet and stays as it is.
	Narrowed bool
}

// runTierRow is one row of the table that decides the tier of a run's box. The
// first row whose when holds decides.
type runTierRow struct {
	ID   string
	when func(k Kind, f Facts, r Request) bool
	got  func(f Facts) RunTier
}

// machineIsInternet reads the machine's tier, with the empty tier as internet.
func machineIsInternet(f Facts) bool { return f.Tier == "" || f.Tier == "internet" }

// runTierRows is THE table, walked top-down, one test row each.
var runTierRows = []runTierRow{
	{
		// A kind that is not confined by its sandbox has no confined tier to judge.
		ID: "N1", when: func(k Kind, _ Facts, _ Request) bool { return !needsSandbox(k) },
		got: func(f Facts) RunTier { return RunTier{Live: f.Tier} },
	},
	{
		// The machine is already confined: nothing to change.
		ID: "N2", when: func(_ Kind, f Facts, _ Request) bool { return f.Tier == confinedTier },
		got: func(Facts) RunTier { return RunTier{Live: confinedTier} },
	},
	{
		// The person's tick keeps the wider tier, when the caller's consent route
		// is self and the live facts hold (the host list is narrowed): without all
		// three it is the next rows' turn, never a wider run.
		ID: "N3", when: func(_ Kind, f Facts, r Request) bool {
			return r.TierRelax && f.TierRelaxOK && machineIsInternet(f) && f.TierRelax.Narrowed()
		},
		got: func(Facts) RunTier { return RunTier{Live: "internet", Relaxed: true} },
	},
	{
		// The machine is on internet and a backend can start this run's box on
		// proxy only: the run narrows itself.
		ID: "N4", when: func(_ Kind, f Facts, r Request) bool { return machineIsInternet(f) && narrowingBackend(f, r) },
		got: func(Facts) RunTier { return RunTier{Live: confinedTier, Narrowed: true} },
	},
	{
		// Anything else keeps the machine's tier, and rule E8 refuses it.
		ID: "N5", when: func(Kind, Facts, Request) bool { return true },
		got: func(f Facts) RunTier { return RunTier{Live: f.Tier} },
	},
}

// RunTierOf is the tier the box of a run of kind k really gets on a machine
// with facts f, for request r.
func RunTierOf(k Kind, f Facts, r Request) RunTier {
	for _, row := range runTierRows {
		if row.when(k, f, r) {
			return row.got(f)
		}
	}
	return RunTier{Live: f.Tier}
}

// RunTierIDs returns the ids of the table's rows in order (for the tests).
func RunTierIDs() []string {
	out := make([]string, 0, len(runTierRows))
	for _, row := range runTierRows {
		out = append(out, row.ID)
	}
	return out
}

// Tier is the tier a plan or a stored run reads for this run: the box's own.
func (t RunTier) Tier() string { return t.Live }

// narrowingBackend says some backend the request would pick can start a run on
// proxy only for itself and can run this assessment there. The request's own
// backend choice narrows the set; Automatic (or none) takes any.
func narrowingBackend(f Facts, r Request) bool {
	choice := backendChoice(r)
	narrowed := RunTier{Live: confinedTier, Narrowed: true}
	return slices.ContainsFunc(f.Backends, func(b BackendFact) bool {
		return (choice == "" || b.ID == choice) && backendWhyNot(b, narrowed) == ""
	})
}

// backendChoice is the backend id a request names, "" for none or Automatic.
func backendChoice(r Request) string {
	c := strings.TrimSpace(r.Backend)
	if c == "auto" {
		return ""
	}
	return c
}

// notNarrowableWords adds, to the sentence that refuses the internet tier, why
// the run could not narrow itself when the person named a backend that cannot
// (F8): the refusal is the one a machine with no such backend always got, with
// the reason a named backend adds. "" for Automatic, or a backend that can.
func notNarrowableWords(f Facts, r Request, tier string) string {
	if tier != "internet" {
		return ""
	}
	choice := backendChoice(r)
	if choice == "" {
		return ""
	}
	for _, b := range f.Backends {
		if b.ID == choice && !b.NarrowsTier {
			return " " + backendName(b) + " cannot start one run on a narrower network than the machine's setting, so it needs the setting itself."
		}
	}
	return ""
}
