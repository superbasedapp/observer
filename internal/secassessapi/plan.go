package secassessapi

// The words of a planned check: what the test would do with it as set up now.
const (
	// WillRun: the check is made.
	WillRun = "run"
	// WillTick: a call that changes data, skipped until the person ticks.
	WillTick = "needs_tick"
	// WillPublic: the file declares no login, so there is nothing to check.
	WillPublic = "public"
	// WillNotApplicable: the check does not apply to this kind of call.
	WillNotApplicable = "not_applicable"
	// WillAccounts: an account the check needs is missing.
	WillAccounts = "needs_accounts"
	// WillRecord: the record id the check needs is missing.
	WillRecord = "needs_record_id"
	// WillUnsendable: the file does not give the call enough to send it.
	WillUnsendable = "unsendable"
)

// CheckPlan is one planned check of one operation.
type CheckPlan struct {
	Check string `json:"check"`
	Will  string `json:"will"`
	Words string `json:"words,omitempty"`
}

// OpPlan is what a test would do with one operation under the current setup,
// shown before the start so a person sees what is missing.
type OpPlan struct {
	ID      string `json:"id"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Summary string `json:"summary,omitempty"`
	// Safe says the method only reads (GET, HEAD, OPTIONS).
	Safe    bool `json:"safe"`
	Secured bool `json:"secured"`
	Admin   bool `json:"admin"`
	// RecordParam is the path parameter of a read of one record, the one the
	// person's record id replaces; RecordExample is the file's own example for it
	// ("" when the file gives none, or only a placeholder), RecordID the id the
	// person gave.
	RecordParam   string      `json:"record_param,omitempty"`
	RecordExample string      `json:"record_example,omitempty"`
	RecordID      string      `json:"record_id,omitempty"`
	Checks        []CheckPlan `json:"checks"`
}

// PlanOps plans every operation of the input. It decides with the same rules Run
// does (bolaCandidate, recordIDOf, the account check), and sends nothing.
func PlanOps(in Input) []OpPlan {
	out := make([]OpPlan, 0, len(in.Spec.Ops))
	for _, op := range in.Spec.Ops {
		p := OpPlan{ID: op.ID, Method: op.Method, Path: op.Path, Summary: op.Summary, Safe: op.Safe(), Secured: op.Secured, Admin: op.Admin}
		rec, recWhy, fromExample := recordIDOf(in, op)
		if bolaCandidate(op) {
			p.RecordParam = op.PathParams[0].Name
			if pp := op.PathParams[0]; pp.Have && !pp.Guessed {
				p.RecordExample = pp.Value
			}
			p.RecordID = in.RecordIDs[op.ID]
		}
		has := func(slot string) bool { a, ok := in.Accounts[slot]; return ok && a.Label != "" }
		switch {
		case !op.Safe() && !in.AllowChange:
			p.Checks = []CheckPlan{{CheckAll, WillTick, SkippedWords}}
		case !op.Secured:
			w := "The file declares no login for this operation, so there is nothing to check."
			p.Checks = []CheckPlan{{CheckNoLogin, WillPublic, w}, {CheckBOLA, WillPublic, w}, {CheckBFLA, WillPublic, w}}
		default:
			p.Checks = []CheckPlan{planNoLogin(in, op, rec), planBOLA(op, rec, recWhy, fromExample, has), planBFLA(in, op, rec, has)}
		}
		out = append(out, p)
	}
	return out
}

// sendable is the plain reason a call cannot be sent as the file gives it, or "".
func sendable(in Input, op Op, rec string) string {
	r := &runner{in: in}
	return r.why(op, r.path(op, rec))
}

func planNoLogin(in Input, op Op, rec string) CheckPlan {
	if w := sendable(in, op, rec); w != "" {
		return CheckPlan{CheckNoLogin, WillUnsendable, w}
	}
	return CheckPlan{CheckNoLogin, WillRun, ""}
}

func planBOLA(op Op, rec, recWhy string, fromExample bool, has func(string) bool) CheckPlan {
	switch {
	case !bolaCandidate(op):
		return CheckPlan{CheckBOLA, WillNotApplicable, "This is not a read of one record named in the path, so the record-ownership check does not apply."}
	case rec == "":
		return CheckPlan{CheckBOLA, WillRecord, recWhy}
	case !has(SlotA) || !has(SlotB):
		return CheckPlan{CheckBOLA, WillAccounts, "This check needs two ordinary accounts, a and b. Add the missing one."}
	case fromExample:
		return CheckPlan{CheckBOLA, WillRun, "No record id was given, so the example in the file is used, and the result says so. An id of a record of account b is better."}
	}
	return CheckPlan{CheckBOLA, WillRun, ""}
}

func planBFLA(in Input, op Op, rec string, has func(string) bool) CheckPlan {
	switch {
	case !op.Admin:
		return CheckPlan{CheckBFLA, WillNotApplicable, "The file does not name this an admin operation (no admin in its path, tags or scopes), so the admin check does not apply."}
	case !has(SlotA):
		return CheckPlan{CheckBFLA, WillAccounts, "This check needs an ordinary account, a. Add it."}
	case op.Safe() && !has(SlotAdmin):
		return CheckPlan{CheckBFLA, WillAccounts, "This check needs an admin account to compare with. Add one."}
	}
	if w := sendable(in, op, rec); w != "" {
		return CheckPlan{CheckBFLA, WillUnsendable, w}
	}
	return CheckPlan{CheckBFLA, WillRun, ""}
}
