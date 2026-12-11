package credits

import "fmt"

// SeqOutcome is what a numbered usage batch is.
type SeqOutcome int

// The outcomes of a usage batch.
const (
	SeqAccept SeqOutcome = iota
	SeqDuplicate
	SeqConflict
	SeqGap
	SeqBad
)

// SeqDecide decides a client's usage batch seq against the last accepted
// one (0 when none) and, for a seq already accepted, the body hash kept for
// it ("" when it was pruned: then any body is a duplicate, as the batch was
// accepted once). The refusal carries the next expected batch.
func SeqDecide(seq, last int64, keptHash, bodyHash string) (SeqOutcome, *Refusal) {
	expect := last + 1
	switch {
	case seq < 1:
		return SeqBad, &Refusal{Status: statusBadRequest, Code: "bad_request", Msg: "seq must be 1 or more", Expect: expect}
	case seq == expect:
		return SeqAccept, nil
	case seq > expect:
		return SeqGap, &Refusal{
			Status: statusConflict, Code: "seq_gap", Expect: expect,
			Msg: fmt.Sprintf("batch %d is past the next expected batch %d: resend from there", seq, expect),
		}
	case keptHash != "" && keptHash != bodyHash:
		return SeqConflict, &Refusal{
			Status: statusConflict, Code: "seq_conflict", Expect: expect,
			Msg: fmt.Sprintf("batch %d was received with a different body", seq),
		}
	}
	return SeqDuplicate, nil
}
