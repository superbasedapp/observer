package secassessapi

import "github.com/marmutapp/superbased-observer/internal/secassess"

// stopSentences are the sentences of the reasons an API access test run ends, in
// plain words. They say what ended the run and what the rest of the list reads
// as: an operation the run did not reach is "not checked", never clear.
var stopSentences = map[string]string{ //nolint:gosec // G101: the name matches the credential pattern only through the letters "pS" of "stopSentences"; every value is a fixed sentence, never a credential
	secassess.StopCompleted:         "Every operation in the file was gone through as far as the saved accounts allow.",
	secassess.StopBudget:            "The request limit ended the run. The operations it did not reach read \"not checked\", never clear. Raise the limit in Settings to go further.",
	secassess.StopCancelled:         "You stopped the run. The checks made so far are kept; the rest read \"not checked\".",
	secassess.StopTargetUnreachable: "The app could not be reached several times in a row, so the run stopped. Check that it is running at the address you gave. The operations it did not reach read \"not checked\".",
	secassess.StopDaemonStopped:     "superbased stopped while the run was going. What was recorded so far is kept; the rest reads \"not checked\".",
}

// StopSentence returns the sentence of a stop reason, or "" for one this kind
// never ends with.
func StopSentence(reason string) string { return stopSentences[reason] }
