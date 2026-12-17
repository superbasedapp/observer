//go:build linux || darwin

package peerproc

import (
	"github.com/marmutapp/superbased-observer/internal/callerid"
	"github.com/marmutapp/superbased-observer/internal/dashauth"
)

// peerFromEnd turns what a kernel table said about the client end into the
// owner check's answer.
func peerFromEnd(row callerid.EndRow, end callerid.ClientEnd, self dashauth.Account) dashauth.Peer {
	switch end {
	case callerid.EndOwned:
		acct := dashauth.UIDAccount(row.UID)
		return dashauth.Peer{Owner: dashauth.Classify(acct, self), Account: acct}
	case callerid.EndOwnerless:
		return dashauth.Peer{Cause: dashauth.CauseOwnerless, Detail: "the client end of the connection is owned by no account (its process closed it after sending)"}
	case callerid.EndForeign:
		return dashauth.Peer{Cause: dashauth.CauseForeign, Detail: "the client end of the connection is not in this kernel's TCP table (it is in another network stack, or was reset)"}
	}
	return dashauth.Peer{Cause: dashauth.CauseGone, Detail: "the connection is no longer in the kernel's TCP table"}
}
