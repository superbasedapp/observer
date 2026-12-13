package entitlementwork

// SetWaitHook sets the hook Ensure runs when it finds the issuer's lock
// taken, just before it waits (tests only: it lets a test see that a second
// caller is waiting rather than signing).
func SetWaitHook(i *Issuer, f func()) { i.waitHook = f }
