package superbased

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// policyfloor.go keeps the policy pull's version-replay floor on disk
// (finding L1c; contract 2.2 step 5): the last accepted version and content
// digest per organization and subject, so a restarted app cannot be served
// an older signed version than one it already accepted. The file sits next
// to the SDK-held credential file (<credential file>.policy-floor), is
// owner-only like it, and is shared by every SDK (the same JSON):
//
//	{"floors":{"<org_id>|<subject>":{"version":7,"digest":"<hex>"}}}
//
// A missing, unreadable or corrupt file is no floor; a write never lowers a
// floor already on disk.

const (
	policyFloorSuffix = ".policy-floor"
	policyFloorLimit  = 64 << 10
)

type policyFloorFile struct {
	Floors map[string]lastAccepted `json:"floors"`
}

// policyFloorPath is where the floor for the credential file at credPath
// lives ("" when there is no credential path).
func policyFloorPath(credPath string) string {
	if credPath == "" {
		return ""
	}
	return credPath + policyFloorSuffix
}

// policyFloorKey names a subject's floor within an organization.
func policyFloorKey(orgID, subject string) string { return orgID + "|" + subject }

// readPolicyFloors reads the floor file; nil on any problem.
func readPolicyFloors(path string) map[string]lastAccepted {
	if path == "" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > policyFloorLimit {
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the SDK's own file next to its credential file
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, policyFloorLimit+1))
	if err != nil || len(raw) > policyFloorLimit {
		return nil
	}
	var doc policyFloorFile
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return doc.Floors
}

// readPolicyFloor is the floor for key, nil when none is held.
func readPolicyFloor(path, key string) *lastAccepted {
	if la, ok := readPolicyFloors(path)[key]; ok && la.Version > 0 {
		return &la
	}
	return nil
}

// writePolicyFloor records la as key's floor: merged with the file's other
// keys, never lowering a higher floor already there, written to an
// owner-only temporary file and renamed over the old one.
func writePolicyFloor(path, key string, la lastAccepted) error {
	if path == "" {
		return nil
	}
	floors := readPolicyFloors(path)
	if floors == nil {
		floors = map[string]lastAccepted{}
	}
	if have, ok := floors[key]; ok && have.Version > la.Version {
		return nil
	}
	floors[key] = la
	raw, err := json.Marshal(policyFloorFile{Floors: floors})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	tmp := path + ".tmp-" + hex.EncodeToString(suffix[:])
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the SDK's own file
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
