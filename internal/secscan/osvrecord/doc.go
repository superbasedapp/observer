// Package osvrecord keeps OSV advisory records readable by the reader
// Observer ships.
//
// osv-scalibr's local matcher (enricher/vulnmatch/osvlocal, loadZipFile)
// reads each record of an export with a strict protojson.Unmarshal into the
// pinned osv-schema binding and silently skips a record it cannot read. OSV
// records gained a field that binding does not know (severity[].source, for
// example {"type":"Ubuntu","score":"medium","source":"SELF"}), so whole
// release files read as nearly empty and a scan of an affected host read
// "clean".
//
// This package is the one place that answers "can the pinned reader read
// this record?" (Check) and that turns a record it cannot read into one it
// can (Repair): only the fields and enum names the binding does not know
// are removed, guided by the binding's own descriptor; every other key and
// value is kept as written, in its order. A record that is readable is
// never touched. A record that still cannot be read after the unknown parts
// are removed (broken JSON, a bad timestamp) is counted as unreadable and
// kept as it was, never dropped.
//
// RepairZip applies the same to a whole export in two passes: a parallel
// strict check over every entry, then, only when an entry needs it, a
// rewrite in which readable entries are copied raw (no recompression) and
// only the repaired ones are written anew. It holds no record in memory
// beyond the ones being checked.
//
// Pure: no SQL, HTTP or filesystem watching (imports_test.go). The callers
// own the files: the node store (internal/secscan/osvdb) when a database is
// installed or merged, and the publisher (scripts/vendorsign) when a signed
// export is built.
package osvrecord
