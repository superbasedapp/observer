package secassesssvc

import (
	"path/filepath"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The live recording (lane A3): the service half is only the folder it lives
// in. The recorder is Observer's own helper that runs outside the box
// (cmd/observer, internal/secrecordhold); it writes the recording and its own
// message log into the run's private side folder, which no box mounts. This
// package decodes nothing of it (the dashboard does, with internal/secrecord),
// it names the files, bounds what is read back and removes them with the run.

// The recorder's two files in a run's side folder.
const (
	// SideRecording is the hash-chained recording, one JSON line per record.
	SideRecording = "recording.jsonl"
	// SideRecordingLog is what the recorder printed to its standard error.
	SideRecordingLog = "recording.holder.log"
)

// MaxRecordingMiB is the largest size cap the recording setting allows
// (security.assessments.record_max_mib; the dashboard pins that the config's
// ceiling is this number).
const MaxRecordingMiB = 256

// maxSideRecording caps what is read back of the recording: the largest cap,
// the room the writer keeps above it for its counters and closing line, and
// some slack (the same number as secrecord.MaxFileBytes, which the dashboard
// pins).
const maxSideRecording = MaxRecordingMiB<<20 + 4<<20

// maxSideRecordingLog caps what is read back of the recorder's message log.
const maxSideRecordingLog = 64 << 10

// RecordingPaths returns the two files a run's recording is written to, inside
// the side folder (dir is the folder SideDataPath returns): the recording and
// the recorder's message log. A run id that is not valid gets empty paths.
func RecordingPaths(dir, runID string) (file, log string) {
	if dir == "" || !secassess.ValidRunID(runID) {
		return "", ""
	}
	base := filepath.Join(dir, runID)
	return filepath.Join(base, SideRecording), filepath.Join(base, SideRecordingLog)
}

// RecordingFile returns the path of a run's recording file ("" when there is
// no side folder or the run id is not valid).
func (d *SideData) RecordingFile(runID string) string {
	if d == nil || d.dir == "" {
		return ""
	}
	f, _ := RecordingPaths(d.dir, runID)
	return f
}

// ReadRecording reads a run's recording file, up to its cap. ok is false when
// it is absent or unreadable; a file over the cap is not read (a recording
// larger than the setting allows cannot be one the recorder wrote).
func (d *SideData) ReadRecording(runID string) (data []byte, ok bool) {
	return d.Get(runID, SideRecording)
}

// ReadRecordingLog reads the end of the recorder's message log (at most max
// bytes of its tail). ok is false when it is absent or unreadable.
func (d *SideData) ReadRecordingLog(runID string, max int) (tail string, ok bool) {
	data, ok := d.Get(runID, SideRecordingLog)
	if !ok {
		return "", false
	}
	if max > 0 && len(data) > max {
		data = data[len(data)-max:]
	}
	return string(data), true
}
