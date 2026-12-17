package sechost

import (
	"archive/tar"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secimage"
)

// Marker is the first line RemoteCommand prints: an output that does not
// start with it is not this command's (a login banner, a forced command).
const Marker = "sbo-host-v1"

// HeaderFile is the file a folder scan reads RemoteCommand's saved output
// from, when the folder holds it (FolderCommand writes it).
const HeaderFile = "observer-host.out"

// ErrBadAlias refuses an SSH alias: it would be read by ssh as an option,
// or it holds a character an alias does not need (a space, a shell
// character, a path separator).
var ErrBadAlias = errors.New("the SSH alias is refused")

// aliasShape is what an alias from the person's ssh config, or a
// user@host, may hold. A leading '-' is refused separately.
var aliasShape = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,253}$`)

// CheckAlias reports whether alias may be handed to ssh as the host
// argument: not empty, no leading '-', only letters, digits and . _ @ -.
func CheckAlias(alias string) error {
	switch {
	case alias == "":
		return fmt.Errorf("%w: it is empty", ErrBadAlias)
	case strings.HasPrefix(alias, "-"):
		return fmt.Errorf("%w: it starts with '-', which ssh would read as an option", ErrBadAlias)
	case !aliasShape.MatchString(alias):
		return fmt.Errorf("%w: use the host name or the alias from your ssh config (letters, digits, '.', '_', '@' and '-' only)", ErrBadAlias)
	}
	return nil
}

// SSHArgs is the ssh argument list for one host scan: batch is true when
// nobody can answer a prompt (the dashboard). The alias comes after "--",
// and the remote command is the one fixed string.
func SSHArgs(alias string, batch bool) ([]string, error) {
	if err := CheckAlias(alias); err != nil {
		return nil, err
	}
	args := []string{"-T", "-o", "ConnectTimeout=20"}
	if batch {
		args = append(args, "-o", "BatchMode=yes")
	}
	return append(args, "--", alias, RemoteCommand), nil
}

// RemoteCommand is the one command a host runs: it prints Marker, the
// running kernel's release (uname -r), the machine id (empty when the host
// has none), then a tar of the allow-listed package database files that
// exist. It only reads; it installs and writes nothing on the host. It is
// wrapped in `sh -c` so it means the same under any login shell.
var RemoteCommand = "sh -c '" + script() + "'"

// FolderCommand is what a person runs on a host without SSH: it saves
// RemoteCommand's output in a folder they copy to this machine and scan.
var FolderCommand = "mkdir -p observer-host && " + RemoteCommand + " > observer-host/" + HeaderFile

func script() string {
	files := secimage.WantedFiles()
	dirs := secimage.WantedDirs()
	// The paths are fixed allow-list constants (letters, digits, '/', '.',
	// '-' and '_'), so they need no quoting; the script holds no single
	// quote, so `sh -c '...'` carries it as one word.
	return "LC_ALL=C; export LC_ALL; echo " + Marker + "; uname -r; " +
		"id=$(cat /etc/machine-id 2>/dev/null); echo \"$id\"; cd / || exit 1; set --; " +
		"for f in " + strings.Join(files, " ") + "; do [ -f \"$f\" ] && set -- \"$@\" \"$f\"; done; " +
		"for d in " + strings.Join(dirs, " ") + "; do [ -d \"$d\" ] && set -- \"$@\" \"$d\"; done; " +
		"[ $# -gt 0 ] || exit 0; command -v tar >/dev/null 2>&1 || { echo \"tar is not installed on this host\" >&2; exit " + exitNoTar + "; }; " +
		"exec tar -cf - \"$@\""
}

// ExitNoTar is the remote command's exit status when the host has no tar.
const ExitNoTar = 3

const exitNoTar = "3"

// Header is what RemoteCommand prints before the tar.
type Header struct {
	// Kernel is the running kernel's release ("" when unreadable).
	Kernel string
	// MachineID is the host's /etc/machine-id ("" when it has none).
	MachineID string
}

var (
	kernelShape    = regexp.MustCompile(`^[A-Za-z0-9._+~-]{1,128}$`)
	machineIDShape = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// maxHeaderLine bounds one header line.
const maxHeaderLine = 256

// ErrNotHostOutput: the output does not start with Marker.
var ErrNotHostOutput = errors.New("the host's answer is not the host scan command's output")

// ReadHeader reads the header lines. A kernel or machine id of the wrong
// shape reads as unknown, never as a value.
func ReadHeader(br *bufio.Reader) (Header, error) {
	line := func() (string, error) {
		var b strings.Builder
		for {
			c, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) && b.Len() > 0 {
					return b.String(), nil
				}
				return b.String(), err
			}
			if c == '\n' {
				return strings.TrimSpace(b.String()), nil
			}
			if b.Len() >= maxHeaderLine {
				return "", ErrNotHostOutput
			}
			b.WriteByte(c)
		}
	}
	m, err := line()
	if err != nil || m != Marker {
		return Header{}, ErrNotHostOutput
	}
	var h Header
	k, err := line()
	if err != nil {
		return Header{}, ErrNotHostOutput
	}
	h.Kernel = CleanKernel(k)
	id, err := line()
	if err != nil && !errors.Is(err, io.EOF) {
		return Header{}, ErrNotHostOutput
	}
	h.MachineID = CleanMachineID(id)
	return h, nil
}

// CleanKernel is a kernel release of the right shape, or "".
func CleanKernel(s string) string {
	if s = strings.TrimSpace(s); kernelShape.MatchString(s) {
		return s
	}
	return ""
}

// CleanMachineID is a machine id of the right shape (32 hex), or "".
func CleanMachineID(s string) string {
	if s = strings.ToLower(strings.TrimSpace(s)); machineIDShape.MatchString(s) {
		return s
	}
	return ""
}

// Extracted is what ReadTar wrote.
type Extracted struct {
	Files []string
	// Skipped counts entries that were not allow-listed regular files.
	Skipped int
}

// ReadTar copies the allow-listed regular files of a plain tar into dst,
// under the limits: an entry outside the allow-list, a link or a device is
// skipped, a path that climbs out or a cap reached refuses the read. An
// empty stream (the host had none of the files) is not an error.
func ReadTar(r io.Reader, dst secimage.Sink, lim secimage.Limits) (Extracted, error) {
	var out Extracted
	tr := tar.NewReader(r)
	var written int64
	entries := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			if entries == 0 && errors.Is(err, io.ErrUnexpectedEOF) {
				return out, nil
			}
			return out, fmt.Errorf("sechost.ReadTar: %w", err)
		}
		entries++
		if lim.MaxEntries > 0 && entries > lim.MaxEntries {
			return out, fmt.Errorf("sechost.ReadTar: more than %d entries", lim.MaxEntries)
		}
		name := strings.TrimPrefix(path.Clean(strings.TrimPrefix(h.Name, "./")), "/")
		if name == ".." || strings.HasPrefix(name, "../") {
			return out, fmt.Errorf("sechost.ReadTar: entry %q climbs out", h.Name)
		}
		if h.Typeflag != tar.TypeReg || !secimage.Wanted(name) || (lim.MaxPathLen > 0 && len(name) > lim.MaxPathLen) {
			out.Skipped++
			continue
		}
		if lim.MaxEntryBytes > 0 && h.Size > lim.MaxEntryBytes {
			return out, fmt.Errorf("sechost.ReadTar: %s is %d bytes, cap %d", name, h.Size, lim.MaxEntryBytes)
		}
		if lim.MaxOutputBytes > 0 && written+h.Size > lim.MaxOutputBytes {
			return out, fmt.Errorf("sechost.ReadTar: the files passed %d bytes", lim.MaxOutputBytes)
		}
		if d := path.Dir(name); d != "." {
			if err := dst.MkdirAll(d); err != nil {
				return out, err
			}
		}
		w, err := dst.Create(name)
		if err != nil {
			return out, err
		}
		n, err := io.Copy(w, io.LimitReader(tr, h.Size))
		cerr := w.Close()
		if err != nil {
			return out, err
		}
		if cerr != nil {
			return out, cerr
		}
		written += n
		out.Files = append(out.Files, name)
	}
}

// ID is a host's subject id: a digest of its machine id, or, for a host
// that has none, of how it was reached (the alias, the folder, this
// machine's name), so a rescan of the same host updates the same subject.
func ID(machineID, reachedAs string) string {
	src := "machine-id:" + machineID
	if machineID == "" {
		src = "reached:" + reachedAs
	}
	sum := sha256.Sum256([]byte("sbo-host-id-v1\x00" + src))
	return hex.EncodeToString(sum[:16])
}
