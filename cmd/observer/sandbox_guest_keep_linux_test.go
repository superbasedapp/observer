//go:build linux && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// keeperTestDir is a short socket dir (a unix socket path is short).
func keeperTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// startTestKeeper runs keepChild in this process and returns once it serves.
func startTestKeeper(t *testing.T, dir string, key []byte, command ...string) <-chan int {
	t.Helper()
	ready := make(chan struct{})
	code := make(chan int, 1)
	a := guestKeepArgs{runID: "run-k", rows: 24, cols: 80, child: true, command: command}
	go func() { code <- keepChild(a, key, dir, func() error { close(ready); return nil }) }()
	select {
	case <-ready:
	case c := <-code:
		t.Fatalf("the keeper ended before ready: %d", c)
	case <-time.After(10 * time.Second):
		t.Fatal("the keeper was not ready")
	}
	return code
}

// readUntil reads attach output until it holds want.
func readUntil(t *testing.T, ac *attachClient, want string) string {
	t.Helper()
	var got bytes.Buffer
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(got.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("output %q never held %q", got.String(), want)
		}
		_ = ac.c.SetReadDeadline(deadline)
		typ, p, err := readAttachFrame(ac.c)
		if err != nil {
			t.Fatalf("read: %v (so far %q)", err, got.String())
		}
		if typ == attachFrameData {
			got.Write(p)
		}
	}
	return got.String()
}

// TestGuestKeepStartsTheAgentAtTheFirstAttach pins the detached keeper: it
// serves the run's attach socket before any agent runs, refuses a wrong
// key, starts the agent only at the first authenticated attach (with no
// notice, nothing was missed), carries input and output, lets a later
// attach replace the first one (with the notice), and hands the agent's
// exit status to whoever is attached.
func TestGuestKeepStartsTheAgentAtTheFirstAttach(t *testing.T) {
	saved := keeperExitLinger
	keeperExitLinger = 5 * time.Second
	t.Cleanup(func() { keeperExitLinger = saved })
	dir := keeperTestDir(t)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	marker := filepath.Join(dir, "started")
	code := startTestKeeper(t, dir, key, "/bin/sh", "-c", `touch "$0"; printf 'agent-up\n'; read line; printf 'got:%s\n' "$line"; read line; exit 7`, marker)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the agent started before any attach")
	}
	ctx := context.Background()
	sock := guestAttachSocket(dir, "run-k")
	wrong := bytes.Repeat([]byte{1}, 32)
	if _, err := dialAttach(ctx, sock, "run-k", wrong); err == nil {
		t.Fatal("a wrong key attached")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a refused attach started the agent")
	}
	first, err := dialAttach(ctx, sock, "run-k", key)
	if err != nil {
		t.Fatal(err)
	}
	out := readUntil(t, first, "agent-up")
	if strings.Contains(out, "attached to the kept agent") {
		t.Fatalf("the first attach got the notice: %q", out)
	}
	if err := first.input([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, first, "got:hello")

	second, err := dialAttach(ctx, sock, "run-k", key)
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, second, "attached to the kept agent of run run-k")
	if err := second.input([]byte("bye\n")); err != nil {
		t.Fatal(err)
	}
	_ = second.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, ok := second.output(&bytes.Buffer{})
	if !ok || got != 7 {
		t.Fatalf("exit = %d, %v; want 7", got, ok)
	}
	select {
	case c := <-code:
		if c != 7 {
			t.Fatalf("keeper returned %d, want 7", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the keeper did not end after the status was sent")
	}
	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the attach socket is left: %v", err)
	}
}

// TestGuestKeepEndsWithNoAttach pins that a keeper nobody attaches to ends
// without starting the agent.
func TestGuestKeepEndsWithNoAttach(t *testing.T) {
	saved := keeperFirstAttachWait
	keeperFirstAttachWait = 200 * time.Millisecond
	t.Cleanup(func() { keeperFirstAttachWait = saved })
	dir := keeperTestDir(t)
	marker := filepath.Join(dir, "started")
	code := startTestKeeper(t, dir, bytes.Repeat([]byte{2}, 32), "/bin/sh", "-c", `touch "$0"`, marker)
	select {
	case c := <-code:
		if c != sandboxHelperFailCode {
			t.Fatalf("keeper returned %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the keeper did not end")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the agent started with no attach")
	}
}

// TestGuestKeepParent pins the one-shot exec's side: the key from stdin
// only (32 bytes of hex), the detached copy started with it, and the ready
// line printed only when that copy serves.
func TestGuestKeepParent(t *testing.T) {
	saved := guestKeepSpawn
	t.Cleanup(func() { guestKeepSpawn = saved })
	key := bytes.Repeat([]byte{3}, 32)
	a, err := parseGuestKeepArgs([]string{"--run", "run-k", "--rows", "30", "--cols", "100", "--", "claude", "--x"})
	if err != nil {
		t.Fatal(err)
	}
	var gotKey []byte
	var spawnErr error
	guestKeepSpawn = func(_ guestKeepArgs, k []byte) error { gotKey = k; return spawnErr }
	var out bytes.Buffer
	if c := guestKeepParent(a, strings.NewReader(hex.EncodeToString(key)+"\n"), &out); c != 0 || !bytes.Equal(gotKey, key) {
		t.Fatalf("code %d, key %x", c, gotKey)
	}
	if strings.TrimSpace(out.String()) != guestKeepReady {
		t.Fatalf("out = %q", out.String())
	}
	if c := guestKeepParent(a, strings.NewReader("zz\n"), &bytes.Buffer{}); c != sandboxHelperFailCode {
		t.Fatalf("a bad key gave %d", c)
	}
	spawnErr = errors.New("no")
	out.Reset()
	if c := guestKeepParent(a, strings.NewReader(hex.EncodeToString(key)+"\n"), &out); c != sandboxHelperFailCode || out.Len() != 0 {
		t.Fatalf("a failed spawn gave %d and %q", c, out.String())
	}
	want := []string{"sandbox-guest", "keep", "--child", "--run", "run-k", "--rows", "30", "--cols", "100", "--", "claude", "--x"}
	if got := a.childArgv(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("child argv = %v", got)
	}
	for _, bad := range [][]string{{"--run", "run-k"}, {"--", "x"}, {"--run", "../x", "--", "x"}, {"--run", "run-k", "--rows", "0", "--", "x"}} {
		if _, err := parseGuestKeepArgs(bad); err == nil {
			t.Fatalf("%v parsed", bad)
		}
	}
}

// TestGuestKeeperHasItsOwnSession (round 3, the lead's ruling on terminal
// Close): the detached keeper is started in a new session, so it leads its
// own process group and session and a signal to the starting exec's group
// never reaches it. Round 4: it goes through guestKeepSpawn itself (a
// stand-in command in place of this binary's keeper argv), so it fails if
// the spawn stops setting guestKeeperProcAttr.
func TestGuestKeeperHasItsOwnSession(t *testing.T) {
	stat := filepath.Join(t.TempDir(), "stat")
	saved := guestKeepCommand
	t.Cleanup(func() { guestKeepCommand = saved })
	var gotArgv []string
	guestKeepCommand = func(_ string, argv ...string) *exec.Cmd {
		gotArgv = argv
		// The stand-in records its own /proc stat, answers ready on the
		// ready pipe (fd 4) and stays, like the keeper.
		return exec.Command("sh", "-c", `cat /proc/$$/stat > "$1" && printf k >&4 && exec sleep 30`, "sh", stat)
	}
	a := guestKeepArgs{runID: "run-k", rows: 24, cols: 80, command: []string{"claude"}}
	key := make([]byte, 32)
	if err := guestKeepSpawn(a, key); err != nil {
		t.Fatal(err)
	}
	if strings.Join(gotArgv, " ") != strings.Join(a.childArgv(), " ") {
		t.Fatalf("the spawn ran %v, want the keeper argv %v", gotArgv, a.childArgv())
	}
	b, err := os.ReadFile(stat)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.Fields(string(b))[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, 0, nil)
	})
	// Fields after the command name: state, ppid, pgrp, session.
	fields := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(fields) < 4 {
		t.Fatalf("the keeper's stat %q", b)
	}
	if fields[2] != strconv.Itoa(pid) || fields[2] == strconv.Itoa(syscall.Getpgrp()) {
		t.Fatalf("the keeper's group is %s (its pid %d, this process's group %d): not its own", fields[2], pid, syscall.Getpgrp())
	}
	if fields[3] != strconv.Itoa(pid) {
		t.Fatalf("the keeper's session is %s, want its own %d", fields[3], pid)
	}
}
