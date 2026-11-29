package sut

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadsV1AndV2(t *testing.T) {
	root := t.TempDir()
	v1 := func(c, m string) {
		_ = os.MkdirAll(filepath.Join(root, "cpuacct", "docker", "abc"), 0o755)
		_ = os.MkdirAll(filepath.Join(root, "memory", "docker", "abc"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "cpuacct", "docker", "abc", "cpuacct.usage"), []byte(c), 0o644)
		_ = os.WriteFile(filepath.Join(root, "memory", "docker", "abc", "memory.usage_in_bytes"), []byte(m), 0o644)
	}
	v1("1000000000\n", "10485760\n")
	r, err := Open(root, "abc")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan Usage)
	go func() { done <- r.Watch("x", 5*time.Millisecond, stop) }()
	time.Sleep(20 * time.Millisecond)
	v1("3500000000\n", "52428800\n")
	time.Sleep(20 * time.Millisecond)
	v1("4000000000\n", "20971520\n")
	close(stop)
	u := <-done
	if u.CPUSec != 3 || u.MemStartMB != 10 || u.MemPeakMB != 50 || u.MemEndMB != 20 || u.CgroupLayer != "v1" {
		t.Fatalf("%+v", u)
	}

	root2 := t.TempDir()
	dir := filepath.Join(root2, "system.slice", "docker-def.scope")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte("usage_usec 2000\nuser_usec 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "memory.current"), []byte("1048576\n"), 0o644)
	r2, err := Open(root2, "def")
	if err != nil {
		t.Fatal(err)
	}
	s, err := r2.Read()
	if err != nil || s.CPUNs != 2_000_000 || s.MemByte != 1<<20 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := Open(root2, "nope"); err == nil {
		t.Fatal("missing cgroup")
	}
}

func TestCombine(t *testing.T) {
	c := Combine([]Usage{{Container: "gw", CPUSec: 1, MemPeakMB: 10}, {Container: "pg", CPUSec: 2, MemPeakMB: 30}})
	if c.Container != "gw+pg" || c.CPUSec != 3 || c.MemPeakMB != 40 {
		t.Fatalf("%+v", c)
	}
}
