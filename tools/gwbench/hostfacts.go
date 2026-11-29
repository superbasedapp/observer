package main

import (
	"bufio"
	"os"
	"runtime"
	"strings"
	"time"
)

// HostFacts stamps a run with where it ran.
type HostFacts struct {
	CPUModel string `json:"cpu_model"`
	// Cores is what the driver process may run on (its CPU affinity, e.g.
	// under taskset); HostCPUs is every CPU the host's /proc/cpuinfo lists.
	Cores     int    `json:"cores"`
	HostCPUs  int    `json:"host_cpus,omitempty"`
	Kernel    string `json:"kernel"`
	GoVersion string `json:"go_version"`
	MemTotal  string `json:"mem_total"`
	When      string `json:"when_utc"`
	Hostname  string `json:"-"`
}

func hostFacts() HostFacts {
	h := HostFacts{Cores: runtime.NumCPU(), GoVersion: runtime.Version(), When: time.Now().UTC().Format(time.RFC3339)}
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "processor":
				h.HostCPUs++
			case "model name":
				if h.CPUModel == "" {
					h.CPUModel = strings.TrimSpace(v)
				}
			}
		}
		_ = f.Close()
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "MemTotal:") {
				h.MemTotal = strings.TrimSpace(strings.TrimPrefix(sc.Text(), "MemTotal:"))
				break
			}
		}
		_ = f.Close()
	}
	return h
}
