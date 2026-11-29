package sut

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sample is one reading.
type Sample struct {
	CPUNs   int64 `json:"cpu_ns"`
	MemByte int64 `json:"mem_bytes"`
}

// Usage is what a run reports for one container.
type Usage struct {
	Container   string  `json:"container"`
	CPUSec      float64 `json:"cpu_sec"`
	MemStartMB  float64 `json:"mem_start_mb"`
	MemPeakMB   float64 `json:"mem_peak_mb"`
	MemEndMB    float64 `json:"mem_end_mb"`
	Samples     int     `json:"samples"`
	CgroupLayer string  `json:"cgroup"`
}

// Reader reads one container's cgroup.
type Reader struct {
	cpuFile, memFile string
	layer            string
}

// Open finds the container's cgroup under root (normally /sys/fs/cgroup):
// cgroup v1 (cpuacct + memory controllers) first, then v2.
func Open(root, id string) (*Reader, error) {
	v1cpu := filepath.Join(root, "cpuacct", "docker", id, "cpuacct.usage")
	v1mem := filepath.Join(root, "memory", "docker", id, "memory.usage_in_bytes")
	if fileExists(v1cpu) && fileExists(v1mem) {
		return &Reader{cpuFile: v1cpu, memFile: v1mem, layer: "v1"}, nil
	}
	for _, dir := range []string{filepath.Join(root, "system.slice", "docker-"+id+".scope"), filepath.Join(root, "docker", id)} {
		if fileExists(filepath.Join(dir, "cpu.stat")) {
			return &Reader{cpuFile: filepath.Join(dir, "cpu.stat"), memFile: filepath.Join(dir, "memory.current"), layer: "v2"}, nil
		}
	}
	return nil, errors.New("sut: no cgroup found for container " + id)
}

// Read takes one sample.
func (r *Reader) Read() (Sample, error) {
	cpu, err := os.ReadFile(r.cpuFile)
	if err != nil {
		return Sample{}, err
	}
	mem, err := os.ReadFile(r.memFile)
	if err != nil {
		return Sample{}, err
	}
	var s Sample
	if r.layer == "v1" {
		s.CPUNs, _ = strconv.ParseInt(strings.TrimSpace(string(cpu)), 10, 64)
	} else {
		for _, line := range strings.Split(string(cpu), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "usage_usec" {
				us, _ := strconv.ParseInt(f[1], 10, 64)
				s.CPUNs = us * 1000
			}
		}
	}
	s.MemByte, _ = strconv.ParseInt(strings.TrimSpace(string(mem)), 10, 64)
	return s, nil
}

// Watch samples every interval until stop is closed and returns the usage.
func (r *Reader) Watch(name string, every time.Duration, stop <-chan struct{}) Usage {
	u := Usage{Container: name, CgroupLayer: r.layer}
	first, err := r.Read()
	if err != nil {
		return u
	}
	last, peak := first, first.MemByte
	var mu sync.Mutex
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			if s, err := r.Read(); err == nil {
				last = s
			}
			mu.Lock()
			defer mu.Unlock()
			if last.MemByte > peak {
				peak = last.MemByte
			}
			u.CPUSec = float64(last.CPUNs-first.CPUNs) / 1e9
			u.MemStartMB, u.MemEndMB, u.MemPeakMB = mb(first.MemByte), mb(last.MemByte), mb(peak)
			return u
		case <-t.C:
			if s, err := r.Read(); err == nil {
				last = s
				u.Samples++
				if s.MemByte > peak {
					peak = s.MemByte
				}
			}
		}
	}
}

func mb(b int64) float64 { return float64(b) / (1 << 20) }

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Combine adds several containers' usage into one system-under-test figure
// (a gateway plus its database, say): CPU and memory are summed; the peak is
// the sum of each container's own peak, an upper bound.
func Combine(us []Usage) Usage {
	var out Usage
	names := make([]string, 0, len(us))
	for _, u := range us {
		names = append(names, u.Container)
		out.CPUSec += u.CPUSec
		out.MemStartMB += u.MemStartMB
		out.MemPeakMB += u.MemPeakMB
		out.MemEndMB += u.MemEndMB
		out.Samples += u.Samples
		out.CgroupLayer = u.CgroupLayer
	}
	out.Container = strings.Join(names, "+")
	return out
}
