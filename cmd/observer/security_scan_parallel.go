//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
)

// depsParallelMinFreeMB is the memory a machine must have available for the
// dependency engines to scan one project at the same time (scanDrivers):
// the linked driver's child is capped at 1.5 GiB (depdriver.ScalibrLimits)
// and osv-scanner holds its own databases in memory, so two at once need
// room for both with the rest of the machine still working. Configurable
// with OBSERVER_DEPS_PARALLEL_MIN_FREE_MB ("off" runs them one after the
// other always).
const depsParallelMinFreeMB = 4096

// depsParallelEnv is the override's environment variable.
const depsParallelEnv = "OBSERVER_DEPS_PARALLEL_MIN_FREE_MB"

// depsScanParallel reports whether the dependency engines may scan at the
// same time here: the memory the machine reports available is at least the
// floor. A machine whose available memory cannot be read (anything but
// Linux today) scans one engine after the other, as before.
func depsScanParallel() bool {
	floor, ok := depsParallelFloor(os.Getenv(depsParallelEnv))
	if !ok {
		return false
	}
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return false
	}
	avail, ok := memAvailableMB(b)
	return ok && avail >= floor
}

// depsParallelFloor reads the override: "" is the default floor, "off"
// never runs them together, a whole number of MiB is the floor.
func depsParallelFloor(v string) (int64, bool) {
	switch v = strings.TrimSpace(v); v {
	case "":
		return depsParallelMinFreeMB, true
	case "off":
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return depsParallelMinFreeMB, true
	}
	return n, true
}

// memAvailableMB reads MemAvailable from /proc/meminfo, in MiB.
func memAvailableMB(meminfo []byte) (int64, bool) {
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "MemAvailable:" {
			kb, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return 0, false
			}
			return kb / 1024, true
		}
	}
	return 0, false
}

// inventoryHold holds the dependency inventory calls of drivers scanning at
// the same time (depsScanEnv.invHold), per driver, to be written after in
// the drivers' order.
type inventoryHold struct {
	mu    sync.Mutex
	calls map[string][]heldInventory
}

type heldInventory struct {
	root string
	pkgs []depscan.Package
}

func (h *inventoryHold) add(root, driver string, pkgs []depscan.Package) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.calls == nil {
		h.calls = map[string][]heldInventory{}
	}
	h.calls[driver] = append(h.calls[driver], heldInventory{root: root, pkgs: pkgs})
}

// replay writes driver's held inventory through the env's sink.
func (h *inventoryHold) replay(e *depsScanEnv, driver string) {
	h.mu.Lock()
	calls := h.calls[driver]
	delete(h.calls, driver)
	h.mu.Unlock()
	sink := e.inventorySink()
	for _, c := range calls {
		sink(c.root, driver, c.pkgs)
	}
}
