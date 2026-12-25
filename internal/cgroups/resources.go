package cgroups

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// Sample is one reading of a cgroup's accounting files (SRS FR-3.2). The
// counters are cumulative, MemoryCurrent and MemoryPeak are gauges. A value
// whose file or line the kernel does not provide is 0, and the Has flag
// says whether it was provided, so "unsupported" can be told from "zero".
type Sample struct {
	// MonoNs is the CLOCK_MONOTONIC time the caller assigns to the reading.
	MonoNs uint64

	// cpu.stat
	CPUUsageUsec     uint64
	CPUThrottledUsec uint64
	CPUNrThrottled   uint64

	// memory.current, memory.peak, memory.events
	MemoryCurrent uint64
	MemoryPeak    uint64
	MemHigh       uint64
	MemMax        uint64
	MemOOM        uint64
	MemOOMKill    uint64

	// "total=" stall microseconds of the some and full lines of
	// cpu.pressure, memory.pressure and io.pressure.
	PSICPUSome uint64
	PSICPUFull uint64
	PSIMemSome uint64
	PSIMemFull uint64
	PSIIOSome  uint64
	PSIIOFull  uint64

	// HasPeak: memory.peak was readable (Linux >= 5.19).
	HasPeak bool
	// HasMemEvents: memory.events was readable. Without it the four event
	// counters are 0, which is not a count.
	HasMemEvents bool
	// HasPSI: all three pressure files were readable with a some line.
	HasPSI bool
	// HasPSICPUFull: cpu.pressure also had a full line.
	HasPSICPUFull bool
}

// ReadSample reads the accounting files of the cgroup directory dir and
// stamps the result with monoNow. cpu.stat is required: it exists in every
// non-root cgroup, so a failure to read it (typically fs.ErrNotExist for a
// cgroup removed since it was listed) is returned. Every other file is
// optional because the kernel omits it by configuration (no memory
// controller, no memory.peak before 5.19, psi=0); its values stay 0.
func ReadSample(dir string, monoNow uint64) (Sample, error) {
	s := Sample{MonoNs: monoNow}

	b, err := os.ReadFile(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return Sample{}, fmt.Errorf("read cpu.stat: %w", err)
	}
	forEachKV(string(b), func(k string, v uint64) {
		switch k {
		case "usage_usec":
			s.CPUUsageUsec = v
		case "throttled_usec":
			s.CPUThrottledUsec = v
		case "nr_throttled":
			s.CPUNrThrottled = v
		}
	})

	if v, ok := readUint(filepath.Join(dir, "memory.current")); ok {
		s.MemoryCurrent = v
	}
	if v, ok := readUint(filepath.Join(dir, "memory.peak")); ok {
		s.MemoryPeak, s.HasPeak = v, true
	}
	if b, err := os.ReadFile(filepath.Join(dir, "memory.events")); err == nil {
		s.HasMemEvents = true
		forEachKV(string(b), func(k string, v uint64) {
			switch k {
			case "high":
				s.MemHigh = v
			case "max":
				s.MemMax = v
			case "oom":
				s.MemOOM = v
			case "oom_kill":
				s.MemOOMKill = v
			}
		})
	}

	cpu, cpuOK := readPSI(filepath.Join(dir, "cpu.pressure"))
	mem, memOK := readPSI(filepath.Join(dir, "memory.pressure"))
	io, ioOK := readPSI(filepath.Join(dir, "io.pressure"))
	if cpuOK && memOK && ioOK {
		s.HasPSI = true
		s.PSICPUSome = cpu.some
		s.PSIMemSome, s.PSIMemFull = mem.some, mem.full
		s.PSIIOSome, s.PSIIOFull = io.some, io.full
		if cpu.hasFull {
			s.HasPSICPUFull = true
			s.PSICPUFull = cpu.full
		}
	}
	return s, nil
}

// Delta turns two readings of the same cgroup into the wire message.
// SampleMonoNs is cur's time. MemoryCurrentBytes and MemoryPeakBytes are
// instantaneous values from cur; every other field is cur minus prev, and 0
// when the counter went backwards (the cgroup was recreated), never a
// wrapped-around uint64. A PSI or memory event delta is 0 unless both samples
// have that data (HasPSI, HasPSICPUFull, HasMemEvents), because a total
// against an absent baseline is the cgroup's whole lifetime. prev must be an earlier sample of the same cgroup: against a
// zero Sample every counter is reported in full.
func Delta(prev, cur Sample) *autonomav1.CgroupResourceDelta {
	d := &autonomav1.CgroupResourceDelta{
		SampleMonoNs:          cur.MonoNs,
		CpuUsageDeltaUsec:     sub(cur.CPUUsageUsec, prev.CPUUsageUsec),
		CpuThrottledDeltaUsec: sub(cur.CPUThrottledUsec, prev.CPUThrottledUsec),
		CpuNrThrottledDelta:   sub(cur.CPUNrThrottled, prev.CPUNrThrottled),
		MemoryCurrentBytes:    cur.MemoryCurrent,
		MemoryPeakBytes:       cur.MemoryPeak,
	}
	if prev.HasMemEvents && cur.HasMemEvents {
		d.MemoryHighEventsDelta = sub(cur.MemHigh, prev.MemHigh)
		d.MemoryOomEventsDelta = sub(cur.MemOOM, prev.MemOOM)
		d.MemoryMaxEventsDelta = sub(cur.MemMax, prev.MemMax)
		d.MemoryOomKillEventsDelta = sub(cur.MemOOMKill, prev.MemOOMKill)
	}
	if prev.HasPSI && cur.HasPSI {
		d.PsiCpuSomeDeltaUsec = sub(cur.PSICPUSome, prev.PSICPUSome)
		d.PsiMemSomeDeltaUsec = sub(cur.PSIMemSome, prev.PSIMemSome)
		d.PsiMemFullDeltaUsec = sub(cur.PSIMemFull, prev.PSIMemFull)
		d.PsiIoSomeDeltaUsec = sub(cur.PSIIOSome, prev.PSIIOSome)
		d.PsiIoFullDeltaUsec = sub(cur.PSIIOFull, prev.PSIIOFull)
		if prev.HasPSICPUFull && cur.HasPSICPUFull {
			d.PsiCpuFullDeltaUsec = sub(cur.PSICPUFull, prev.PSICPUFull)
		}
	}
	return d
}

// sub is cur-prev, or 0 on a counter reset.
func sub(cur, prev uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}

// forEachKV calls fn for each "key value" line of a flat-keyed file (cpu.stat,
// memory.events). Lines that do not parse are skipped.
func forEachKV(data string, fn func(key string, val uint64)) {
	for len(data) > 0 {
		var line string
		line, data, _ = strings.Cut(data, "\n")
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
		if err != nil {
			continue
		}
		fn(key, v)
	}
}

// readUint reads a single-integer file (memory.current, memory.peak).
func readUint(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

// psi holds the "total=" values of one pressure file.
type psi struct {
	some, full       uint64
	hasSome, hasFull bool
}

// readPSI reads a pressure file. ok is false unless the file is readable and
// has a some line.
func readPSI(path string) (p psi, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return psi{}, false
	}
	data := string(b)
	for len(data) > 0 {
		var line string
		line, data, _ = strings.Cut(data, "\n")
		kind, rest, _ := strings.Cut(line, " ")
		if kind != "some" && kind != "full" {
			continue
		}
		total, found := psiTotal(rest)
		if !found {
			continue
		}
		if kind == "some" {
			p.some, p.hasSome = total, true
		} else {
			p.full, p.hasFull = total, true
		}
	}
	return p, p.hasSome
}

// psiTotal extracts total=<usec> from "avg10=.. avg60=.. avg300=.. total=..".
func psiTotal(fields string) (uint64, bool) {
	for _, f := range strings.Fields(fields) {
		if v, ok := strings.CutPrefix(f, "total="); ok {
			n, err := strconv.ParseUint(v, 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
