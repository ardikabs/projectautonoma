package cgroups

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func sampleDir(name string) string { return filepath.Join("testdata", "sample", name) }

func mustSample(t *testing.T, name string, mono uint64) Sample {
	t.Helper()
	s, err := ReadSample(sampleDir(name), mono)
	if err != nil {
		t.Fatalf("ReadSample(%s): %v", name, err)
	}
	return s
}

func TestReadSampleFull(t *testing.T) {
	got := mustSample(t, "early", 111)
	want := Sample{
		MonoNs:           111,
		CPUUsageUsec:     1_000_000,
		CPUThrottledUsec: 40_000,
		CPUNrThrottled:   4,
		MemoryCurrent:    52_428_800,
		MemoryPeak:       62_914_560,
		MemHigh:          1,
		MemMax:           2,
		MemOOM:           0,
		MemOOMKill:       0,
		PSICPUSome:       1000,
		PSICPUFull:       100,
		PSIMemSome:       2000,
		PSIMemFull:       200,
		PSIIOSome:        3000,
		PSIIOFull:        300,
		HasPeak:          true,
		HasMemEvents:     true,
		HasPSI:           true,
		HasPSICPUFull:    true,
	}
	if got != want {
		t.Errorf("ReadSample =\n %+v\nwant\n %+v", got, want)
	}
}

func TestReadSampleMissingPeak(t *testing.T) {
	got := mustSample(t, "nopeak", 5)
	if got.HasPeak || got.MemoryPeak != 0 {
		t.Errorf("HasPeak %v MemoryPeak %d, want false and 0 without memory.peak", got.HasPeak, got.MemoryPeak)
	}
	if got.MemoryCurrent != 1_048_576 {
		t.Errorf("MemoryCurrent = %d", got.MemoryCurrent)
	}
}

func TestReadSamplePSIWithoutCPUFull(t *testing.T) {
	got := mustSample(t, "nopeak", 5)
	if !got.HasPSI {
		t.Error("HasPSI = false, want true (all three pressure files present)")
	}
	if got.HasPSICPUFull || got.PSICPUFull != 0 {
		t.Errorf("HasPSICPUFull %v PSICPUFull %d, want false and 0 for a cpu.pressure without a full line", got.HasPSICPUFull, got.PSICPUFull)
	}
	if got.PSICPUSome != 777 || got.PSIMemSome != 888 || got.PSIMemFull != 88 || got.PSIIOSome != 999 || got.PSIIOFull != 99 {
		t.Errorf("PSI = %+v", got)
	}
}

func TestReadSampleNoPSI(t *testing.T) {
	got := mustSample(t, "nopsi", 9)
	if got.HasPSI || got.HasPSICPUFull {
		t.Errorf("HasPSI %v HasPSICPUFull %v, want false without pressure files", got.HasPSI, got.HasPSICPUFull)
	}
	if got.PSICPUSome|got.PSICPUFull|got.PSIMemSome|got.PSIMemFull|got.PSIIOSome|got.PSIIOFull != 0 {
		t.Errorf("PSI values must be 0 when unsupported: %+v", got)
	}
	if !got.HasPeak || got.MemoryPeak != 8192 || got.CPUUsageUsec != 3000 {
		t.Errorf("rest of the sample lost: %+v", got)
	}
}

func TestReadSampleBareCgroup(t *testing.T) {
	// No memory controller, no PSI: only cpu.stat exists. Everything else is
	// zero, not an error.
	got := mustSample(t, "bare", 1)
	want := Sample{MonoNs: 1, CPUUsageUsec: 42}
	if got != want {
		t.Errorf("ReadSample = %+v, want %+v", got, want)
	}
}

func TestReadSampleMissingCgroup(t *testing.T) {
	_, err := ReadSample(filepath.Join(t.TempDir(), "gone"), 1)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v, want one wrapping fs.ErrNotExist (cpu.stat is required)", err)
	}
}

func TestDelta(t *testing.T) {
	prev := mustSample(t, "early", 1_000)
	cur := mustSample(t, "late", 2_000)

	got := Delta(prev, cur)
	want := &autonomav1.CgroupResourceDelta{
		SampleMonoNs:             2_000,
		CpuUsageDeltaUsec:        500_000,
		CpuThrottledDeltaUsec:    50_000,
		CpuNrThrottledDelta:      6,
		MemoryCurrentBytes:       73_400_320,
		MemoryPeakBytes:          83_886_080,
		MemoryHighEventsDelta:    3,
		MemoryOomEventsDelta:     1,
		MemoryMaxEventsDelta:     3,
		MemoryOomKillEventsDelta: 1,
		PsiCpuSomeDeltaUsec:      500,
		PsiCpuFullDeltaUsec:      50,
		PsiMemSomeDeltaUsec:      600,
		PsiMemFullDeltaUsec:      60,
		PsiIoSomeDeltaUsec:       700,
		PsiIoFullDeltaUsec:       70,
	}
	assertDelta(t, got, want)
}

func TestDeltaCounterReset(t *testing.T) {
	// The cgroup was recreated: every counter went backwards. Deltas are 0
	// (no uint64 wrap-around); the gauges still report the current value.
	prev := mustSample(t, "late", 2_000)
	cur := mustSample(t, "early", 3_000)

	got := Delta(prev, cur)
	want := &autonomav1.CgroupResourceDelta{
		SampleMonoNs:       3_000,
		MemoryCurrentBytes: 52_428_800,
		MemoryPeakBytes:    62_914_560,
	}
	assertDelta(t, got, want)
}

func TestDeltaWithoutPeakAndCPUFull(t *testing.T) {
	prev := Sample{MonoNs: 10, CPUUsageUsec: 100, HasPSI: true, PSICPUSome: 5, PSIMemSome: 5, PSIIOSome: 5}
	cur := mustSample(t, "nopeak", 20)
	cur.CPUUsageUsec = 160

	got := Delta(prev, cur)
	if got.GetMemoryPeakBytes() != 0 {
		t.Errorf("MemoryPeakBytes = %d, want 0 without memory.peak", got.GetMemoryPeakBytes())
	}
	if got.GetPsiCpuFullDeltaUsec() != 0 {
		t.Errorf("PsiCpuFullDeltaUsec = %d, want 0 without a cpu.pressure full line", got.GetPsiCpuFullDeltaUsec())
	}
	if got.GetCpuUsageDeltaUsec() != 60 || got.GetPsiCpuSomeDeltaUsec() != 772 {
		t.Errorf("cpu usage delta %d, psi cpu some delta %d, want 60 and 772", got.GetCpuUsageDeltaUsec(), got.GetPsiCpuSomeDeltaUsec())
	}
}

func TestDeltaPSIGainedBetweenSamples(t *testing.T) {
	// A PSI total against a sample without PSI would otherwise be reported
	// as the cgroup's whole lifetime of stall time in one window.
	prev := mustSample(t, "nopsi", 1)
	cur := mustSample(t, "early", 2)
	got := Delta(prev, cur)
	if got.GetPsiCpuSomeDeltaUsec()|got.GetPsiCpuFullDeltaUsec()|got.GetPsiMemSomeDeltaUsec()|
		got.GetPsiMemFullDeltaUsec()|got.GetPsiIoSomeDeltaUsec()|got.GetPsiIoFullDeltaUsec() != 0 {
		t.Errorf("PSI deltas = %+v, want 0 when prev had no PSI", got)
	}
}

func TestReadSampleMemEventsFlag(t *testing.T) {
	if got := mustSample(t, "early", 1); !got.HasMemEvents {
		t.Error("HasMemEvents = false with memory.events present")
	}
	got := mustSample(t, "bare", 1)
	if got.HasMemEvents || got.MemHigh|got.MemMax|got.MemOOM|got.MemOOMKill != 0 {
		t.Errorf("HasMemEvents %v, events %d/%d/%d/%d, want false and zeros without memory.events",
			got.HasMemEvents, got.MemHigh, got.MemMax, got.MemOOM, got.MemOOMKill)
	}
}

func TestDeltaMemEventsGainedOrLostBetweenSamples(t *testing.T) {
	// memory.events absent in one sample: the other sample's totals against
	// a zero baseline would be reported as one window's events.
	withEvents := mustSample(t, "late", 2) // high 4, max 5, oom 1, oom_kill 1
	without := mustSample(t, "bare", 1)
	without.CPUUsageUsec = 10
	withEvents.CPUUsageUsec = 70

	for name, d := range map[string]*autonomav1.CgroupResourceDelta{
		"prev without events": Delta(without, withEvents),
		"cur without events":  Delta(withEvents, without),
	} {
		if d.GetMemoryHighEventsDelta()|d.GetMemoryMaxEventsDelta()|d.GetMemoryOomEventsDelta()|d.GetMemoryOomKillEventsDelta() != 0 {
			t.Errorf("%s: event deltas = %d/%d/%d/%d, want all 0", name,
				d.GetMemoryHighEventsDelta(), d.GetMemoryMaxEventsDelta(), d.GetMemoryOomEventsDelta(), d.GetMemoryOomKillEventsDelta())
		}
	}
	// Unrelated deltas are untouched.
	if got := Delta(without, withEvents).GetCpuUsageDeltaUsec(); got != 60 {
		t.Errorf("CpuUsageDeltaUsec = %d, want 60", got)
	}
}

func assertDelta(t *testing.T, got, want *autonomav1.CgroupResourceDelta) {
	t.Helper()
	if got == nil {
		t.Fatal("Delta returned nil")
	}
	// Field-by-field compare on the exported fields; proto messages must not
	// be compared with == / reflect.DeepEqual (internal state).
	type f struct {
		name      string
		got, want uint64
	}
	for _, c := range []f{
		{"SampleMonoNs", got.SampleMonoNs, want.SampleMonoNs},
		{"CpuUsageDeltaUsec", got.CpuUsageDeltaUsec, want.CpuUsageDeltaUsec},
		{"CpuThrottledDeltaUsec", got.CpuThrottledDeltaUsec, want.CpuThrottledDeltaUsec},
		{"CpuNrThrottledDelta", got.CpuNrThrottledDelta, want.CpuNrThrottledDelta},
		{"MemoryCurrentBytes", got.MemoryCurrentBytes, want.MemoryCurrentBytes},
		{"MemoryPeakBytes", got.MemoryPeakBytes, want.MemoryPeakBytes},
		{"MemoryHighEventsDelta", got.MemoryHighEventsDelta, want.MemoryHighEventsDelta},
		{"MemoryOomEventsDelta", got.MemoryOomEventsDelta, want.MemoryOomEventsDelta},
		{"MemoryMaxEventsDelta", got.MemoryMaxEventsDelta, want.MemoryMaxEventsDelta},
		{"MemoryOomKillEventsDelta", got.MemoryOomKillEventsDelta, want.MemoryOomKillEventsDelta},
		{"PsiCpuSomeDeltaUsec", got.PsiCpuSomeDeltaUsec, want.PsiCpuSomeDeltaUsec},
		{"PsiCpuFullDeltaUsec", got.PsiCpuFullDeltaUsec, want.PsiCpuFullDeltaUsec},
		{"PsiMemSomeDeltaUsec", got.PsiMemSomeDeltaUsec, want.PsiMemSomeDeltaUsec},
		{"PsiMemFullDeltaUsec", got.PsiMemFullDeltaUsec, want.PsiMemFullDeltaUsec},
		{"PsiIoSomeDeltaUsec", got.PsiIoSomeDeltaUsec, want.PsiIoSomeDeltaUsec},
		{"PsiIoFullDeltaUsec", got.PsiIoFullDeltaUsec, want.PsiIoFullDeltaUsec},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
