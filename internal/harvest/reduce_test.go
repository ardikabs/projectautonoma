package harvest

import (
	"testing"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

func TestReduceSumsAcrossCPUs(t *testing.T) {
	perCPU := []abi.FlowMetrics{
		{
			TxBytes: 100, RxBytes: 10, TxPackets: 3, RxPackets: 1,
			Retransmits: 1, ConnectAttempts: 1, ConnectSuccesses: 1, ConnectFailures: 0, ActiveCloses: 0,
		},
		{},
		{
			TxBytes: 200, RxBytes: 20, TxPackets: 5, RxPackets: 2,
			Retransmits: 2, ConnectAttempts: 2, ConnectSuccesses: 1, ConnectFailures: 1, ActiveCloses: 1,
		},
	}
	got := Reduce(perCPU)
	want := abi.FlowMetrics{
		TxBytes: 300, RxBytes: 30, TxPackets: 8, RxPackets: 3,
		Retransmits: 3, ConnectAttempts: 3, ConnectSuccesses: 2, ConnectFailures: 1, ActiveCloses: 1,
	}
	if got != want {
		t.Errorf("Reduce = %+v, want %+v", got, want)
	}
}

func TestReduceSrttOnlyOverCPUsWithSamples(t *testing.T) {
	perCPU := []abi.FlowMetrics{
		// No samples: its min and max fields are not valid (the zero min
		// would otherwise win) and must be ignored; the sum is still added.
		{SrttSumUs: 0, SrttMinUs: 0, SrttMaxUs: 0, SrttSamples: 0},
		{SrttSumUs: 90, SrttMinUs: 20, SrttMaxUs: 40, SrttSamples: 3},
		// Garbage min/max with zero samples is ignored too.
		{SrttMinUs: 1, SrttMaxUs: 9999, SrttSamples: 0},
		{SrttSumUs: 70, SrttMinUs: 5, SrttMaxUs: 30, SrttSamples: 2},
	}
	got := Reduce(perCPU)
	if got.SrttSamples != 5 || got.SrttSumUs != 160 {
		t.Errorf("srtt samples %d sum %d, want 5 and 160", got.SrttSamples, got.SrttSumUs)
	}
	if got.SrttMinUs != 5 || got.SrttMaxUs != 40 {
		t.Errorf("srtt min %d max %d, want 5 and 40 (min of mins, max of maxes over CPUs with samples)", got.SrttMinUs, got.SrttMaxUs)
	}
}

func TestReduceNoSamplesGivesZeroMinMax(t *testing.T) {
	perCPU := []abi.FlowMetrics{
		{TxBytes: 1, SrttMinUs: 7, SrttMaxUs: 9},
		{TxBytes: 2, SrttMinUs: 3, SrttMaxUs: 4},
	}
	got := Reduce(perCPU)
	if got.SrttSamples != 0 || got.SrttMinUs != 0 || got.SrttMaxUs != 0 {
		t.Errorf("srtt samples %d min %d max %d, want all 0 when no CPU has samples", got.SrttSamples, got.SrttMinUs, got.SrttMaxUs)
	}
	if got.TxBytes != 3 {
		t.Errorf("tx_bytes %d, want 3", got.TxBytes)
	}
}

func TestReduceEmpty(t *testing.T) {
	if got := Reduce(nil); got != (abi.FlowMetrics{}) {
		t.Errorf("Reduce(nil) = %+v, want zero", got)
	}
}

// Reduce also merges already-reduced windows: a CPU with samples in one and
// none in the other must keep the valid min and max.
func TestReduceMergesReducedValues(t *testing.T) {
	a := abi.FlowMetrics{TxBytes: 10, SrttSumUs: 30, SrttMinUs: 10, SrttMaxUs: 20, SrttSamples: 2}
	b := abi.FlowMetrics{TxBytes: 5}
	c := abi.FlowMetrics{SrttSumUs: 4, SrttMinUs: 4, SrttMaxUs: 4, SrttSamples: 1}
	got := Reduce([]abi.FlowMetrics{a, b, c})
	want := abi.FlowMetrics{TxBytes: 15, SrttSumUs: 34, SrttMinUs: 4, SrttMaxUs: 20, SrttSamples: 3}
	if got != want {
		t.Errorf("Reduce = %+v, want %+v", got, want)
	}
}
