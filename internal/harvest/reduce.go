package harvest

import "github.com/ardikabs/projectautonoma/internal/abi"

// Reduce folds the per-CPU values of one flow into one (SRS 5.3 item 3).
// Counters and srtt_sum_us are summed. srtt_min_us is the minimum and
// srtt_max_us the maximum over the values with srtt_samples > 0 only: a value
// without samples has no valid min or max (the kernel leaves them zero, and
// zero would always win the minimum). When no value has samples, min and max
// are 0.
//
// The inputs need not be one flow's CPUs: Reduce also merges values already
// reduced, such as the same flow from two windows.
func Reduce(perCPU []abi.FlowMetrics) abi.FlowMetrics {
	var out abi.FlowMetrics
	for i := range perCPU {
		v := &perCPU[i]
		if v.SrttSamples > 0 {
			if out.SrttSamples == 0 || v.SrttMinUs < out.SrttMinUs {
				out.SrttMinUs = v.SrttMinUs
			}
			if out.SrttSamples == 0 || v.SrttMaxUs > out.SrttMaxUs {
				out.SrttMaxUs = v.SrttMaxUs
			}
		}
		out.TxBytes += v.TxBytes
		out.RxBytes += v.RxBytes
		out.TxPackets += v.TxPackets
		out.RxPackets += v.RxPackets
		out.SrttSumUs += v.SrttSumUs
		out.SrttSamples += v.SrttSamples
		out.Retransmits += v.Retransmits
		out.ConnectAttempts += v.ConnectAttempts
		out.ConnectSuccesses += v.ConnectSuccesses
		out.ConnectFailures += v.ConnectFailures
		out.ActiveCloses += v.ActiveCloses
	}
	return out
}
