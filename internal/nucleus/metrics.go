package nucleus

import "github.com/prometheus/client_golang/prometheus"

// collector exposes the store as Prometheus metrics. It reads the store at
// scrape time, so there is no second copy of the numbers to keep in step.
type collector struct {
	store *Store

	batches          *prometheus.Desc
	ringbufDropped   *prometheus.Desc
	batchesDropped   *prometheus.Desc
	activeFlows      *prometheus.Desc
	workloads        *prometheus.Desc
	endpointsEvicted *prometheus.Desc
	workloadsEvicted *prometheus.Desc
}

func newCollector(store *Store) *collector {
	node := []string{"node"}
	return &collector{
		store:            store,
		batches:          prometheus.NewDesc("nucleusd_batches_total", "Telemetry batches ingested, by node.", node, nil),
		ringbufDropped:   prometheus.NewDesc("nucleusd_receptor_ringbuf_dropped", "Latest ringbuf_events_dropped receptord reported, by node.", node, nil),
		batchesDropped:   prometheus.NewDesc("nucleusd_receptor_grpc_batches_dropped", "Latest grpc_batches_dropped receptord reported, by node.", node, nil),
		activeFlows:      prometheus.NewDesc("nucleusd_receptor_active_flows", "Latest active_flow_entries receptord reported, by node.", node, nil),
		workloads:        prometheus.NewDesc("nucleusd_workloads", "Workloads currently held.", nil, nil),
		endpointsEvicted: prometheus.NewDesc("nucleusd_endpoints_evicted_total", "Endpoints evicted by the per-workload cap.", nil, nil),
		workloadsEvicted: prometheus.NewDesc("nucleusd_workloads_evicted_total", "Workloads evicted by the workload cap (not by staleness).", nil, nil),
	}
}

func (c *collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.batches
	ch <- c.ringbufDropped
	ch <- c.batchesDropped
	ch <- c.activeFlows
	ch <- c.workloads
	ch <- c.endpointsEvicted
	ch <- c.workloadsEvicted
}

func (c *collector) Collect(ch chan<- prometheus.Metric) {
	for _, n := range c.store.Nodes() {
		ch <- prometheus.MustNewConstMetric(c.batches, prometheus.CounterValue, float64(n.Batches), n.Node)
		// The self-health values are receptord's own counters since its load,
		// so they are gauges here: they drop back to 0 when receptord restarts.
		if h := n.SelfHealth; h != nil {
			ch <- prometheus.MustNewConstMetric(c.ringbufDropped, prometheus.GaugeValue, float64(h.RingbufEventsDropped), n.Node)
			ch <- prometheus.MustNewConstMetric(c.batchesDropped, prometheus.GaugeValue, float64(h.GRPCBatchesDropped), n.Node)
			ch <- prometheus.MustNewConstMetric(c.activeFlows, prometheus.GaugeValue, float64(h.ActiveFlowEntries), n.Node)
		}
	}
	ch <- prometheus.MustNewConstMetric(c.workloads, prometheus.GaugeValue, float64(c.store.WorkloadCount()))
	ch <- prometheus.MustNewConstMetric(c.endpointsEvicted, prometheus.CounterValue, float64(c.store.EndpointsEvicted()))
	ch <- prometheus.MustNewConstMetric(c.workloadsEvicted, prometheus.CounterValue, float64(c.store.WorkloadsEvicted()))
}
