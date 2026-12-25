// Command receptorctl queries a local receptord instance over its read-only
// diagnostic Unix domain socket (SRS FR-4.3).
//
// Usage:
//
//	receptorctl [--socket /run/autonoma/receptord.sock] [--output text|json] [--timeout 5s] <health|features|flows>
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ardikabs/projectautonoma/internal/diag"
)

const defaultTimeout = 5 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	socket  string
	output  string
	timeout time.Duration
	cmd     string
}

func parseArgs(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("receptorctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: receptorctl [--socket %s] [--output text|json] [--timeout 5s] <health|features|flows>\n\nFlags:\n", diag.DefaultSocketPath)
		fs.PrintDefaults()
	}

	fs.StringVar(&o.socket, "socket", diag.DefaultSocketPath, "path to receptord diagnostic Unix domain socket")
	fs.StringVar(&o.output, "output", "text", `output format: "text" or "json"`)
	fs.DurationVar(&o.timeout, "timeout", defaultTimeout, "request timeout")

	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if strings.TrimSpace(o.socket) == "" {
		return o, errors.New("--socket must not be empty")
	}
	if o.output != "text" && o.output != "json" {
		return o, fmt.Errorf(`invalid --output %q: want "text" or "json"`, o.output)
	}
	if o.timeout <= 0 {
		return o, errors.New("--timeout must be positive")
	}
	if fs.NArg() != 1 {
		return o, errors.New("expected exactly one command: health, features, or flows")
	}
	o.cmd = fs.Arg(0)
	switch o.cmd {
	case "health", "features", "flows":
		return o, nil
	default:
		return o, fmt.Errorf("unknown command %q: want health, features, or flows", o.cmd)
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	o, err := parseArgs(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "receptorctl:", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()

	client := diag.NewClient(o.socket)

	switch o.cmd {
	case "health":
		res, err := client.Health(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "receptorctl:", err)
			return 1
		}
		if o.output == "json" {
			return writeJSON(stdout, stderr, res)
		}
		printHealth(stdout, res)
	case "features":
		res, err := client.Features(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "receptorctl:", err)
			return 1
		}
		if o.output == "json" {
			return writeJSON(stdout, stderr, res)
		}
		printFeatures(stdout, res)
	case "flows":
		res, err := client.Flows(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "receptorctl:", err)
			return 1
		}
		if o.output == "json" {
			return writeJSON(stdout, stderr, res)
		}
		printFlows(stdout, res)
	}
	return 0
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(stderr, "receptorctl:", err)
		return 1
	}
	return 0
}

func printHealth(w io.Writer, h diag.HealthResponse) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Node:\t%s\n", h.NodeName)
	fmt.Fprintf(tw, "Version:\t%s\n", h.ReceptordVersion)
	fmt.Fprintf(tw, "Kernel:\t%s\n", h.KernelRelease)
	if h.DrainPath != "" {
		fmt.Fprintf(tw, "Drain Path:\t%s\n", h.DrainPath)
	}
	if h.FlushIntervalMs > 0 {
		fmt.Fprintf(tw, "Flush Interval:\t%dms\n", h.FlushIntervalMs)
	}
	fmt.Fprintf(tw, "Harvest Windows:\t%d\n", h.HarvestWindows)
	if h.LastHarvestTime != "" {
		fmt.Fprintf(tw, "Last Harvest:\t%s\n", h.LastHarvestTime)
	}
	fmt.Fprintf(tw, "Tracked Cgroups:\t%d\n", h.TrackedCgroups)
	fmt.Fprintf(tw, "Flow Map:\t%d / %d (%.1f%%)\n",
		h.FlowMap.ActiveEntries, h.FlowMap.Capacity, h.FlowMap.Utilization*100)
	fmt.Fprintf(tw, "Ringbuf Dropped:\t%d\n", h.LostEvents.RingbufEventsDropped)
	fmt.Fprintf(tw, "gRPC Batches Dropped:\t%d\n", h.LostEvents.GrpcBatchesDropped)
	fmt.Fprintf(tw, "SKB Events Filtered:\t%d\n", h.LostEvents.SkbEventsFiltered)
	fmt.Fprintf(tw, "SockCtx Misses:\t%d\n", h.LostEvents.SockCtxMisses)
	fmt.Fprintf(tw, "Precursors Ratelimited:\t%d\n", h.LostEvents.PrecursorEventsRatelimited)
	_ = tw.Flush()
}

func printFeatures(w io.Writer, f diag.FeaturesResponse) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Active Features:\t%s\n", joinOrNone(f.ActiveFeatures))
	fmt.Fprintf(tw, "Loaded Programs (%d):\t%s\n", len(f.LoadedPrograms), joinOrNone(f.LoadedPrograms))
	fmt.Fprintf(tw, "Skipped Programs (%d):\t%s\n", len(f.SkippedPrograms), joinOrNone(f.SkippedPrograms))
	_ = tw.Flush()
}

func printFlows(w io.Writer, fl diag.FlowsResponse) {
	fmt.Fprintf(w, "Window: [%d, %d] mono_ns", fl.WindowStartMonoNs, fl.WindowEndMonoNs)
	if fl.LastHarvestTime != "" {
		fmt.Fprintf(w, " (harvested %s)", fl.LastHarvestTime)
	}
	fmt.Fprintln(w)
	if len(fl.Workloads) == 0 {
		fmt.Fprintln(w, "(no active workloads in latest window)")
		return
	}

	for _, wl := range fl.Workloads {
		fmt.Fprintf(w, "\nWorkload cgroup=%d", wl.CgroupID)
		switch {
		case wl.Namespace != "" || wl.PodName != "":
			fmt.Fprintf(w, " pod=%s/%s", wl.Namespace, wl.PodName)
			if wl.ContainerName != "" {
				fmt.Fprintf(w, " container=%s", wl.ContainerName)
			}
		case wl.SystemdUnit != "":
			fmt.Fprintf(w, " unit=%s", wl.SystemdUnit)
		case wl.CgroupID == 0:
			fmt.Fprint(w, " scope=node")
		}
		if wl.CgroupPath != "" {
			fmt.Fprintf(w, " path=%s", wl.CgroupPath)
		}
		fmt.Fprintln(w)

		if r := wl.Resources; r != nil {
			fmt.Fprintf(w, "  Resources: cpu_delta=%dus throttled=%dus mem=%dB peak=%dB psi_some(cpu/mem/io)=%d/%d/%dus\n",
				r.CPUUsageDeltaUsec, r.CPUThrottledDeltaUsec,
				r.MemoryCurrentBytes, r.MemoryPeakBytes,
				r.PSICPUSomeDeltaUsec, r.PSIMemSomeDeltaUsec, r.PSIIOSomeDeltaUsec)
		}

		if len(wl.Flows) > 0 {
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  DIR\tPROTO\tREMOTE\tLOCAL_PORT\tTX_B\tRX_B\tTX_PKT\tRX_PKT\tCONN(A/OK/ERR)\tRETX\tSRTT_AVG_US")
			for _, f := range wl.Flows {
				remote := formatEndpoint(f.RemoteIP, f.RemotePort)
				var avgRTT uint64
				if f.SrttSamples > 0 {
					avgRTT = f.SrttSumUs / uint64(f.SrttSamples)
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d/%d/%d\t%d\t%d\n",
					f.Direction, f.Protocol, remote, f.LocalPort,
					f.TxBytes, f.RxBytes, f.TxPackets, f.RxPackets,
					f.ConnectAttempts, f.ConnectSuccesses, f.ConnectFailures,
					f.Retransmits, avgRTT)
			}
			_ = tw.Flush()
		}

		if len(wl.Signals) > 0 {
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  SIGNAL\tDIR\tPROTO\tREMOTE\tLOCAL_PORT\tREASON\tMONO_NS")
			for _, s := range wl.Signals {
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%d\t%d\t%d\n",
					s.Kind, s.Direction, s.Protocol, formatEndpoint(s.RemoteIP, s.RemotePort),
					s.LocalPort, s.ReasonCode, s.MonoNs)
			}
			_ = tw.Flush()
		}
	}
}

func formatEndpoint(ip string, port uint32) string {
	if ip == "" {
		return "-"
	}
	if port == 0 {
		return ip
	}
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}
