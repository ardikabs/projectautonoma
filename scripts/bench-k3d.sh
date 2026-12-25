#!/usr/bin/env bash
# Zero-impact benchmark of receptord in the k3d cluster autonoma-e2e (SRS AC-4).
# Run it with `make bench`. It is a measurement, not a test: it exits 0 whatever
# the verdicts say, and non-zero only when the harness itself broke.
#
# What it does, in order:
#   1. reuses the cluster autonoma-e2e (for example one kept with E2E_KEEP=1),
#      or creates it, builds the images (make images), imports them and applies
#      deploy/k8s, the same steps as scripts/e2e-k3d.sh
#   2. applies test/bench (namespace bench: nginx with a Service, and a fortio
#      pod), finds receptord's container cgroup in the k3d node, and checks
#      that the cgroup files can be read
#   3. runs one discarded warm-up load run, then BENCH_RUNS runs per arm,
#      alternating OFF, ON, OFF, ON, ... Each run is
#          kubectl --context k3d-autonoma-e2e -n bench exec fortio -- \
#              fortio load -qps <Q> -c 16 -t <D>s -r <R> -json - \
#              http://nginx.bench.svc/
#      -r is fortio's histogram resolution (see BENCH_RESOLUTION): the p99 it
#      reports is interpolated inside a histogram bucket, and with the default
#      resolution of 1 ms every request of this benchmark lands in the first
#      few buckets, far too coarse to see a 1.5 % effect.
#      OFF: the receptord DaemonSet is patched with a nodeSelector that matches
#           no node, so the pod is gone and its BPF programs are detached.
#      ON:  the patch is removed and the pod is back and streaming.
#   4. during every run, every 5 s, runs the same two probes in both arms: one
#      docker exec into the k3d node and one read of nucleusd's /v1/nodes. In an
#      ON run the probes record receptord's cgroup cpu.stat usage_usec,
#      memory.stat anon and memory.current, and the peak active_flow_entries
#      from nucleusd; in an OFF run the answers are discarded. The probes run in
#      both arms so that they cannot be what differs between ON and OFF.
#   5. prints a markdown report (also saved) with one row per run, the p99 mean
#      and standard deviation per arm, the p99 delta, the OFF-vs-OFF spread as
#      the noise floor, receptord's CPU and RSS, and a verdict per threshold
#   6. puts receptord back ON, and deletes what it created (see BENCH_KEEP)
#
# Verdicts, against the SRS thresholds:
#   p99 delta  < 1.5 %        PASS if the delta is below it; else INCONCLUSIVE if
#                             the OFF-vs-OFF noise floor exceeds 1.5 %; else FAIL
#   CPU        < 2 % of one core   worst run mean over the valid ON runs
#   RSS        < 96 MiB            peak memory.stat anon over the valid ON runs
# A run is INVALID, and left out of every figure, when its error rate is above
# 0.1 %, or, for an ON run, when receptord's pod or container was replaced or
# restarted during it, or fewer than 60 % of the expected samples (one per 5 s)
# could be read.
#
# Ctrl-C while the script runs is safe: receptord is put back ON, and Ctrl-C is
# ignored while that happens (up to about 2 minutes). If the script is killed
# with SIGKILL it cannot do that; it prints the command that does, at the moment
# it switches receptord OFF.
#
# Every kubectl call is pinned to the context k3d-autonoma-e2e, and cluster
# creation does not switch your current kubectl context. The node's cgroup
# files are read with docker exec into the container k3d-autonoma-e2e-server-0.
# The BPF programs are counted the way scripts/e2e-k3d.sh does, with bpftool
# from the dev image on the Docker daemon, when that image exists and the
# daemon's kernel is the node's (otherwise OFF and ON are not verified at the
# kernel and the report says so).
#
# Environment:
#   BENCH_QPS=5000         requested queries per second, all connections together
#   BENCH_DURATION=60      seconds per run
#   BENCH_RUNS=3           measured runs per arm
#   BENCH_WARMUP=1         1 to run the discarded warm-up run, 0 to skip it
#   BENCH_SETTLE=15        seconds to wait after each ON or OFF switch
#   BENCH_RESOLUTION=0.00001  fortio -r, the resolution of its latency histogram
#                          in seconds; fortio advises a tenth of the typical
#                          latency, its default is 0.001
#   BENCH_OUT_DIR=.bench   where results go, in a directory per run; a relative
#                          path is relative to the directory you run it from
#   BENCH_KEEP=1           keep what the script created (default: delete the
#                          cluster if the script created it, else delete only
#                          the bench namespace); receptord is put back ON either
#                          way
#   BENCH_DEV_IMAGE=receptord-dev:latest  dev image that provides bpftool
#   BENCH_FORTIO_ARGS=     extra fortio load flags, word-split, for example
#                          -keepalive=false to open a connection per request
#
# Offline modes, which touch no cluster and need only awk and jq:
#   scripts/bench-k3d.sh --report <runs.tsv>       print the report for a saved run
#   scripts/bench-k3d.sh --parse-fortio <file>     print the row parsed from a
#                                                  fortio -json - output
#
# Needs: docker, k3d, kubectl, jq, awk, make.

# The jq and sh programs are single-quoted on purpose: $uid and friends are jq
# or sh variables, not ones of this shell.
# shellcheck disable=SC2016

set -euo pipefail

CLUSTER=autonoma-e2e
CTX=k3d-${CLUSTER}
NS=autonoma-system
BENCH_NS=bench
SERVER_CONTAINER=k3d-$CLUSTER-server-0
OFF_KEY=autonoma.dev/bench-off
TARGET=http://nginx.bench.svc/
CONNS=16
SAMPLE_EVERY=5

QPS=${BENCH_QPS:-5000}
DURATION=${BENCH_DURATION:-60}
RUNS=${BENCH_RUNS:-3}
WARMUP=${BENCH_WARMUP:-1}
SETTLE=${BENCH_SETTLE:-15}
RESOLUTION=${BENCH_RESOLUTION:-0.00001}
KEEP=${BENCH_KEEP:-0}
OUT_BASE=${BENCH_OUT_DIR:-.bench}
DEV_IMAGE=${BENCH_DEV_IMAGE:-receptord-dev:latest}
FORTIO_EXTRA=${BENCH_FORTIO_ARGS:-}

# The thresholds are the SRS's (AC-4, NFR-4), not knobs.
P99_MAX=1.5    # percent
CPU_MAX=2      # percent of one core
RSS_MAX_MIB=96 # MiB
ERR_MAX=0.1    # percent; a run above it is INVALID
MIN_SAMPLE_PCT=60 # an ON run with fewer than this percent of the expected samples is INVALID
PROBE_TIMEOUT=5   # seconds a probe inside a run (kubectl get, docker exec) may take
SRS_RPS=50000  # the load AC-4 is stated at

# receptord's BPF programs, matched by name prefix, as in scripts/e2e-k3d.sh.
PROG_RE='^(tcp_|udp_|skb_drop)'

log() { printf '==> %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# --------------------------------------------------------- parsing and report

# parse_fortio <file>
# <file> is what `fortio load -json -` wrote to stdout. Prints one tab-separated
# line: actual_qps errors total error_percent p50_ms p90_ms p99_ms max_ms.
#
# The field names come from fortio's Go structs, which have no json tags, so
# they are the field names (checked against v1.77.0): ActualQPS (float),
# RetCodes (map of HTTP status to count, JSON keys are strings, -1 is a socket
# error), DurationHistogram.Max and DurationHistogram.Percentiles[] with
# Percentile and Value. Latencies are in seconds. The default -p list is
# 50,75,90,99,99.9. A request counts as an error unless its status is 200,
# which is the only status fortio treats as success.
parse_fortio() {
	local body
	# The JSON is the object that starts at the first line beginning with "{".
	# Anything fortio printed before or after it on stdout is dropped.
	body=$(awk '/^\{/ { p = 1 } p { print } p && (/^\}[ \t]*$/ || /^\{.*\}[ \t]*$/) { exit }' "$1") || return 1
	[ -n "$body" ] || return 1
	printf '%s\n' "$body" | jq -r '
		def ms: if . == null then error("a latency field is missing") else . * 1000 end;
		def pct($p): ((.DurationHistogram.Percentiles // [])
			| map(select(((.Percentile - $p) | (. < 0.001 and . > -0.001))))
			| .[0].Value) | ms;
		(.RetCodes // {}) as $rc
		| ($rc | to_entries | map(.value) | add // 0) as $total
		| ($rc["200"] // 0) as $ok
		| [ (.ActualQPS // error("ActualQPS is missing")),
		    ($total - $ok),
		    $total,
		    (if $total > 0 then ($total - $ok) * 100 / $total else 100 end),
		    pct(50), pct(90), pct(99),
		    (.DurationHistogram.Max | ms) ]
		| @tsv'
}

# summarize_samples <file>
# <file> has one sample per line: uptime_seconds usage_usec anon_bytes
# memory_current_bytes active_flow_entries. Prints one tab-separated line:
# cpu_mean_percent cpu_peak_percent rss_peak_mib mem_current_peak_mib
# flows_peak samples. The CPU figures are percent of one core, the delta of
# usage_usec over the delta of uptime (both read inside the k3d node, so no
# clock of this host is involved): cpu_mean spans the whole run, cpu_peak is the
# highest single interval. They are "na" with fewer than two samples or when the
# counter went backwards (a restarted container).
summarize_samples() {
	awk '
		NF >= 4 && $1 ~ /^[0-9.]+$/ {
			n++
			up[n] = $1 + 0
			use[n] = $2 + 0
			if ($3 + 0 > rss) rss = $3 + 0
			if ($4 + 0 > cur) cur = $4 + 0
			if ($5 ~ /^[0-9]+$/) {
				if (!hf || $5 + 0 > flows) flows = $5 + 0
				hf = 1
			}
		}
		END {
			mean = "na"; peak = "na"
			if (n >= 2 && up[n] > up[1]) {
				mean = (use[n] - use[1]) / ((up[n] - up[1]) * 1e6) * 100
				bad = (mean < 0)
				for (i = 2; i <= n; i++) {
					dt = (up[i] - up[i - 1]) * 1e6
					if (dt <= 0) continue
					c = (use[i] - use[i - 1]) / dt * 100
					if (c < 0) bad = 1
					if (c > pk) pk = c
				}
				peak = pk + 0
				if (bad) { mean = "na"; peak = "na" }
			}
			if (mean != "na") { mean = sprintf("%.3f", mean); peak = sprintf("%.3f", peak) }
			printf "%s\t%s\t%s\t%s\t%s\t%d\n", mean, peak,
				(n ? sprintf("%.1f", rss / 1048576) : "na"),
				(n ? sprintf("%.1f", cur / 1048576) : "na"),
				(hf ? flows : "na"), n
		}' "$1"
}

# render_report <runs.tsv> [env.txt]
# Prints the markdown report. runs.tsv has one run per line, 20 tab-separated
# columns (no header, "-" or "na" where there is no value):
#   1 seq (0 is the warm-up)   2 arm (OFF or ON)    3 status (warmup, valid, invalid)
#   4 note                     5 requested QPS      6 actual QPS
#   7 errors                   8 requests           9 error %
#  10 p50 ms  11 p90 ms  12 p99 ms  13 max ms
#  14 receptord CPU % (run mean)   15 CPU % (highest interval)
#  16 peak anon MiB   17 peak memory.current MiB   18 peak active_flow_entries
#  19 samples   20 receptord restarts during the run
render_report() {
	local runs=$1 envf=${2:-}
	printf '## receptord zero-impact benchmark (SRS AC-4)\n\n'
	if [ -n "$envf" ] && [ -f "$envf" ]; then
		sed 's/^/- /' "$envf"
		printf '\n'
	fi
	awk -F'\t' \
		-v p99max="$P99_MAX" -v cpumax="$CPU_MAX" -v rssmax="$RSS_MAX_MIB" \
		-v errmax="$ERR_MAX" -v srsrps="$SRS_RPS" -v every="$SAMPLE_EVERY" '
		function num(x) { return x != "na" && x != "-" && x != "" }
		function fmt(x, d) { return num(x) ? sprintf("%." d "f", x + 0) : "n/a" }
		function mean(a, n,   i, s) { s = 0; for (i = 1; i <= n; i++) s += a[i]; return s / n }
		function sdev(a, n, m,   i, s) {
			s = 0
			for (i = 1; i <= n; i++) s += (a[i] - m) * (a[i] - m)
			return sqrt(s / (n - 1))
		}
		function amax(a, n,   i, m) { m = a[1]; for (i = 2; i <= n; i++) if (a[i] > m) m = a[i]; return m }
		function amin(a, n,   i, m) { m = a[1]; for (i = 2; i <= n; i++) if (a[i] < m) m = a[i]; return m }
		# "mean +/- sample standard deviation"; the deviation needs two runs
		function pm(a, n, d,   m) {
			if (n == 0) return "n/a"
			m = mean(a, n)
			if (n == 1) return sprintf("%." d "f (1 run, no deviation)", m)
			return sprintf("%." d "f +/- %." d "f", m, sdev(a, n, m))
		}
		function spread(a, n,   m) {
			m = mean(a, n)
			return m > 0 ? (amax(a, n) - amin(a, n)) / m * 100 : 0
		}
		BEGIN {
			print "### Runs"
			print ""
			print "| run | arm | requested QPS | actual QPS | errors / requests | error % | p50 ms | p90 ms | p99 ms | max ms | status |"
			print "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
		}
		{
			seq = $1; arm = $2; st = $3
			if (st == "warmup") label = "warm-up, discarded"
			else if (st == "valid") label = "valid"
			else label = "INVALID: " $4
			if (seq == 0) shown = "warm-up"; else shown = seq
			printf "| %s | %s | %s | %s | %s / %s | %s | %s | %s | %s | %s | %s |\n", shown, arm, $5, fmt($6, 1),
				$7, $8, fmt($9, 3), fmt($10, 3), fmt($11, 3), fmt($12, 3), fmt($13, 3), label
			if (reqq == "") reqq = $5
			if (st == "valid") {
				if (arm == "OFF") { nOff++; off[nOff] = $12 + 0; offq[nOff] = $6 + 0 }
				else {
					nOn++; on[nOn] = $12 + 0; onq[nOn] = $6 + 0
					if (num($14)) { nCpu++; cpuM[nCpu] = $14 + 0 }
					if (num($15)) { nPk++; cpuP[nPk] = $15 + 0 }
					if (num($16)) { nRss++; rss[nRss] = $16 + 0 }
					if (num($18)) { nFl++; fl[nFl] = $18 + 0 }
				}
				nValid++
				q[nValid] = $6 + 0
			}
			if (arm == "ON" && st != "warmup") {
				nRow++
				rrow[nRow] = sprintf("| %s | %s | %s | %s | %s | %s | %s | %s | %s |", seq, fmt($14, 2), fmt($15, 2),
					fmt($16, 1), fmt($17, 1), fmt($18, 0), (num($19) ? $19 : "n/a"), (num($20) ? $20 : "n/a"),
					(st == "valid" ? "valid" : "INVALID"))
			}
		}
		END {
			if (nOff > 0) mOff = mean(off, nOff)
			if (nOn > 0) mOn = mean(on, nOn)
			haveDelta = (nOff > 0 && nOn > 0 && mOff > 0)
			if (haveDelta) delta = (mOn - mOff) / mOff * 100
			haveNoise = (nOff >= 2 && mOff > 0)
			if (haveNoise) noise = spread(off, nOff)

			print ""
			print "### p99 latency"
			print ""
			print "| | OFF | ON |"
			print "| --- | --- | --- |"
			printf "| valid runs | %d | %d |\n", nOff, nOn
			printf "| p99 ms, mean +/- stddev | %s | %s |\n", pm(off, nOff, 3), pm(on, nOn, 3)
			printf "| actual QPS, mean | %s | %s |\n", (nOff ? sprintf("%.1f", mean(offq, nOff)) : "n/a"), (nOn ? sprintf("%.1f", mean(onq, nOn)) : "n/a")
			print ""
			print "| measure | value |"
			print "| --- | --- |"
			printf "| p99 delta, (ON mean - OFF mean) / OFF mean | %s |\n", (haveDelta ? sprintf("%+.2f %%", delta) : "n/a")
			printf "| OFF-vs-OFF spread, (max - min of OFF p99) / OFF mean: the noise floor | %s |\n", (haveNoise ? sprintf("%.2f %%", noise) : (nOff >= 2 ? "n/a (the OFF p99 mean is 0)" : "n/a (needs 2 valid OFF runs)"))
			printf "| ON-vs-ON spread, the same for the ON runs, for reference | %s |\n", ((nOn >= 2 && mOn > 0) ? sprintf("%.2f %%", spread(on, nOn)) : "n/a")

			print ""
			print "### receptord during the ON runs"
			print ""
			printf "Sampled about every %d s from the cgroup of the receptord container. CPU is percent of one core, RSS is memory.stat anon; memory.current also counts BPF map memory.\n\n", every
			print "| run | CPU %, run mean | CPU %, highest interval | peak anon RSS MiB | peak memory.current MiB | peak active_flow_entries | samples | restarts | status |"
			print "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
			for (i = 1; i <= nRow; i++) print rrow[i]

			print ""
			print "### Verdicts"
			print ""
			print "```"
			if (nOff < 2 || nOn < 1)
				printf "INCONCLUSIVE  p99 delta: needs at least 2 valid OFF runs (for the noise floor) and 1 valid ON run, have %d and %d\n", nOff, nOn
			else if (!haveDelta)
				printf "INCONCLUSIVE  p99 delta: the OFF p99 mean is %.3f ms, so a relative delta is undefined (is fortio reporting latencies?)\n", mOff
			else if (delta < p99max) {
				printf "PASS  p99 delta %+.2f %% is below %.1f %% (OFF %.3f ms, ON %.3f ms, noise floor %.2f %%)\n", delta, p99max, mOff, mOn, noise
				if (delta < 0)
					printf "NOTE  ON was faster than OFF by %.2f %%: a sensor cannot speed the service up, so read this as run-to-run noise or drift (OFF-vs-OFF spread %.2f %%), not as a gain\n", -delta, noise
				if (noise > p99max)
					printf "NOTE  the noise floor %.2f %% is above %.1f %%: this run cannot resolve a delta that small, so read the PASS as weak\n", noise, p99max
			} else if (noise > p99max)
				printf "INCONCLUSIVE  p99 delta %+.2f %% is not below %.1f %%, but the OFF-vs-OFF noise floor %.2f %% is above it: the difference is within run-to-run noise; rerun on a quieter machine, with a lower BENCH_QPS or more BENCH_RUNS\n", delta, p99max, noise
			else
				printf "FAIL  p99 delta %+.2f %% is not below %.1f %% and the noise floor is only %.2f %% (OFF %.3f ms, ON %.3f ms)\n", delta, p99max, noise, mOff, mOn

			if (nCpu == 0)
				print "INCONCLUSIVE  receptord CPU: no valid ON run has two usable samples"
			else {
				w = amax(cpuM, nCpu)
				printf "%s  receptord CPU %.2f %% of one core (worst run mean of %d valid ON runs, limit < %.1f %%; highest %d s interval %s %%)\n",
					(w < cpumax ? "PASS" : "FAIL"), w, nCpu, cpumax, every, (nPk ? sprintf("%.2f", amax(cpuP, nPk)) : "n/a")
			}

			if (nRss == 0)
				print "INCONCLUSIVE  receptord RSS: no valid ON run has a sample"
			else {
				w = amax(rss, nRss)
				printf "%s  receptord peak RSS (anon) %.1f MiB (limit < %d MiB)\n", (w < rssmax ? "PASS" : "FAIL"), w, rssmax
			}

			if (nFl == 0) print "INFO  peak active_flow_entries: unavailable"
			else printf "INFO  peak active_flow_entries at a sample: %d\n", amax(fl, nFl)

			if (nValid == 0)
				printf "WARNING  every measured run was INVALID (error rate above %.1f %%): the load is too high for this machine, lower BENCH_QPS\n", errmax
			else {
				lo = amin(q, nValid)
				if (lo < 0.95 * reqq)
					printf "WARNING  the lowest actual QPS was %.1f, %.0f %% of the %d requested: the load generator or nginx saturated, so p99 includes queueing; lower BENCH_QPS\n", lo, lo / reqq * 100, reqq
			}
			if (reqq + 0 < srsrps)
				printf "NOTE  the load was %d req/s; SRS AC-4 is stated at %d req/s with wrk2 or iperf3, so a PASS here does not establish AC-4 at that load\n", reqq, srsrps
			print "```"
		}' "$runs"
}

# ----------------------------------------------------------- offline modes

case "${1:-}" in
--report)
	[ -n "${2:-}" ] || die "usage: $0 --report <runs.tsv>"
	[ -s "$2" ] || die "$2 is missing or empty"
	render_report "$2" "$(dirname "$2")/env.txt"
	exit 0
	;;
--parse-fortio)
	[ -n "${2:-}" ] || die "usage: $0 --parse-fortio <fortio-output-file>"
	[ -s "$2" ] || die "$2 is missing or empty"
	parse_fortio "$2" || die "$2 does not hold the JSON of a fortio load run"
	exit 0
	;;
-h | --help)
	sed -n '2,/^# Needs:/p' "$0" | sed 's/^# \{0,1\}//'
	exit 0
	;;
"") ;;
*) die "unknown argument $1 (see $0 --help)" ;;
esac

# ---------------------------------------------------------------- preflight

is_posint() {
	case $1 in '' | *[!0-9]*) return 1 ;; esac
	[ "$1" -gt 0 ]
}
is_posint "$QPS" || die "BENCH_QPS is $QPS, want a positive integer"
is_posint "$DURATION" || die "BENCH_DURATION is $DURATION, want a positive integer (seconds)"
is_posint "$RUNS" || die "BENCH_RUNS is $RUNS, want a positive integer"
is_posint "$SETTLE" || die "BENCH_SETTLE is $SETTLE, want a positive integer (seconds)"
awk -v r="$RESOLUTION" 'BEGIN { exit !(r ~ /^[0-9.]+([eE]-?[0-9]+)?$/ && r + 0 > 0 && r + 0 <= 0.01) }' ||
	die "BENCH_RESOLUTION is $RESOLUTION, want a number of seconds above 0 and at most 0.01"
case "$WARMUP" in
0 | 1) ;;
*) die "BENCH_WARMUP is $WARMUP, want 0 or 1" ;;
esac
case "$KEEP" in
0 | 1) ;;
*) die "BENCH_KEEP is $KEEP, want 0 or 1" ;;
esac

# Results go where the caller said, so resolve a relative path before the cd.
case "$OUT_BASE" in
/*) ;;
*) OUT_BASE=$PWD/$OUT_BASE ;;
esac

cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in docker k3d kubectl make jq awk; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required but not on PATH"
done
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable (is Colima or Docker Desktop running?)"
[ -d test/bench ] || die "test/bench not found: run this from the repository (scripts/bench-k3d.sh)"

# ------------------------------------------------------------------ cleanup

LOAD_PID=""
CLUSTER_TOUCHED=0
CREATED=0
PATCHED=0

kc() { kubectl --context "$CTX" "$@"; }
# kq is kc with a request timeout, for the one-shot reads inside a run or a poll:
# a kubectl get that hangs would otherwise hang the benchmark. Not for watches
# (rollout status, wait), which a request timeout would cut short.
kq() { kc --request-timeout="${PROBE_TIMEOUT}s" "$@"; }

REVERT_CMD="kubectl --context $CTX -n $NS patch ds receptord --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":null}}}}'"

# diagnostics prints what is needed to see why a run failed. Every call has
# the request timeout, so a hung API server cannot hang the cleanup.
diagnostics() {
	log "diagnostics (the run failed)"
	kq get nodes -o wide || true
	kq -n "$NS" get pods -o wide || true
	kq get csr || true
	kq -n "$NS" describe pod -l app.kubernetes.io/name=receptord || true
	kq -n "$NS" logs ds/receptord --tail=60 || true
	kq -n "$BENCH_NS" get pods -o wide || true
	kq -n "$BENCH_NS" describe pod fortio || true
}

# restore_on removes the OFF patch and waits for receptord. It is the same
# patch set_on sends, and sending it when no patch is there changes nothing.
# The patch has the request timeout; the rollout wait has its own.
restore_on() {
	log "putting receptord back ON"
	if kq -n "$NS" patch ds receptord --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":null}}}}' >/dev/null; then
		kc -n "$NS" rollout status ds/receptord --timeout=120s >&2 || true
	else
		log "WARNING: could not remove the OFF patch, receptord is still OFF: run $REVERT_CMD"
	fi
}

# cleanup puts receptord back ON first, then prints the diagnostics of a
# failed run, then removes what the script created. A cluster the script
# created and is about to delete needs no restore, and its diagnostics come
# before the deletion.
cleanup() {
	local rc=$?
	trap - EXIT
	local restore=0
	if [ "$CLUSTER_TOUCHED" = 1 ] && [ "$PATCHED" = 1 ] && { [ "$KEEP" = 1 ] || [ "$CREATED" != 1 ]; }; then
		restore=1
		# A second Ctrl-C must not cut the restore short and leave receptord
		# OFF. Signals ignored here are ignored by the kubectl children too,
		# so they stay ignored only until the restore is done.
		trap '' INT TERM
	fi
	if [ -n "$LOAD_PID" ]; then
		kill "$LOAD_PID" 2>/dev/null || true
		wait "$LOAD_PID" 2>/dev/null || true
	fi
	if [ "$restore" = 1 ]; then
		log "restoring receptord: Ctrl-C is ignored until it is done (up to about 2 minutes)"
		restore_on
		trap - INT TERM
	fi
	if [ "$CLUSTER_TOUCHED" = 1 ]; then
		if [ "$rc" -ne 0 ]; then
			diagnostics >&2
		fi
		if [ "$KEEP" != 1 ] && [ "$CREATED" = 1 ]; then
			log "deleting cluster $CLUSTER"
			k3d cluster delete "$CLUSTER" >&2 || true
		else
			if [ "$KEEP" = 1 ]; then
				log "BENCH_KEEP=1: keeping the cluster and the $BENCH_NS namespace (delete them with: kubectl --context $CTX delete namespace $BENCH_NS; k3d cluster delete $CLUSTER)"
			else
				log "deleting namespace $BENCH_NS"
				kc delete namespace "$BENCH_NS" --ignore-not-found --wait=false >&2 || true
			fi
		fi
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# poll <timeout-seconds> <interval-seconds> <command...>
# Runs the command until it succeeds. Returns 1 once the timeout passes.
poll() {
	local timeout=$1 interval=$2 end
	shift 2
	end=$((SECONDS + timeout))
	while :; do
		if "$@"; then
			return 0
		fi
		if [ "$SECONDS" -ge "$end" ]; then
			return 1
		fi
		sleep "$interval"
	done
}

# with_timeout <seconds> <command...>
# Runs an external command and gives up on it after the timeout, with timeout(1)
# or gtimeout when the host has one (macOS does not by default), else by
# polling the background process. Fails when the command fails or is killed.
TIMEOUT_BIN=
if command -v timeout >/dev/null 2>&1; then
	TIMEOUT_BIN=timeout
elif command -v gtimeout >/dev/null 2>&1; then
	TIMEOUT_BIN=gtimeout
fi
with_timeout() {
	local secs=$1 pid rc=0 start=$SECONDS
	shift
	if [ -n "$TIMEOUT_BIN" ]; then
		"$TIMEOUT_BIN" "$secs" "$@"
		return
	fi
	"$@" &
	pid=$!
	while kill -0 "$pid" 2>/dev/null; do
		if [ $((SECONDS - start)) -gt "$secs" ]; then
			kill "$pid" 2>/dev/null || true
			break
		fi
		sleep 0.1
	done
	# stderr of wait carries bash's "Terminated" notice for the killed command
	wait "$pid" 2>/dev/null || rc=$?
	return "$rc"
}

# tsv <field...> joins its arguments with tabs.
tsv() {
	local IFS=$'\t'
	printf '%s\n' "$*"
}

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
RUN_DIR=$OUT_BASE/$STAMP
mkdir -p "$RUN_DIR" || die "cannot create $RUN_DIR"
# Keep the results out of git without touching the repository's .gitignore.
[ -e "$OUT_BASE/.gitignore" ] || printf '*\n' >"$OUT_BASE/.gitignore"
RUNS_TSV=$RUN_DIR/runs.tsv
ENV_FILE=$RUN_DIR/env.txt
: >"$RUNS_TSV"
log "results go to $RUN_DIR"

# ------------------------------------------------------------------ cluster

cluster_exists() { docker container inspect "$SERVER_CONTAINER" >/dev/null 2>&1; }
cluster_running() {
	[ "$(docker container inspect -f '{{.State.Running}}' "$SERVER_CONTAINER")" = true ]
}

CLUSTER_TOUCHED=1
if cluster_exists; then
	log "cluster $CLUSTER exists, reusing it"
	if ! cluster_running; then
		log "starting cluster $CLUSTER"
		k3d cluster start "$CLUSTER" --wait --timeout 180s
	fi
	if ! kubectl config get-contexts "$CTX" >/dev/null 2>&1; then
		k3d kubeconfig merge "$CLUSTER" --kubeconfig-merge-default --kubeconfig-switch-context=false
	fi
else
	log "creating cluster $CLUSTER (1 server, 0 agents)"
	CREATED=1
	# traefik and servicelb are not used; leaving them out saves image pulls.
	k3d cluster create "$CLUSTER" --servers 1 --agents 0 \
		--wait --timeout 180s \
		--kubeconfig-switch-context=false \
		--k3s-arg '--disable=traefik@server:*' \
		--k3s-arg '--disable=servicelb@server:*'
fi

log "waiting for the node and CoreDNS"
kc wait --for=condition=Ready node --all --timeout=120s
kc -n kube-system rollout status deploy/coredns --timeout=120s

# Deploy receptord and nucleusd when they are not there. An existing deployment
# is used as it is, so a cluster kept by E2E_KEEP=1 is measured as e2e left it.
if kc -n "$NS" get ds/receptord statefulset/nucleusd >/dev/null 2>&1; then
	log "receptord and nucleusd are already deployed"
else
	log "building images"
	make images
	log "importing images into $CLUSTER"
	k3d image import receptord:dev nucleusd:dev -c "$CLUSTER"
	log "applying deploy/k8s"
	kc apply -k deploy/k8s
fi

# set_on / set_off also do this on every switch; this is the first one.
log "waiting for nucleusd and receptord"
kc -n "$NS" rollout status statefulset/nucleusd --timeout=180s ||
	die "nucleusd did not roll out: kubectl --context $CTX -n $NS describe pod -l app.kubernetes.io/name=nucleusd"
kc -n "$NS" rollout status ds/receptord --timeout=180s ||
	die "receptord did not roll out. If its log shows 'operation not permitted' on a bpf call, see Seccomp fallback in docs/mvp-e2e-results.md"

# ---------------------------------------------------------- bench workload

if kc get namespace e2e >/dev/null 2>&1; then
	log "warning: namespace e2e exists; its pods make a connection every 5 s, which is small but is not part of the benchmark (kubectl --context $CTX delete namespace e2e)"
fi

# An earlier run deletes the namespace without waiting; applying into one that
# is still terminating fails.
bench_ns_gone() { ! kc get namespace "$BENCH_NS" >/dev/null 2>&1; }
if [ "$(kc get namespace "$BENCH_NS" -o jsonpath='{.status.phase}' 2>/dev/null)" = Terminating ]; then
	log "waiting for the previous $BENCH_NS namespace to finish terminating"
	poll 120 2 bench_ns_gone || die "namespace $BENCH_NS is still terminating after 120s"
fi

log "applying test/bench"
kc apply -k test/bench
kc -n "$BENCH_NS" rollout status deploy/nginx --timeout=240s ||
	die "nginx did not roll out: kubectl --context $CTX -n $BENCH_NS describe pod -l app=nginx"
kc -n "$BENCH_NS" wait --for=condition=Ready pod/fortio --timeout=240s ||
	die "the fortio pod is not Ready: kubectl --context $CTX -n $BENCH_NS describe pod fortio"

# ---------------------------------------------------------- nucleusd reading

# nucleusd's HTTP API through the API server's service proxy: no port-forward
# process to keep alive, and nothing listens on this host.
nodes_json() { kq get --raw "/api/v1/namespaces/$NS/services/nucleusd:http/proxy/v1/nodes"; }
nodes_batches() { nodes_json | jq -e 'map(.batches) | add // 0'; }
flows_now() {
	local v
	v=$(nodes_json 2>/dev/null | jq -r 'map(.self_health.active_flow_entries // 0) | max // "na"' 2>/dev/null) || v=na
	printf '%s\n' "${v:-na}"
}

NODES_API=1
nodes_json >/dev/null 2>&1 || NODES_API=0
if [ "$NODES_API" = 0 ]; then
	log "warning: cannot read nucleusd /v1/nodes through the API server proxy: active_flow_entries and the check that a new receptord streams are skipped"
fi

# --------------------------------------------------------- BPF verification

bpf_progs() {
	with_timeout 30 docker run --rm --privileged "$DEV_IMAGE" bpftool -j prog show |
		jq --arg re "$PROG_RE" '[.[] | select((.name // "") | test($re))] | length'
}
progs_gone() {
	local n
	n=$(bpf_progs) || return 1
	[ "$n" -eq 0 ]
}
progs_loaded() {
	local n
	n=$(bpf_progs) || return 1
	[ "$n" -ge 2 ]
}

VM_KERNEL=$(docker info --format '{{.KernelVersion}}' 2>/dev/null) || VM_KERNEL=
NODE_KERNEL=$(kc get nodes -o jsonpath='{.items[0].status.nodeInfo.kernelVersion}') || NODE_KERNEL=
VERIFY_BPF=1
if ! docker image inspect "$DEV_IMAGE" >/dev/null 2>&1; then
	VERIFY_BPF=0
	log "warning: dev image $DEV_IMAGE not found (run make dev-image): OFF and ON are not verified at the kernel"
elif [ -z "$VM_KERNEL" ] || [ "$VM_KERNEL" != "$NODE_KERNEL" ]; then
	VERIFY_BPF=0
	log "warning: the Docker daemon's kernel (${VM_KERNEL:-unknown}) is not the node's (${NODE_KERNEL:-unknown}): OFF and ON are not verified at the kernel"
fi

# ----------------------------------------------------- receptord's cgroup

# receptord's container cgroup in the k3d node. k3s uses the cgroupfs driver, so
# it is /sys/fs/cgroup/kubepods/[<qos>/]pod<uid>/<containerID>; with the systemd
# driver it would be a .slice path ending in cri-containerd-<containerID>.scope,
# with the pod UID's dashes as underscores. The glob below finds either, at the
# depths 2 to 5, and keeps the paths that mention the pod UID in either form.
# Only shell builtins run in the node, whose image is not guaranteed to have more.
FIND_CGROUP_SH='
cid=$1
uid=$2
uid_us=
rest=$uid
while [ -n "$rest" ]; do
	c=${rest%"${rest#?}"}
	rest=${rest#?}
	[ "$c" = - ] && c=_
	uid_us=$uid_us$c
done
for d in /sys/fs/cgroup/*/*"$cid"* /sys/fs/cgroup/*/*/*"$cid"* /sys/fs/cgroup/*/*/*/*"$cid"* /sys/fs/cgroup/*/*/*/*/*"$cid"*; do
	[ -d "$d" ] || continue
	case $d in
	*"$uid"* | *"$uid_us"*) printf "%s\n" "$d" ;;
	esac
done'

# One sample of a cgroup, read in a single docker exec: the node's uptime (the
# clock the CPU delta is divided by), cpu.stat usage_usec, memory.stat anon and
# memory.current.
SAMPLE_SH='
d=$1
read -r up _ </proc/uptime
u=
a=
while read -r k v; do
	[ "$k" = usage_usec ] && u=$v
done <"$d/cpu.stat"
while read -r k v; do
	[ "$k" = anon ] && a=$v
done <"$d/memory.stat"
read -r c <"$d/memory.current"
echo "$up $u $a $c"'

# sample_node <cgroup-dir> prints "uptime usage_usec anon_bytes current_bytes",
# and fails unless it got four numbers.
sample_node() {
	local line
	line=$(with_timeout "$PROBE_TIMEOUT" docker exec "$SERVER_CONTAINER" sh -c "$SAMPLE_SH" sh "$1" 2>/dev/null) || return 1
	case $line in
	'' | *[!0-9.\ ]*) return 1 ;;
	esac
	# shellcheck disable=SC2086
	set -- $line
	[ "$#" -eq 4 ] || return 1
	printf '%s\n' "$line"
}

# pod_identity prints "<pod uid> <container id> <restart count>" of the current
# receptord pod, tab-separated, and nothing while it has no running container.
# The container ID is as the API reports it (containerd://<id>).
pod_identity() {
	kq -n "$NS" get pod -l app.kubernetes.io/name=receptord -o json 2>/dev/null |
		jq -r '
			.items[0] // empty
			| (.status.containerStatuses // [] | map(select(.name == "receptord")) | .[0]) as $c
			| select($c != null and ($c.containerID // "") != "")
			| [.metadata.uid, $c.containerID, $c.restartCount] | @tsv'
}

# locate_cgroup sets CG_DIR, and CG_UID, CG_CID and CG_RESTARTS, which identify
# the pod and the container the directory belongs to, so that a run can tell at
# its end whether it was still the same one.
CG_DIR=
CG_UID=
CG_CID=
CG_RESTARTS=0
locate_cgroup() {
	local info uid cid restarts hits
	info=$(pod_identity) || return 1
	[ -n "$info" ] || return 1
	IFS=$'\t' read -r uid cid restarts <<<"$info"
	cid=${cid#*://}
	hits=$(with_timeout "$PROBE_TIMEOUT" docker exec "$SERVER_CONTAINER" sh -c "$FIND_CGROUP_SH" sh "$cid" "$uid" 2>/dev/null) || return 1
	[ -n "$hits" ] || return 1
	CG_DIR=${hits%%$'\n'*}
	CG_UID=$uid
	CG_CID=$cid
	CG_RESTARTS=$restarts
	sample_node "$CG_DIR" >/dev/null
}

locate_cgroup_or_die() {
	if ! poll 30 2 locate_cgroup; then
		with_timeout 10 docker exec "$SERVER_CONTAINER" sh -c 'ls -d /sys/fs/cgroup/*/ /sys/fs/cgroup/*/*/ 2>&1 | head -n 30' >&2 || true
		die "could not find or read receptord's container cgroup in $SERVER_CONTAINER (listing above); the benchmark needs cgroup v2 with cpu.stat and memory.stat there, see docs/mvp-e2e-results.md"
	fi
	log "receptord cgroup: $CG_DIR"
}

# ------------------------------------------------------- ON and OFF switches

STATE=unknown

# no_receptord_pod must not mistake a failed read for "no pod".
no_receptord_pod() {
	local out
	out=$(kq -n "$NS" get pods -l app.kubernetes.io/name=receptord -o name 2>/dev/null) || return 1
	[ -z "$out" ]
}
receptord_ready() {
	[ "$(kq -n "$NS" get pod -l app.kubernetes.io/name=receptord -o jsonpath='{.items[0].status.containerStatuses[0].ready}' 2>/dev/null)" = true ]
}
BATCHES_BASE=
batches_advanced() {
	local now
	now=$(nodes_batches) || return 1
	[ "$now" -gt "$BATCHES_BASE" ]
}
nodes_registered() { nodes_json 2>/dev/null | jq -e 'length >= 1' >/dev/null 2>&1; }

settle() {
	log "settling for ${SETTLE}s"
	sleep "$SETTLE"
}

set_off() {
	if [ "$STATE" = OFF ]; then
		return 0
	fi
	log "receptord OFF: patching the DaemonSet with the nodeSelector $OFF_KEY=true, which no node has"
	log "if this script dies without cleaning up (kill -9), put receptord back with: $REVERT_CMD"
	PATCHED=1
	kc -n "$NS" patch ds receptord --type=merge \
		-p "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"$OFF_KEY\":\"true\"}}}}}" >/dev/null
	poll 120 2 no_receptord_pod || die "the receptord pod is still there 120s after the OFF patch"
	if [ "$VERIFY_BPF" = 1 ]; then
		poll 20 1 progs_gone || die "receptord's BPF programs are still loaded 20s after its pod went away, so this is not OFF (is another receptord running on the Docker VM?)"
		log "OFF verified: no receptord BPF programs are loaded"
	fi
	STATE=OFF
	settle
}

set_on() {
	if [ "$STATE" = ON ]; then
		return 0
	fi
	log "receptord ON: removing the nodeSelector patch"
	BATCHES_BASE=
	if [ "$STATE" = OFF ] && [ "$NODES_API" = 1 ]; then
		BATCHES_BASE=$(nodes_batches) || BATCHES_BASE=
	fi
	PATCHED=1
	kc -n "$NS" patch ds receptord --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":null}}}}' >/dev/null
	kc -n "$NS" rollout status ds/receptord --timeout=180s ||
		die "receptord did not roll out. If its log shows 'operation not permitted' on a bpf call, see Seccomp fallback in docs/mvp-e2e-results.md"
	poll 120 2 receptord_ready || die "the receptord container is not ready"
	if [ "$VERIFY_BPF" = 1 ]; then
		poll 30 2 progs_loaded || die "receptord is ready but fewer than 2 of its BPF programs are loaded"
		log "ON verified: receptord BPF programs are loaded"
	fi
	if [ "$NODES_API" = 1 ]; then
		if [ -n "$BATCHES_BASE" ]; then
			poll 60 2 batches_advanced || die "the new receptord is not streaming to nucleusd (batches stayed at $BATCHES_BASE for 60s)"
		else
			poll 60 2 nodes_registered || die "receptord has not registered with nucleusd (/v1/nodes is empty)"
		fi
	fi
	STATE=ON
	settle
}

# Start from ON, so the cgroup can be found and read before any load runs: a
# harness problem there costs seconds, not a 20 minute run.
set_on
locate_cgroup_or_die

# ------------------------------------------------------------- environment

{
	printf 'date (UTC): %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	rev=$(git rev-parse --short HEAD 2>/dev/null) || rev=unknown
	if [ -n "$(git status --porcelain 2>/dev/null)" ]; then rev=$rev+dirty; fi
	printf 'commit: %s\n' "$rev"
	printf 'load: fortio, %s req/s requested, %s connections, %ss per run, %s measured runs per arm, warm-up run: %s, switch settle %ss\n' "$QPS" "$CONNS" "$DURATION" "$RUNS" "$WARMUP" "$SETTLE"
	printf 'latency histogram resolution: -r %s s (fortio default 0.001)\n' "$RESOLUTION"
	if [ -n "$FORTIO_EXTRA" ]; then printf 'extra fortio flags: %s\n' "$FORTIO_EXTRA"; fi
	printf 'target: nginx (%s), load generator fortio (%s)\n' \
		"$(kc -n "$BENCH_NS" get deploy nginx -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)" \
		"$(kc -n "$BENCH_NS" get pod fortio -o jsonpath='{.spec.containers[0].image}' 2>/dev/null)"
	printf 'Docker VM: %s CPUs, %s bytes of memory, kernel %s\n' \
		"$(docker info --format '{{.NCPU}}' 2>/dev/null)" "$(docker info --format '{{.MemTotal}}' 2>/dev/null)" "${VM_KERNEL:-unknown}"
	printf 'k3s node: %s, %s allocatable CPUs\n' \
		"$(kc get nodes -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}' 2>/dev/null)" \
		"$(kc get nodes -o jsonpath='{.items[0].status.allocatable.cpu}' 2>/dev/null)"
	printf 'receptord image: %s\n' "$(kc -n "$NS" get pod -l app.kubernetes.io/name=receptord -o jsonpath='{.items[0].status.containerStatuses[0].imageID}' 2>/dev/null)"
	if [ "$VERIFY_BPF" = 1 ]; then
		printf 'OFF and ON verified with bpftool: yes\n'
	else
		printf 'OFF and ON verified with bpftool: NO\n'
	fi
	printf 'nucleusd /v1/nodes readable: %s\n' "$([ "$NODES_API" = 1 ] && echo yes || echo NO)"
} >"$ENV_FILE"
log "environment:"
sed 's/^/    /' "$ENV_FILE" >&2

# ----------------------------------------------------------------- one run

# tick <arm> <samples-file>
# One sample. Both arms run the same two probes (a docker exec into the node and
# a read of nucleusd), so that probing is not the difference between them. ON
# reads receptord's cgroup and keeps the answer; OFF reads the node's own cgroup
# and drops it.
SAMPLE_FAILS=0
tick() {
	local line flows
	if [ "$1" = ON ]; then
		line=$(sample_node "$CG_DIR") || line=
	else
		line=$(sample_node /sys/fs/cgroup) || line=
	fi
	flows=$(flows_now)
	if [ "$1" = ON ]; then
		if [ -n "$line" ]; then
			printf '%s %s\n' "$line" "$flows" >>"$2"
		else
			SAMPLE_FAILS=$((SAMPLE_FAILS + 1))
		fi
	fi
}

# invalidate <reason> marks the run in progress INVALID. It sets run_load's
# status and note (bash scopes locals dynamically); reasons add up.
invalidate() {
	status=invalid
	if [ "$note" = - ]; then
		note=$1
	else
		note="$note; $1"
	fi
}

# run_load <seq> <arm> <kind>
# <kind> is warmup or measured. Appends one row to runs.tsv.
run_load() {
	local seq=$1 arm=$2 kind=$3
	local out err sf rc=0 deadline next row expected min_samples
	local run_uid='' run_cid='' run_restarts=0 now uid_now cid_now restarts_now
	local aqps errs total epct p50 p90 p99 pmax status note srow
	local cpu_mean=- cpu_peak=- rss=- cur=- flows=- nsamp=- restarts=-

	out=$RUN_DIR/fortio-$seq-$arm.json
	err=$RUN_DIR/fortio-$seq-$arm.err
	sf=$RUN_DIR/samples-$seq-$arm.txt
	: >"$sf"
	SAMPLE_FAILS=0

	if [ "$arm" = ON ]; then
		locate_cgroup_or_die
		run_uid=$CG_UID
		run_cid=$CG_CID
		run_restarts=$CG_RESTARTS
	fi

	log "run $seq ($arm${kind:+, $kind}): fortio load -qps $QPS -c $CONNS -t ${DURATION}s -r $RESOLUTION${FORTIO_EXTRA:+ $FORTIO_EXTRA} -json - $TARGET"
	# Not through kc(): a backgrounded function runs in a subshell, and killing
	# the subshell would leave kubectl running.
	# shellcheck disable=SC2086
	kubectl --context "$CTX" -n "$BENCH_NS" exec fortio -- \
		fortio load -qps "$QPS" -c "$CONNS" -t "${DURATION}s" -r "$RESOLUTION" $FORTIO_EXTRA -json - "$TARGET" >"$out" 2>"$err" &
	LOAD_PID=$!

	# fortio runs for DURATION; the rest is the exec setup and the wrap-up.
	deadline=$((SECONDS + DURATION + 90))
	next=$SECONDS
	while kill -0 "$LOAD_PID" 2>/dev/null; do
		if [ "$SECONDS" -ge "$next" ]; then
			tick "$arm" "$sf"
			next=$((next + SAMPLE_EVERY))
			[ "$next" -gt "$SECONDS" ] || next=$((SECONDS + 1))
		fi
		if [ "$SECONDS" -ge "$deadline" ]; then
			log "run $seq did not finish within $((DURATION + 90))s: killing the kubectl exec"
			kill "$LOAD_PID" 2>/dev/null || true
			break
		fi
		sleep 1
	done
	wait "$LOAD_PID" || rc=$?
	LOAD_PID=""

	if [ "$rc" -ne 0 ]; then
		tail -n 20 "$err" >&2 || true
		die "fortio run $seq ($arm) failed with status $rc (stderr above, saved in $err): is nginx reachable as $TARGET from the fortio pod?"
	fi
	row=$(parse_fortio "$out") ||
		die "fortio run $seq ($arm) printed no usable JSON (stdout saved in $out, stderr in $err)"
	IFS=$'\t' read -r aqps errs total epct p50 p90 p99 pmax <<<"$row"

	status=valid
	note=-
	if awk -v e="$epct" -v m="$ERR_MAX" 'BEGIN { exit !(e + 0 > m + 0) }'; then
		invalidate "$(awk -v e="$epct" -v m="$ERR_MAX" 'BEGIN { printf "errors %.2f %% is above %s %%", e, m }')"
	fi

	if [ "$arm" = ON ]; then
		srow=$(summarize_samples "$sf")
		IFS=$'\t' read -r cpu_mean cpu_peak rss cur flows nsamp <<<"$srow"
		# Was it still the same receptord at the end? A replaced pod (eviction,
		# churn) starts again at restartCount 0, so the count alone would miss
		# it: compare the pod UID and the container ID too.
		now=$(pod_identity) || now=
		if [ -z "$now" ]; then
			invalidate "receptord has no running container at the end of the run"
		else
			IFS=$'\t' read -r uid_now cid_now restarts_now <<<"$now"
			restarts=$((restarts_now - run_restarts))
			if [ "$uid_now" != "$run_uid" ]; then
				invalidate "the receptord pod was replaced during the run"
			elif [ "${cid_now#*://}" != "$run_cid" ]; then
				invalidate "the receptord container was replaced during the run"
			elif [ "$restarts" -ne 0 ]; then
				invalidate "receptord restarted during the run"
			fi
		fi
		# One sample per SAMPLE_EVERY seconds is expected; a run with well under
		# that has holes where receptord could not be read.
		expected=$((DURATION / SAMPLE_EVERY))
		min_samples=$((expected * MIN_SAMPLE_PCT / 100))
		[ "$min_samples" -ge 2 ] || min_samples=2
		if [ "$nsamp" -lt "$min_samples" ]; then
			invalidate "only $nsamp samples, need $min_samples (about $expected expected)"
		fi
		if [ "$SAMPLE_FAILS" -gt 0 ]; then
			log "warning: $SAMPLE_FAILS of the samples of run $seq could not be read"
		fi
	fi
	if [ "$kind" = warmup ]; then
		if [ "$status" = invalid ]; then
			log "warm-up run: $note (lower BENCH_QPS if the measured runs show the same)"
		fi
		status=warmup
	fi

	tsv "$seq" "$arm" "$status" "$note" "$QPS" "$aqps" "$errs" "$total" "$epct" "$p50" "$p90" "$p99" "$pmax" \
		"$cpu_mean" "$cpu_peak" "$rss" "$cur" "$flows" "$nsamp" "$restarts" >>"$RUNS_TSV"
	log "run $seq ($arm): $(awk -v a="$aqps" -v e="$epct" -v p="$p99" 'BEGIN { printf "actual QPS %.1f, errors %.3f %%, p99 %.3f ms", a, e, p }') [$status${note:+: $note}]"
}

# ---------------------------------------------------------------- the runs

SEQ=0
if [ "$WARMUP" = 1 ]; then
	set_off
	run_load 0 OFF warmup
fi
i=1
while [ "$i" -le "$RUNS" ]; do
	set_off
	SEQ=$((SEQ + 1))
	run_load "$SEQ" OFF measured
	set_on
	SEQ=$((SEQ + 1))
	run_load "$SEQ" ON measured
	i=$((i + 1))
done
set_on

# ------------------------------------------------------------------ report

echo
render_report "$RUNS_TSV" "$ENV_FILE" | tee "$RUN_DIR/results.md"
echo
log "saved: $RUN_DIR/results.md (the report), runs.tsv, and the raw fortio JSON and samples of every run"
log "to print the report again: scripts/bench-k3d.sh --report $RUN_DIR/runs.tsv"
