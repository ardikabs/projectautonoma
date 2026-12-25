#!/usr/bin/env bash
# Phase-0 kernel matrix (docs/SRS.md §5.4).
#
# Cross-compiles the privileged test binaries of internal/gate,
# internal/bpfload, internal/kernlayout, internal/sensors, internal/harvest
# and internal/agent for amd64 and arm64 in the dev container, runs each one as root on every kernel below, and
# prints one row per (kernel, arch, test) with PASS or FAIL.
#
# Required rows, whose failures fail the run (what `make matrix` runs):
#
#   colima               the VM behind `docker` (Colima, 6.8 arm64), through
#                        the dev container like `make test-priv`
#   ubuntu-2204-x86_64   Lima, deploy/matrix/ubuntu-2204-x86_64.yaml (5.15)
#   debian-12-x86_64     Lima, deploy/matrix/debian-12-x86_64.yaml (6.1)
#
# Informational rows, marked (info) and never failing the run (run them with
# MATRIX_INFO_VMS below):
#
#   debian-12-arm64      Lima, deploy/matrix/debian-12-arm64.yaml (6.1)
#   ubuntu-2204-arm64    Lima, deploy/matrix/ubuntu-2204-arm64.yaml (5.15)
#
# The two arm64 rows are expected to FAIL the trampoline (fentry/fexit) tests:
# gate.TestGateFieldReads, bpfload.TestInstantiateAndCloseLeavesNoPrograms,
# bpfload.TestInstantiateRollsBackOnAttachFailure, sensors.TestUDPSensors (it
# needs the fentry `udp_` group) and agent.TestAgentEndToEndLocal/AllSensors
# (it expects every sensor loaded). arm64 kernels below 6.4 lack ftrace
# direct calls. sensors.TestTCPSensors and the harvest tests are expected to
# PASS there: their fixtures load the `udp_` group as optional, the way
# receptord does, and the TCP sensors are tp_btf. They stay informational, not required, until the SRS
# decides the arm64 kernel floor (docs/phase0-gate.md, "Proposed SRS
# amendments"). All five kernels in one run:
#
#   MATRIX_INFO_VMS="debian-12-arm64 ubuntu-2204-arm64" make matrix
#
# Environment:
#   MATRIX_VMS           Lima VMs whose failures fail the run (default above)
#   MATRIX_INFO_VMS      informational Lima VMs (default none; see above)
#   MATRIX_SKIP_COLIMA=1 skip the colima row
#   MATRIX_KEEP_RUNNING=1 leave VMs this script started running
#   IMAGE, DOCKER        as in the Makefile
#
# A Lima VM is created from deploy/matrix/<name>.yaml on first use. A VM the
# script had to start is stopped again at the end (never deleted). Binaries
# run one at a time: the tests check kernel-wide that no gate_ program is
# left loaded. Logs go to .matrix/logs. Exit status 1 if a required row fails.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
docker=${DOCKER:-docker}
image=${IMAGE:-receptord-dev:latest}
vms=${MATRIX_VMS-ubuntu-2204-x86_64 debian-12-x86_64}
info_vms=${MATRIX_INFO_VMS-}
pkgs="gate bpfload kernlayout sensors harvest agent"

# Under the worktree (and so under $HOME) because Colima shares only $HOME
# with its VM, and both the build and the colima row run there.
out=$root/.matrix
bin=$out/bin
logs=$out/logs
results=$out/results.tsv
guest_dir=/tmp/receptord-matrix

failed=0
started_vms=()

log() { printf '==> %s\n' "$*" >&2; }

build() {
	log "building privileged test binaries (amd64, arm64)"
	rm -rf "$logs"
	mkdir -p "$logs"
	# Clear old binaries inside the container: a host-side delete can reach
	# Colima's shared-folder view late, and `go test -c` refuses to overwrite
	# a file it does not recognise.
	"$docker" run --rm -v "$root:/src" -w /src \
		-v receptord-go-mod:/go/pkg/mod -v receptord-go-build:/cache/go-build \
		"$image" sh -ec '
			rm -rf .matrix/bin && mkdir -p .matrix/bin
			for arch in amd64 arm64; do
				for pkg in '"$pkgs"'; do
					CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
						go test -c -tags privileged -o .matrix/bin/$pkg-$arch.test ./internal/$pkg
				done
			done'
}

# goarch maps `uname -m` to a GOARCH.
goarch() {
	case $1 in
	x86_64) echo amd64 ;;
	aarch64 | arm64) echo arm64 ;;
	*) echo "unsupported machine $1" >&2; return 1 ;;
	esac
}

# record TARGET KERNEL ARCH REQUIRED PKG STATUS LOG: turns the top-level
# `--- PASS/FAIL/SKIP: TestX` lines of a `-test.v` log into result rows. A
# binary that fails without naming a test gets a row of its own.
record() {
	local target=$1 kernel=$2 arch=$3 required=$4 pkg=$5 status=$6 log=$7
	local rows=0 result name
	while read -r result name; do
		rows=$((rows + 1))
		[ "$result" = PASS ] || result=FAIL
		row "$target" "$kernel" "$arch" "$required" "$pkg.$name" "$result"
	done < <(sed -nE 's/^--- (PASS|FAIL|SKIP): (Test[^ ]*).*/\1 \2/p' "$log")
	if [ "$status" -ne 0 ] && ! grep -q '^--- FAIL' "$log"; then
		row "$target" "$kernel" "$arch" "$required" "$pkg (exit $status)" FAIL
	elif [ "$rows" -eq 0 ]; then
		row "$target" "$kernel" "$arch" "$required" "$pkg (no tests ran)" FAIL
	fi
}

# row TARGET KERNEL ARCH REQUIRED TEST RESULT
row() {
	local target=$1 kernel=$2 arch=$3 required=$4 test=$5 result=$6
	if [ "$required" != yes ]; then
		target="$target (info)"
	elif [ "$result" != PASS ]; then
		failed=1
	fi
	printf '%s\t%s\t%s\t%s\t%s\n' "$target" "$kernel" "$arch" "$test" "$result" >>"$results"
}

# run_tests TARGET KERNEL ARCH REQUIRED RUNNER...: runs every package's
# binary through RUNNER, which gets the binary's base name appended.
run_tests() {
	local target=$1 kernel=$2 arch=$3 required=$4
	shift 4
	local pkg log status
	for pkg in $pkgs; do
		log=$logs/$target-$pkg.log
		log "$target: $pkg"
		status=0
		"$@" "$pkg-$arch.test" >"$log" 2>&1 || status=$?
		record "$target" "$kernel" "$arch" "$required" "$pkg" "$status" "$log"
	done
}

colima_run() {
	"$docker" run --rm --privileged --cgroupns=host -v "$bin:/m:ro" "$image" \
		"/m/$1" -test.v -test.count=1
}

run_colima() {
	local kernel machine arch
	kernel=$("$docker" run --rm "$image" uname -r)
	machine=$("$docker" run --rm "$image" uname -m)
	arch=$(goarch "$machine")
	log "colima: kernel $kernel $machine"
	run_tests colima "$kernel" "$arch" yes colima_run
}

lima_status() {
	limactl list --format '{{.Status}}' "$1" 2>/dev/null || true
}

lima_sh() {
	local vm=$1
	shift
	limactl shell --workdir / "$vm" "$@"
}

run_lima() {
	local vm=$1 required=$2
	local yaml=$root/deploy/matrix/$vm.yaml
	if [ -z "$(lima_status "$vm")" ]; then
		log "$vm: creating from $yaml"
		limactl create --tty=false --name="$vm" "$yaml"
	fi
	if [ "$(lima_status "$vm")" != Running ]; then
		log "$vm: starting (an emulated VM can take many minutes)"
		limactl start --tty=false --timeout=40m "$vm"
		started_vms+=("$vm")
	fi

	local kernel machine arch
	kernel=$(lima_sh "$vm" uname -r)
	machine=$(lima_sh "$vm" uname -m)
	arch=$(goarch "$machine")
	log "$vm: kernel $kernel $machine"

	# The facts NFR-6 depends on, recorded as rows of their own.
	local result
	result=FAIL
	lima_sh "$vm" test -r /sys/kernel/btf/vmlinux && result=PASS
	row "$vm" "$kernel" "$arch" "$required" "env: /sys/kernel/btf/vmlinux" "$result"
	result=FAIL
	[ "$(lima_sh "$vm" stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] && result=PASS
	row "$vm" "$kernel" "$arch" "$required" "env: cgroup v2 at /sys/fs/cgroup" "$result"

	lima_sh "$vm" sh -c "rm -rf $guest_dir && mkdir -p $guest_dir"
	local pkg
	for pkg in $pkgs; do
		limactl copy "$bin/$pkg-$arch.test" "$vm:$guest_dir/"
	done
	run_tests "$vm" "$kernel" "$arch" "$required" lima_run "$vm"
}

lima_run() {
	local vm=$1 binary=$2
	lima_sh "$vm" sudo "$guest_dir/$binary" -test.v -test.count=1
}

stop_started() {
	[ "${MATRIX_KEEP_RUNNING:-}" = 1 ] && return
	local vm
	for vm in ${started_vms[@]+"${started_vms[@]}"}; do
		log "$vm: stopping"
		limactl stop "$vm" || true
	done
}
trap stop_started EXIT

mkdir -p "$out"
: >"$results"
build
[ "${MATRIX_SKIP_COLIMA:-}" = 1 ] || run_colima
for vm in $vms; do
	run_lima "$vm" yes
done
for vm in $info_vms; do
	run_lima "$vm" no
done

printf '\n'
{
	printf 'TARGET\tKERNEL\tARCH\tTEST\tRESULT\n'
	cat "$results"
} | column -t -s "$(printf '\t')"

printf '\nsummary (kernel, arch: passed/total)\n'
awk -F '\t' '{ k = $1 "\t" $2 "\t" $3; total[k]++; if ($5 == "PASS") pass[k]++; if (!(k in seen)) { seen[k] = 1; order[++n] = k } }
	END { for (i = 1; i <= n; i++) { k = order[i]; printf "%s\t%d/%d\n", k, pass[k], total[k] } }' "$results" |
	column -t -s "$(printf '\t')"
exit "$failed"
