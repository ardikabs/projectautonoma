#!/usr/bin/env bash
# End-to-end check of receptord and nucleusd in a throwaway k3d cluster
# (SRS AC-2 and AC-5). Run it with `make e2e`.
#
# What it does, in order:
#   1. creates the k3d cluster autonoma-e2e (1 server, 0 agents) if absent
#   2. builds the images (make images) and imports them into the cluster
#   3. applies deploy/k8s, waits for nucleusd (--tls-auto) and receptord
#      (--tls-csr), checks that autonoma-ca excludes ca.key and a CSR was
#      issued for signer autonoma.dev/receptord-client, and verifies mTLS
#      rejects a client certificate signed by an unrelated CA
#   4. applies test/e2e (a refusing pod and a client pod) and lets it run
#   5. port-forwards nucleusd and fetches /v1/workloads for the client pod
#   6. AC-2: asserts the client pod's EGRESS TCP/443, TCP/5432 (with failed
#      connects and a CONNECT_FAILURE signal) and UDP/53 (reply counted in
#      rx_bytes, no INGRESS record) endpoints, and that each is attributed to
#      the container that made it
#   7. AC-5: records receptord's BPF programs and maps, kills receptord
#      (force-deletes its pod; E2E_HARD_KILL=1 sends a real SIGKILL on the node
#      instead), and asserts the old programs and maps are gone within 10 s,
#      the replacement's come back, and the replacement streams to nucleusd
#   8. prints PASS or FAIL per check, exits non-zero if any FAILed, and deletes
#      the cluster if this run created it, unless E2E_KEEP=1. A cluster that
#      already existed is left running, with what the run deployed.
#
# Every kubectl call is pinned to the context k3d-autonoma-e2e, and cluster
# creation does not switch your current kubectl context.
#
# The BPF programs are counted with bpftool from the dev image, run privileged
# on the Docker daemon. That is valid only because a k3d node is a container on
# the same Docker daemon: the daemon's VM (Colima, Docker Desktop) and the k3d
# node share one kernel, so bpftool in a privileged container sees the programs
# the receptord pod loaded. The script checks this by comparing the daemon's
# kernel with the node's, and fails AC-5 if they differ (a remote DOCKER_HOST
# that is not the k3d host, for example).
#
# Environment:
#   E2E_KEEP=1             keep the cluster afterwards (default: delete it if
#                          this run created it; a pre-existing one is kept)
#   E2E_SECCOMP=Unconfined run receptord with an Unconfined seccomp profile, the
#                          fallback when the runtime's default profile blocks
#                          bpf(2) (default: the manifest's RuntimeDefault)
#   E2E_WORKLOAD_WAIT=20   seconds the workload runs before nucleusd is queried
#   E2E_ASSERT_TIMEOUT=60  seconds the AC-2 checks may take to become true
#   E2E_LOCAL_PORT=18080   local port of the nucleusd HTTP port-forward
#   E2E_GRPC_PORT=18081    local port of the temporary nucleusd gRPC port-forward
#                          used by the mTLS rejection check
#   E2E_DEV_IMAGE=receptord-dev:latest  dev image that provides bpftool
#   E2E_HARD_KILL=1        kill receptord with SIGKILL inside the k3d node instead
#                          of force-deleting its pod (default: force-delete)
#   E2E_OUT_DIR=<dir>      copy the nucleusd responses there before exiting
#
# Needs: docker, k3d, kubectl, jq, curl, openssl, make.

# The jq filters are single-quoted on purpose: $uid and friends are jq
# variables, not shell ones.
# shellcheck disable=SC2016

set -euo pipefail

CLUSTER=autonoma-e2e
CTX=k3d-${CLUSTER}
NS=autonoma-system

KEEP=${E2E_KEEP:-0}
SECCOMP=${E2E_SECCOMP:-RuntimeDefault}
WORKLOAD_WAIT=${E2E_WORKLOAD_WAIT:-20}
ASSERT_TIMEOUT=${E2E_ASSERT_TIMEOUT:-60}
LOCAL_PORT=${E2E_LOCAL_PORT:-18080}
GRPC_LOCAL_PORT=${E2E_GRPC_PORT:-$((LOCAL_PORT + 1))}
DEV_IMAGE=${E2E_DEV_IMAGE:-receptord-dev:latest}
OUT_DIR=${E2E_OUT_DIR:-}
HARD_KILL=${E2E_HARD_KILL:-0}

# receptord's BPF programs and maps, matched by name prefix. The kernel
# truncates object names to 15 characters, so PRECURSOR_EVENTS shows up as
# PRECURSOR_EVENT, and so on. "udp_" covers udp_sendmsg, udp_v6_sendmsg and
# udp_recv.
PROG_RE='^(tcp_|udp_|skb_drop)'
# FLOW_STATS_0/1, FLOW_EPOCH, SOCK_CTX, PRECURSOR_EVENTS, PRECURSOR_RATELIMIT,
# DROP_REASON_FILTER and RECEPTOR_TELEMETRY. RECEPTOR_CONFIG is the .rodata
# map, whose kernel name is not ours, so it is left out.
MAP_RE='^(FLOW_STATS_|FLOW_EPOCH|SOCK_CTX|PRECURSOR_|DROP_REASON_|RECEPTOR_TELE)'

cd "$(dirname "${BASH_SOURCE[0]}")/.."

log() { printf '==> %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

kc() { kubectl --context "$CTX" "$@"; }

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

TOTAL=0
FAILS=0

# skip_fail <name> <reason>
# A check that could not be evaluated is a FAIL, never a silent skip.
skip_fail() {
	TOTAL=$((TOTAL + 1))
	FAILS=$((FAILS + 1))
	printf 'FAIL  %s (%s)\n' "$1" "$2"
}

# report <name> <command...>
# Prints PASS or FAIL for the command's exit status.
report() {
	local name=$1
	shift
	TOTAL=$((TOTAL + 1))
	if "$@"; then
		printf 'PASS  %s\n' "$name"
	else
		printf 'FAIL  %s\n' "$name"
		FAILS=$((FAILS + 1))
	fi
}

# ---------------------------------------------------------------- preflight

for tool in docker k3d kubectl curl openssl make; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required but not on PATH"
done
command -v jq >/dev/null 2>&1 ||
	die "jq is required to check the results: install it (brew install jq, apt-get install jq) and rerun"
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable (is Colima or Docker Desktop running?)"
docker image inspect "$DEV_IMAGE" >/dev/null 2>&1 ||
	die "dev image $DEV_IMAGE not found (it provides bpftool): run make dev-image"
case "$SECCOMP" in
RuntimeDefault | Unconfined) ;;
*) die "E2E_SECCOMP is $SECCOMP, want RuntimeDefault or Unconfined" ;;
esac
case "$HARD_KILL" in
0 | 1) ;;
*) die "E2E_HARD_KILL is $HARD_KILL, want 0 or 1" ;;
esac

# ------------------------------------------------------------------ cleanup

TMP=$(mktemp -d)
PF_PID=""
GRPC_PF_PID=""
CLUSTER_TOUCHED=0
CREATED=0 # 1 once this run created the cluster; only then is it deleted

diagnostics() {
	log "diagnostics (the run failed)"
	kc get nodes -o wide || true
	kc -n "$NS" get pods -o wide || true
	kc get csr || true
	kc -n "$NS" describe pod -l app.kubernetes.io/name=receptord || true
	kc -n "$NS" logs ds/receptord --tail=80 || true
	kc -n "$NS" logs statefulset/nucleusd --tail=40 || true
	kc -n e2e get pods -o wide || true
}

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	if [ -n "$GRPC_PF_PID" ]; then
		kill "$GRPC_PF_PID" 2>/dev/null || true
		wait "$GRPC_PF_PID" 2>/dev/null || true
	fi
	if [ -n "$PF_PID" ]; then
		kill "$PF_PID" 2>/dev/null || true
		wait "$PF_PID" 2>/dev/null || true
	fi
	if [ "$CLUSTER_TOUCHED" = 1 ]; then
		if [ "$rc" -ne 0 ]; then
			diagnostics >&2
		fi
		if [ "$KEEP" = 1 ]; then
			log "E2E_KEEP=1: keeping cluster $CLUSTER (kubectl --context $CTX ...; delete it with: k3d cluster delete $CLUSTER)"
		elif [ "$CREATED" = 1 ]; then
			log "deleting cluster $CLUSTER"
			k3d cluster delete "$CLUSTER" >&2 || true
		else
			log "cluster $CLUSTER existed before this run: leaving it running (delete it with: k3d cluster delete $CLUSTER)"
		fi
	fi
	rm -rf "$TMP"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ------------------------------------------------------------------ cluster

# k3d names the container of the first server k3d-<cluster>-server-0, so the
# Docker daemon tells whether the cluster exists and is running.
SERVER_CONTAINER=k3d-$CLUSTER-server-0
cluster_exists() { docker container inspect "$SERVER_CONTAINER" >/dev/null 2>&1; }
cluster_running() {
	[ "$(docker container inspect -f '{{.State.Running}}' "$SERVER_CONTAINER")" = true ]
}

PREEXISTED=0
CLUSTER_TOUCHED=1
if cluster_exists; then
	PREEXISTED=1
	log "cluster $CLUSTER exists"
	if ! cluster_running; then
		log "starting cluster $CLUSTER"
		k3d cluster start "$CLUSTER" --wait --timeout 180s
	fi
	if ! kubectl config get-contexts "$CTX" >/dev/null 2>&1; then
		k3d kubeconfig merge "$CLUSTER" --kubeconfig-merge-default --kubeconfig-switch-context=false
	fi
else
	log "creating cluster $CLUSTER (1 server, 0 agents)"
	# Set before the create, so a create that fails half way is cleaned up.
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

# ------------------------------------------------------------------- images

log "building images"
make images
log "importing images into $CLUSTER"
k3d image import receptord:dev nucleusd:dev -c "$CLUSTER"

# ------------------------------------------------------------------- deploy

log "applying deploy/k8s"
kc apply -k deploy/k8s

if [ "$SECCOMP" != RuntimeDefault ]; then
	log "E2E_SECCOMP=$SECCOMP: patching the receptord seccomp profile"
	kc -n "$NS" patch ds receptord --type=json \
		-p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/securityContext/seccompProfile/type\",\"value\":\"$SECCOMP\"}]"
fi

if [ "$PREEXISTED" = 1 ]; then
	# A rebuilt :dev image has the same tag, so running pods keep the old one.
	log "restarting nucleusd and receptord to pick up the imported images"
	kc -n "$NS" rollout restart statefulset/nucleusd ds/receptord
fi

log "waiting for nucleusd and receptord"
kc -n "$NS" rollout status statefulset/nucleusd --timeout=180s ||
	die "nucleusd did not roll out: kubectl --context $CTX -n $NS describe pod -l app.kubernetes.io/name=nucleusd"
kc -n "$NS" rollout status ds/receptord --timeout=180s ||
	die "receptord did not roll out. If its log shows 'operation not permitted' on a bpf call, the seccomp profile blocks bpf(2): rerun with E2E_SECCOMP=Unconfined"

# --------------------------------------------------------------- port-forward

log "port-forwarding svc/nucleusd to 127.0.0.1:$LOCAL_PORT"
# Not through kc(): a backgrounded function runs in a subshell, and killing the
# subshell would leave kubectl holding the port.
kubectl --context "$CTX" -n "$NS" port-forward --address 127.0.0.1 svc/nucleusd "$LOCAL_PORT:8080" >"$TMP/port-forward.log" 2>&1 &
PF_PID=$!

api() { curl -fsS --max-time 5 "http://127.0.0.1:$LOCAL_PORT$1"; }

pf_ready() {
	kill -0 "$PF_PID" 2>/dev/null || return 2
	api /healthz >/dev/null 2>&1
}
if ! poll 30 1 pf_ready; then
	cat "$TMP/port-forward.log" >&2
	die "nucleusd is not reachable on 127.0.0.1:$LOCAL_PORT (port in use? set E2E_LOCAL_PORT)"
fi

nodes_registered() { api /v1/nodes | jq -e 'length >= 1' >/dev/null 2>&1; }
log "waiting for receptord to register with nucleusd"
poll 60 2 nodes_registered || true
report "receptord streams to nucleusd over mTLS (/v1/nodes lists the node)" nodes_registered

# --------------------------------------------------------------------- mTLS

# Verify nucleusd published only the public CA certificate into autonoma-ca
# (never ca.key) and issued a client certificate via certificates.k8s.io/v1 CSR
# for signer autonoma.dev/receptord-client.
mtls_ca_secret_ok() {
	local ca_keys
	ca_keys=$(kc -n "$NS" get secret autonoma-ca -o json | jq -r '.data | keys | join(",")') || return 1
	[ "$ca_keys" = "ca.crt" ]
}
report "autonoma-ca Secret contains ca.crt and excludes ca.key" mtls_ca_secret_ok

csr_issued() {
	kc get csr -o json | jq -e '
		[.items[] | select(
			.spec.signerName == "autonoma.dev/receptord-client" and
			((.status.certificate // "") | length > 0)
		)] | length >= 1
	' >/dev/null 2>&1
}
report "CSR issued for signer autonoma.dev/receptord-client" csr_issued

# Present a client certificate signed by an unrelated CA directly to nucleusd's
# gRPC mTLS port (7443) via port-forward and confirm nucleusd logs the refusal.
grpc_pf_ready() {
	kill -0 "$GRPC_PF_PID" 2>/dev/null || return 2
	grep -q 'Forwarding from' "$TMP/grpc-port-forward.log"
}
untrusted_logged() {
	kc -n "$NS" logs statefulset/nucleusd --since=30s 2>/dev/null |
		grep -F 'tls handshake failed' | grep -q 'unknown authority'
}
mtls_rejects_untrusted_client() {
	local pf_log=$TMP/grpc-port-forward.log
	kc -n "$NS" get secret autonoma-ca -o jsonpath='{.data.ca\.crt}' | base64 -d >"$TMP/cluster-ca.crt" || return 1
	scripts/gen-certs.sh --out "$TMP/other-certs" --other-ca >/dev/null 2>&1 || return 1

	: >"$pf_log"
	kubectl --context "$CTX" -n "$NS" port-forward --address 127.0.0.1 svc/nucleusd "$GRPC_LOCAL_PORT:7443" >"$pf_log" 2>&1 &
	GRPC_PF_PID=$!

	if ! poll 15 1 grpc_pf_ready; then
		kill "$GRPC_PF_PID" 2>/dev/null || true
		wait "$GRPC_PF_PID" 2>/dev/null || true
		GRPC_PF_PID=""
		return 1
	fi

	# Send the HTTP/2 client preface and pause briefly so TLS 1.3 delivers the
	# server's post-handshake client-auth alert before closing the socket.
	{ printf 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'; sleep 1; } |
		openssl s_client -connect "127.0.0.1:$GRPC_LOCAL_PORT" \
			-servername nucleusd.autonoma-system.svc \
			-CAfile "$TMP/cluster-ca.crt" \
			-cert "$TMP/other-certs/other-client.crt" \
			-key "$TMP/other-certs/other-client.key" \
			-tls1_3 >"$TMP/mtls-reject.log" 2>&1 || true

	kill "$GRPC_PF_PID" 2>/dev/null || true
	wait "$GRPC_PF_PID" 2>/dev/null || true
	GRPC_PF_PID=""

	poll 10 1 untrusted_logged
}
log "verifying nucleusd rejects a client certificate signed by an unrelated CA"
report "mTLS rejects a client certificate from an unrelated CA" mtls_rejects_untrusted_client

# ----------------------------------------------------------------- workload

SNAP=$TMP/workloads.json
echo null >"$SNAP"

POD_UID=
REFUSER_IP=
DNS_IP=

# workload_info reads what the AC-2 checks compare against. It fails when any
# of it is missing.
workload_info() {
	local kube_dns
	POD_UID=$(kc -n e2e get pod e2e-client -o jsonpath='{.metadata.uid}') || return 1
	REFUSER_IP=$(kc -n e2e get svc refuser -o jsonpath='{.spec.clusterIP}') || return 1
	# The nameserver the pod really queries; in k3s it is the kube-dns ClusterIP.
	DNS_IP=$(kc -n e2e exec e2e-client -c dns -- sh -c 'sed -n "s/^nameserver[[:space:]]*//p" /etc/resolv.conf | head -n 1') || return 1
	kube_dns=$(kc -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}') || kube_dns=
	if [ -n "$kube_dns" ] && [ "$DNS_IP" != "$kube_dns" ]; then
		log "warning: the pod's nameserver $DNS_IP is not the kube-dns ClusterIP $kube_dns"
	fi
	[ -n "$POD_UID" ] && [ -n "$REFUSER_IP" ] && [ -n "$DNS_IP" ]
}

# A clean slate: an earlier run's client pod would leave a second workload
# behind in nucleusd's memory.
start_workload() {
	kc delete namespace e2e --ignore-not-found --wait=true --timeout=120s &&
		kc apply -k test/e2e &&
		kc -n e2e wait --for=condition=Ready pod/refuser pod/e2e-client --timeout=240s &&
		workload_info
}

log "applying test/e2e"
WORKLOAD_OK=0
if start_workload; then
	WORKLOAD_OK=1
	log "client pod uid $POD_UID; refuser ClusterIP $REFUSER_IP; cluster DNS $DNS_IP"
	log "letting the workload run for ${WORKLOAD_WAIT}s"
	sleep "$WORKLOAD_WAIT"
fi
report "the e2e workload pods are Ready and their addresses are readable" test "$WORKLOAD_OK" = 1

# -------------------------------------------------------------------- AC-2

JQ_DEFS='
def pod($uid): (. // []) | map(select(.pod_uid == $uid));
def eps: (.endpoints // []);
def sigs: (.signals // []);
def egress($proto; $ip; $port):
	.direction == "EGRESS" and .protocol == $proto and .remote_ip == $ip and .remote_port == $port;
def by_ctr($uid; $ctr; $proto; $ip; $port):
	pod($uid) | any(.[]; .container == $ctr and any(eps[]; egress($proto; $ip; $port)));
'

F_TCP443='pod($uid) | any(.[]; any(eps[]; egress("TCP"; "1.1.1.1"; 443)))'
F_TCP5432='pod($uid) | any(.[]; any(eps[]; egress("TCP"; $refuser; 5432) and .connect_attempts >= 1 and .connect_failures >= 1))'
F_UDP53='pod($uid) | any(.[]; any(eps[]; egress("UDP"; $dns; 53)))'
# The SRS wants the DNS reply counted in the UDP/53 record's rx_bytes and no
# INGRESS record for it.
F_UDP53_RX='pod($uid) | any(.[]; any(eps[]; egress("UDP"; $dns; 53) and .rx_bytes > 0))'
# "No INGRESS record" holds vacuously for missing data, so it also requires the
# UDP/53 EGRESS endpoint: no data, or the wrong pod, can never pass.
F_NO_DNS_INGRESS='pod($uid)
	| any(.[]; any(eps[]; egress("UDP"; $dns; 53)))
	and all(.[]; all(eps[]; (.direction == "INGRESS" and .protocol == "UDP" and .remote_ip == $dns) | not))'
F_ATTRIBUTION='by_ctr($uid; "curl"; "TCP"; "1.1.1.1"; 443)
	and by_ctr($uid; "nc"; "TCP"; $refuser; 5432)
	and by_ctr($uid; "dns"; "UDP"; $dns; 53)'
# reason_code is sk_err: 111 is ECONNREFUSED.
F_SIGNAL='pod($uid) | any(.[]; any(sigs[]; .kind == "CONNECT_FAILURE" and .remote_ip == $refuser and .remote_port == 5432 and .reason_code == 111))'

jq_ok() { # <filter>: true when the filter holds for the latest snapshot
	jq -e --arg uid "$POD_UID" --arg refuser "$REFUSER_IP" --arg dns "$DNS_IP" \
		"${JQ_DEFS}${1}" "$SNAP" >/dev/null 2>&1
}

ac2_ready() {
	api "/v1/workloads?namespace=e2e&pod=e2e-client" >"$SNAP.new" || return 1
	mv "$SNAP.new" "$SNAP"
	jq_ok "$F_TCP443" && jq_ok "$F_TCP5432" && jq_ok "$F_UDP53" && jq_ok "$F_UDP53_RX" &&
		jq_ok "$F_NO_DNS_INGRESS" && jq_ok "$F_ATTRIBUTION" && jq_ok "$F_SIGNAL"
}

ac2() {
	log "AC-2: querying /v1/workloads?namespace=e2e&pod=e2e-client (up to ${ASSERT_TIMEOUT}s)"
	poll "$ASSERT_TIMEOUT" 3 ac2_ready || true

	report "AC-2 EGRESS TCP/443 to 1.1.1.1" jq_ok "$F_TCP443"
	report "AC-2 EGRESS TCP/5432 to the refuser ClusterIP $REFUSER_IP with connect_attempts >= 1 and connect_failures >= 1" jq_ok "$F_TCP5432"
	report "AC-2 EGRESS UDP/53 to the cluster DNS ClusterIP $DNS_IP" jq_ok "$F_UDP53"
	report "AC-2 the DNS reply is counted in the UDP/53 record's rx_bytes" jq_ok "$F_UDP53_RX"
	report "AC-2 no INGRESS record for the DNS server $DNS_IP" jq_ok "$F_NO_DNS_INGRESS"
	report "AC-2 each flow is attributed to the container that made it (curl, nc, dns)" jq_ok "$F_ATTRIBUTION"
	report "AC-2 CONNECT_FAILURE signal for $REFUSER_IP:5432 with reason_code 111 (ECONNREFUSED)" jq_ok "$F_SIGNAL"

	log "observed endpoints of pod e2e-client"
	jq -r --arg uid "$POD_UID" "${JQ_DEFS}"'
		pod($uid)[] | (if .container == "" then "(no container)" else .container end) as $c
		| eps[]
		| "  \($c)\t\(.direction) \(.protocol) \(.remote_ip):\(.remote_port)\tattempts=\(.connect_attempts) ok=\(.connect_successes) failed=\(.connect_failures) tx=\(.tx_bytes)B rx=\(.rx_bytes)B"' \
		"$SNAP" >&2 || true
	log "observed cgroup resources of pod e2e-client (latest window)"
	jq -r --arg uid "$POD_UID" "${JQ_DEFS}"'
		pod($uid)[] | select(.resources != null)
		| "  \(if .container == "" then "(no container)" else .container end)\tmemory_current=\(.resources.memory_current_bytes)B cpu_usage_delta=\(.resources.cpu_usage_delta_usec)us"' \
		"$SNAP" >&2 || true
}

if [ "$WORKLOAD_OK" = 1 ]; then
	ac2
else
	skip_fail "AC-2 endpoint checks" "the e2e workload did not come up"
fi

# -------------------------------------------------------------------- AC-5

BPF_STATE_FILTER='def ids($re): [.[] | select((.name // "") | test($re)) | .id] | sort;
	{progs: (.progs | ids($progs_re)), maps: (.maps | ids($maps_re))}'

# bpf_state prints {"progs":[ids],"maps":[ids]}: the ids of receptord's BPF
# programs and maps, sorted. One privileged container does both bpftool calls.
bpf_state() {
	docker run --rm --privileged "$DEV_IMAGE" sh -c \
		'printf "{\"progs\":"; bpftool -j prog show; printf ",\"maps\":"; bpftool -j map show; printf "}"' |
		jq -c --arg progs_re "$PROG_RE" --arg maps_re "$MAP_RE" "$BPF_STATE_FILTER"
}

STATE_BEFORE=
STATE_NOW=

progs_gone() {
	jq -en --argjson old "$STATE_BEFORE" --argjson now "$STATE_NOW" \
		'($old.progs - $now.progs) == $old.progs' >/dev/null 2>&1
}
maps_gone() {
	jq -en --argjson old "$STATE_BEFORE" --argjson now "$STATE_NOW" \
		'($old.maps - $now.maps) == $old.maps' >/dev/null 2>&1
}
old_gone() {
	STATE_NOW=$(bpf_state) || return 1
	progs_gone && maps_gone
}
replacement_loaded() {
	old_gone &&
		jq -en --argjson old "$STATE_BEFORE" --argjson now "$STATE_NOW" \
			'($now.progs | length) == ($old.progs | length) and ($now.maps | length) == ($old.maps | length)' >/dev/null 2>&1
}

# The baseline for "the replacement streams" is read after the old receptord is
# dead, because the old one keeps streaming until it is stopped and nucleusd
# counts batches per node name across reconnects. Batches and last_seen both
# come from nucleusd, so host and VM clocks never meet.
NODES_BASE=
JQ_NODES='
def ts: sub("\\.[0-9]+"; "") | sub("[+-]00:00$"; "Z") | fromdateiso8601;
def tot: (. // []) | map(.batches) | add // 0;
def seen: (. // []) | map(.last_seen | ts) | max // 0;
'
batches_advanced() {
	local now
	now=$(api /v1/nodes) || return 1
	jq -en --argjson base "$NODES_BASE" --argjson now "$now" \
		"$JQ_NODES"'($now | tot) > ($base | tot) and ($now | seen) > ($base | seen)' >/dev/null 2>&1
}

# kill_receptord <pod>
# The default force-deletes the pod: the kubelet then stops the container with
# SIGKILL straight away (grace period 0). That goes through the kubelet's
# stop path, so it covers less than the SRS's kill -9. E2E_HARD_KILL=1 instead
# sends SIGKILL to the process from inside the k3d node: pods run in
# descendants of the node container's PID namespace, so the node's /proc lists
# the receptord container's process, and the kernel names it after the
# executable, /receptord, which makes its /proc/<pid>/comm "receptord". The
# kubelet then restarts the container in the same pod. Only sh is needed in the
# node image.
kill_receptord() {
	if [ "$HARD_KILL" = 1 ]; then
		docker exec "$SERVER_CONTAINER" sh -c '
			n=0
			for d in /proc/[0-9]*; do
				comm=
				read -r comm 2>/dev/null <"$d/comm" || true
				if [ "$comm" = receptord ]; then
					kill -9 "${d#/proc/}" && n=$((n + 1))
				fi
			done
			[ "$n" -gt 0 ]'
	else
		kc -n "$NS" delete pod "$1" --grace-period=0 --force --wait=false
	fi
}

ac5() {
	local rpod t0 gone kill_name n_progs n_maps

	log "AC-5: recording receptord's BPF programs and maps"
	STATE_BEFORE=$(bpf_state) || STATE_BEFORE=
	if [ -z "$STATE_BEFORE" ]; then
		skip_fail "AC-5 receptord's BPF programs and maps" "bpftool in $DEV_IMAGE could not list them"
		return 0
	fi
	n_progs=$(jq '.progs | length' <<<"$STATE_BEFORE") || n_progs=0
	n_maps=$(jq '.maps | length' <<<"$STATE_BEFORE") || n_maps=0
	log "before the kill: $n_progs programs and $n_maps maps: $STATE_BEFORE"
	# tcp_set_state and tcp_probe are required, the udp group is optional; the
	# two FLOW_STATS maps are always there.
	report "AC-5 receptord loaded its BPF programs ($n_progs found, at least 2 expected)" test "$n_progs" -ge 2
	report "AC-5 receptord created its BPF maps ($n_maps found, at least 2 expected)" test "$n_maps" -ge 2
	if [ "$n_progs" -lt 2 ] || [ "$n_maps" -lt 2 ]; then
		return 0
	fi

	rpod=$(kc -n "$NS" get pod -l app.kubernetes.io/name=receptord -o jsonpath='{.items[0].metadata.name}') || rpod=
	if [ -z "$rpod" ]; then
		skip_fail "AC-5 the receptord pod to kill" "no receptord pod found"
		return 0
	fi

	if [ "$HARD_KILL" = 1 ]; then
		kill_name="SIGKILLed receptord inside $SERVER_CONTAINER (pod $rpod)"
	else
		kill_name="force-deleted pod $rpod (--grace-period=0 --force)"
	fi
	log "AC-5: kill: $kill_name"
	t0=$SECONDS
	if kill_receptord "$rpod"; then
		report "AC-5 $kill_name" true
	else
		skip_fail "AC-5 $kill_name" "the kill command failed"
		return 0
	fi

	gone=0
	if poll 10 1 old_gone; then
		gone=1
	fi
	log "old programs and maps gone: $gone, after about $((SECONDS - t0))s"
	report "AC-5 the killed receptord's programs are gone within 10s" progs_gone
	report "AC-5 the killed receptord's maps are gone within 10s" maps_gone

	# The old process is dead now. Let a window already on the wire land, then
	# take the baseline the replacement has to beat.
	sleep 1
	NODES_BASE=$(api /v1/nodes) || NODES_BASE=
	if [ -z "$NODES_BASE" ]; then
		skip_fail "AC-5 the replacement receptord streams to nucleusd" "could not read /v1/nodes for a baseline"
	fi

	poll 90 2 replacement_loaded || true
	report "AC-5 the replacement receptord loaded $n_progs programs and $n_maps maps again" replacement_loaded
	log "state now: ${STATE_NOW:-unreadable}"

	kc -n "$NS" rollout status ds/receptord --timeout=120s || true
	if [ -n "$NODES_BASE" ]; then
		poll 60 2 batches_advanced || true
		report "AC-5 the replacement receptord streams to nucleusd (more batches and a newer last_seen than after the old one died)" batches_advanced
	fi
}

VM_KERNEL=$(docker info --format '{{.KernelVersion}}' 2>/dev/null) || VM_KERNEL=
NODE_KERNEL=$(kc get nodes -o jsonpath='{.items[0].status.nodeInfo.kernelVersion}') || NODE_KERNEL=
kernels_match() { [ -n "$VM_KERNEL" ] && [ "$VM_KERNEL" = "$NODE_KERNEL" ]; }
report "AC-5 bpftool and the k3d node share a kernel (${VM_KERNEL:-unknown} vs ${NODE_KERNEL:-unknown})" kernels_match

if kernels_match; then
	ac5
else
	log "AC-5 skipped: bpftool on the Docker daemon cannot see the k3d node's programs"
fi

# ------------------------------------------------------------------- result

if [ -n "$OUT_DIR" ]; then
	{
		mkdir -p "$OUT_DIR" &&
			cp "$SNAP" "$OUT_DIR/workloads.json" &&
			{ api /v1/nodes >"$OUT_DIR/nodes.json" || true; } &&
			{ api /metrics >"$OUT_DIR/metrics.txt" || true; } &&
			log "nucleusd responses saved in $OUT_DIR"
	} || log "could not save the nucleusd responses to $OUT_DIR"
fi

echo
if [ "$FAILS" -gt 0 ]; then
	printf 'FAIL  %d of %d checks failed\n' "$FAILS" "$TOTAL"
	exit 1
fi
printf 'PASS  all %d checks\n' "$TOTAL"
