#!/usr/bin/env bash
# Generates the mTLS certificates of receptord and nucleusd with openssl alone,
# and optionally creates the three Secrets the manifests in deploy/k8s mount.
#
#   scripts/gen-certs.sh [--out DIR] [--force] [--renew] [--other-ca] [--apply]
#
# Files written to DIR (default: .certs in the repository, which git ignores;
# every key is mode 600):
#
#   ca.crt, ca.key              the CA, ECDSA P-256, valid 2 years
#   nucleusd.crt, nucleusd.key  server certificate for nucleusd, valid 90 days.
#                               SANs: nucleusd, nucleusd.autonoma-system,
#                               nucleusd.autonoma-system.svc and
#                               nucleusd.autonoma-system.svc.cluster.local
#   receptord.crt, receptord.key  client certificate of every receptord
#                               (CN receptord, ExtKeyUsage clientAuth), 90 days
#
# With --other-ca it also writes a second CA that has nothing to do with the
# first one, and a client certificate it signed (other-ca.{crt,key} and
# other-client.{crt,key}). scripts/e2e-k3d.sh presents that client certificate
# to nucleusd and expects the handshake to be refused.
#
# It is idempotent. An existing CA is kept unless --force; an existing leaf is
# kept while it still matches its key, verifies against the CA for its purpose,
# carries the expected SANs and has more than 30 days left. So running it again
# before a leaf is due renews exactly the leaves that are due.
#
#   --force       replace everything, the CA included (the pods must then be
#                 restarted: the CA is read once at start-up)
#   --renew       reissue the leaves now, keep the CA (the pods pick the new
#                 files up without a restart)
#   --other-ca    also write the unrelated CA and its client certificate
#   --out DIR     write to DIR instead of .certs
#   --apply       create or update the Secrets autonoma-ca (ca.crt),
#                 nucleusd-tls and receptord-tls (tls.crt and tls.key) in the
#                 namespace autonoma-system of the cluster behind the kubectl
#                 context k3d-autonoma-e2e, and nothing else, ever: the
#                 context is fixed and there is no flag to change it
#
# notBefore is one hour in the past, so a Docker VM whose clock lags the host
# (Colima after a laptop sleep) does not see a certificate that is not yet
# valid. The validity is not configurable: change the constants below.
#
# Needs openssl (OpenSSL 1.1.1 or later, or LibreSSL 3.x), and kubectl for
# --apply. Works with the bash 3.2 of macOS.

set -euo pipefail

CTX=k3d-autonoma-e2e
NS=autonoma-system
CA_DAYS=730   # 2 years
LEAF_DAYS=90  # leaves
RENEW_DAYS=30 # a leaf with fewer days left is reissued by the next run
BACKDATE_SECONDS=3600
# A leaf is accepted from nucleusd's service only under these names.
SERVER_SANS="nucleusd nucleusd.autonoma-system nucleusd.autonoma-system.svc nucleusd.autonoma-system.svc.cluster.local"

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
START_DIR=$PWD

log() { printf '==> %s\n' "$*" >&2; }
die() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

usage() {
	# The header comment is the manual.
	sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

OUT=$ROOT/.certs
FORCE=0
RENEW=0
OTHER_CA=0
APPLY=0

while [ "$#" -gt 0 ]; do
	case "$1" in
	--out)
		[ "$#" -ge 2 ] || die "--out needs a directory"
		OUT=$2
		case "$OUT" in
		/*) ;;
		*) OUT=$START_DIR/$OUT ;;
		esac
		shift 2
		;;
	--force)
		FORCE=1
		shift
		;;
	--renew)
		RENEW=1
		shift
		;;
	--other-ca)
		OTHER_CA=1
		shift
		;;
	--apply)
		APPLY=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument $1 (see --help)" ;;
	esac
done

command -v openssl >/dev/null 2>&1 || die "openssl is required but not on PATH"
if [ "$APPLY" = 1 ]; then
	command -v kubectl >/dev/null 2>&1 || die "kubectl is required for --apply but not on PATH"
fi

umask 077
mkdir -p "$OUT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ------------------------------------------------------------------ helpers

# date_utc <seconds-from-now>: YYYYMMDDHHMMSSZ, the format openssl ca takes.
# BSD date and GNU date spell the offset differently; try both.
date_utc() {
	local off=$1
	date -u -v"${off}S" +%Y%m%d%H%M%SZ 2>/dev/null ||
		date -u -d "${off} seconds" +%Y%m%d%H%M%SZ
}

# sign <name> <cn> <days> <ca-name|self> <extensions>
# Writes $OUT/<name>.key (a new ECDSA P-256 key) and $OUT/<name>.crt, signed by
# $OUT/<ca-name>.{crt,key}, or by its own key when the CA is "self". The
# extensions are the body of an openssl extension section. openssl ca is used
# rather than openssl x509 -req only because it can set notBefore.
sign() {
	local name=$1 cn=$2 days=$3 ca=$4 ext=$5
	local key=$OUT/$name.key crt=$OUT/$name.crt
	local db=$TMP/$name.db cnf=$TMP/$name.cnf csr=$TMP/$name.csr extf=$TMP/$name.ext
	local start
	start=$(date_utc "-$BACKDATE_SECONDS")

	rm -rf "$db"
	mkdir -p "$db/certs"
	: >"$db/index.txt"
	# A random 128-bit serial: reissuing under the same CA never repeats one.
	openssl rand -hex 16 >"$db/serial"
	printf '%s\n' "$ext" >"$extf"
	cat >"$cnf" <<EOF
[ca]
default_ca = CA_default
[CA_default]
database = $db/index.txt
new_certs_dir = $db/certs
serial = $db/serial
default_md = sha256
unique_subject = no
policy = policy_any
[policy_any]
commonName = supplied
[req]
distinguished_name = dn
prompt = no
[dn]
CN = $cn
EOF

	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key" 2>/dev/null
	openssl req -new -key "$key" -config "$cnf" -out "$csr"
	if [ "$ca" = self ]; then
		openssl ca -batch -config "$cnf" -selfsign -keyfile "$key" -in "$csr" \
			-startdate "$start" -days "$days" -extfile "$extf" -notext -out "$crt" 2>/dev/null
	else
		openssl ca -batch -config "$cnf" -cert "$OUT/$ca.crt" -keyfile "$OUT/$ca.key" -in "$csr" \
			-startdate "$start" -days "$days" -extfile "$extf" -notext -out "$crt" 2>/dev/null
	fi
	chmod 600 "$key"
	chmod 644 "$crt"
}

# same_key <crt> <key>: the certificate's public key is the key's.
same_key() {
	[ "$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$2" -pubout 2>/dev/null)" ]
}

# has_sans <crt> <dns-name>...: the certificate lists every name as a DNS SAN.
has_sans() {
	local crt=$1 san name
	shift
	san=$(openssl x509 -in "$crt" -noout -text | grep -A1 'Subject Alternative Name' | tail -n 1 | tr -d ' ')
	for name in "$@"; do
		case ",$san," in
		*",DNS:$name,"*) ;;
		*) return 1 ;;
		esac
	done
}

# usable <name> <ca-name> <purpose>: the existing leaf can stay.
usable() {
	local name=$1 ca=$2 purpose=$3
	[ -s "$OUT/$name.crt" ] && [ -s "$OUT/$name.key" ] || return 1
	same_key "$OUT/$name.crt" "$OUT/$name.key" || return 1
	openssl verify -CAfile "$OUT/$ca.crt" -purpose "$purpose" "$OUT/$name.crt" >/dev/null 2>&1 || return 1
	openssl x509 -in "$OUT/$name.crt" -noout -checkend $((RENEW_DAYS * 86400)) >/dev/null 2>&1
}

ensure_ca() {
	local name=$1 cn=$2
	if [ "$FORCE" = 0 ] && [ -s "$OUT/$name.crt" ] && [ -s "$OUT/$name.key" ] && same_key "$OUT/$name.crt" "$OUT/$name.key"; then
		if ! openssl x509 -in "$OUT/$name.crt" -noout -checkend 0 >/dev/null 2>&1; then
			die "$OUT/$name.crt has expired: rerun with --force to replace the CA (and restart the pods)"
		fi
		if ! openssl x509 -in "$OUT/$name.crt" -noout -checkend $((LEAF_DAYS * 86400)) >/dev/null 2>&1; then
			log "warning: $name.crt expires within $LEAF_DAYS days, so the leaves it signs outlive it: plan a --force"
		fi
		log "keeping the existing CA $name.crt"
		return 0
	fi
	log "creating the CA $name ($cn, $CA_DAYS days)"
	sign "$name" "$cn" "$CA_DAYS" self 'basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash'
}

# ensure_server <name> <ca-name>
ensure_server() {
	local name=$1 ca=$2 sans="" n
	for n in $SERVER_SANS; do
		sans="$sans${sans:+,}DNS:$n"
	done
	# shellcheck disable=SC2086 # SERVER_SANS is a list of words
	if [ "$FORCE" = 0 ] && [ "$RENEW" = 0 ] && usable "$name" "$ca" sslserver && has_sans "$OUT/$name.crt" $SERVER_SANS; then
		log "keeping the server certificate $name.crt"
		return 0
	fi
	log "issuing the server certificate $name.crt ($LEAF_DAYS days, $sans)"
	sign "$name" nucleusd "$LEAF_DAYS" "$ca" "basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = $sans"
}

# ensure_client <name> <ca-name>
ensure_client() {
	local name=$1 ca=$2
	if [ "$FORCE" = 0 ] && [ "$RENEW" = 0 ] && usable "$name" "$ca" sslclient; then
		log "keeping the client certificate $name.crt"
		return 0
	fi
	log "issuing the client certificate $name.crt (CN receptord, clientAuth, $LEAF_DAYS days)"
	sign "$name" receptord "$LEAF_DAYS" "$ca" 'basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always'
}

# --------------------------------------------------------------- generation

ensure_ca ca autonoma-ca
ensure_server nucleusd ca
ensure_client receptord ca

if [ "$OTHER_CA" = 1 ]; then
	ensure_ca other-ca autonoma-other-ca
	ensure_client other-client other-ca
fi

for f in ca nucleusd receptord; do
	openssl verify -CAfile "$OUT/ca.crt" "$OUT/$f.crt" >/dev/null || die "$f.crt does not verify against ca.crt"
done
log "certificates in $OUT"
for f in ca nucleusd receptord; do
	printf '    %-14s %s\n' "$f.crt" "$(openssl x509 -in "$OUT/$f.crt" -noout -enddate)" >&2
done

# -------------------------------------------------------------------- apply

kc() { kubectl --context "$CTX" "$@"; }

# apply_secret <kubectl create secret arguments...>
# Create-or-update: render the Secret client side, then apply it.
apply_secret() {
	kc -n "$NS" create secret "$@" --dry-run=client -o yaml | kc apply -f -
}

if [ "$APPLY" = 1 ]; then
	kc config get-contexts "$CTX" >/dev/null 2>&1 ||
		die "no kubectl context $CTX: create the cluster first (make e2e creates it, or k3d cluster create autonoma-e2e)"
	log "creating or updating the Secrets in namespace $NS (context $CTX)"
	# Secrets live in the namespace, which the deploy creates; make sure it is there.
	kc apply -f "$ROOT/deploy/k8s/base/namespace.yaml"
	apply_secret generic autonoma-ca --from-file=ca.crt="$OUT/ca.crt"
	apply_secret tls nucleusd-tls --cert="$OUT/nucleusd.crt" --key="$OUT/nucleusd.key"
	apply_secret tls receptord-tls --cert="$OUT/receptord.crt" --key="$OUT/receptord.key"
	log "the pods read the files again within about 90 s (kubelet sync, then the 30 s check); a new CA needs a restart"
fi
