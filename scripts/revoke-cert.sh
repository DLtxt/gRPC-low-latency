#!/usr/bin/env bash
# Revoke a certificate issued by the local CA: put it on the revocation list, publish
# the list to certs/ca.crl, and issue the workload a replacement (M12).
#
#   scripts/revoke-cert.sh batch                    # revoke certs/batch.crt, issue a new one
#   scripts/revoke-cert.sh --no-reissue batch       # revoke it, and leave batch without one
#   scripts/revoke-cert.sh path/to/leaked.crt       # revoke a copy found somewhere else
#   scripts/revoke-cert.sh --reason superseded ci   # any RFC 5280 reason; default keyCompromise
#
# A running proxy loads the new list within RELOAD_CHECK_SECS, or at once on SIGHUP.
# From then on the revoked certificate cannot complete a handshake. Connections it
# already holds stay open until MAX_CONNECTION_AGE_SECS closes them; to cut a workload
# off at once, open connections included, remove it from policy/authz.toml instead.
# Authorization runs on every request, but it blocks the identity, not one certificate.
#
# This is for the OpenSSL CA that native runs use. SPIRE, which issues the Compose
# stack's identities, publishes no revocation list: there, delete the workload's
# registration entry and its one-hour certificate runs out (docs/m12-cert-lifecycle.md).
set -euo pipefail
shopt -s nullglob

# A certificate named by path is found relative to where this was run from, before the
# move to the repository root.
CALLER_DIR="${PWD}"
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CERT_DIR="${CERT_DIR:-certs}"
CA_DIR="${CA_DIR:-.local/ca}"
CRL_DAYS="${CRL_DAYS:-7}"

PKI_TAG=revoke-cert
. ./scripts/lib-pki.sh
pki_require_openssl

usage() {
    sed -n '2,9p' "${SELF}" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

REISSUE=1
REASON=keyCompromise
TARGET=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-reissue) REISSUE=0 ;;
        --reason)
            [ "$#" -ge 2 ] || usage
            REASON="$2"
            shift
            ;;
        -h | --help) usage ;;
        -*) usage ;;
        *)
            [ -z "${TARGET}" ] || usage
            TARGET="$1"
            ;;
    esac
    shift
done
[ -n "${TARGET}" ] || usage

case "${REASON}" in
    unspecified | keyCompromise | CACompromise | affiliationChanged | superseded | \
        cessationOfOperation | certificateHold) ;;
    *) pki_die "unknown reason '${REASON}' (keyCompromise, superseded, cessationOfOperation, ...)" ;;
esac

# A workload name (batch), or the path to a certificate file. A path into CERT_DIR is
# treated as the name it was issued under, so it is replaced like one.
NAME=
CERT=
case "${TARGET}" in
    /*) CANDIDATE="${TARGET}" ;;
    *) CANDIDATE="${CALLER_DIR}/${TARGET}" ;;
esac
if [ -f "${CANDIDATE}" ]; then
    CERT="${CANDIDATE}"
    if [ "$(cd "$(dirname "${CERT}")" && pwd)" = "$(cd "${CERT_DIR}" 2>/dev/null && pwd)" ]; then
        NAME="$(basename "${CERT}" .crt)"
    fi
else
    case "${TARGET}" in
        */* | *.crt | *.pem) pki_die "no certificate at ${TARGET}" ;;
        *[!A-Za-z0-9._-]*) pki_die "'${TARGET}' is neither a certificate file nor a workload name" ;;
    esac
    NAME="${TARGET}"
    CERT="${CERT_DIR}/${NAME}.crt"
fi
case "${NAME}" in
    ca) pki_die "the CA cannot be revoked on its own list; FORCE=1 scripts/gen-certs.sh replaces it" ;;
esac
[ -f "${CERT}" ] || pki_die "no certificate at ${CERT}"
[ -f "${CA_DIR}/ca.key" ] || pki_die "no CA in ${CA_DIR}/; run scripts/gen-certs.sh first"

# Only this CA's own certificates can go on its list. -no_check_time so an expired
# copy can still be revoked, for the record.
if ! openssl verify -no_check_time -CAfile "${CA_DIR}/ca.crt" "${CERT}" >/dev/null 2>&1; then
    pki_die "${CERT} was not issued by the CA in ${CA_DIR}/"
fi
SERIAL="$(openssl x509 -in "${CERT}" -noout -serial | cut -d= -f2)"
IDENTITY="$(openssl x509 -in "${CERT}" -noout -ext subjectAltName 2>/dev/null |
    grep -oE 'URI:[^,[:space:]]+' | head -1 | sed 's/^URI://' || true)"

pki_lock
STAGE="$(mktemp -d "${CERT_DIR}/.staging.XXXXXX")"
trap 'rm -rf "${STAGE}"; pki_unlock' EXIT
pki_init_db
pki_write_conf

if ! openssl ca -batch -config "${CA_DIR}/ca.cnf" -revoke "${CERT}" \
    -crl_reason "${REASON}" >"${STAGE}/revoke.log" 2>&1; then
    if grep -q 'Already revoked' "${STAGE}/revoke.log"; then
        pki_log "serial ${SERIAL} was already revoked; re-publishing the list"
    else
        cat "${STAGE}/revoke.log" >&2
        pki_die "could not revoke ${CERT}"
    fi
fi
pki_publish_crl "${STAGE}"

# Keep the certificate (never its key) as the record of what was revoked.
mkdir -p "${CA_DIR}/revoked"
cp "${CERT}" "${CA_DIR}/revoked/${SERIAL}.crt"
if [ -n "${NAME}" ]; then
    rm -f "${CERT_DIR}/${NAME}.crt" "${CERT_DIR}/${NAME}.key"
fi

rm -rf "${STAGE}"
pki_unlock
trap - EXIT

pki_log "revoked serial ${SERIAL}${IDENTITY:+ (${IDENTITY})}, reason ${REASON}"
pki_log "${CERT_DIR}/ca.crl now lists $(pki_revoked_count) revoked certificate(s)"

if [ -n "${NAME}" ] && [ "${REISSUE}" = 1 ]; then
    pki_log "issuing '${NAME}' a replacement"
    if [ "${NAME}" = server ]; then
        WORKLOADS="" APPROVERS="" ./scripts/gen-certs.sh >/dev/null
    else
        WORKLOADS="${NAME}" APPROVERS="" ./scripts/gen-certs.sh >/dev/null
    fi
    pki_log "new certificate: ${CERT_DIR}/${NAME}.crt, serial $(openssl x509 -in "${CERT_DIR}/${NAME}.crt" -noout -serial | cut -d= -f2)"
elif [ -n "${NAME}" ]; then
    pki_log "'${NAME}' has no certificate now; scripts/gen-certs.sh issues a new one when you want it back"
fi

pki_log "a running proxy loads the new list within RELOAD_CHECK_SECS (default 30s), or now with: kill -HUP <proxy pid>"
