#!/usr/bin/env bash
# Issue and renew the local PKI: a CA, a server certificate, one client certificate per
# demo workload, the CA's certificate revocation list, and a signing key per approver
# (M10, M11).
#
# plan.md 4.5 specifies mkcert; this uses OpenSSL instead so the project depends on
# nothing beyond what is already installed. The output is equivalent: a private CA that
# signs a server cert and client certs carrying SPIFFE-style URI SANs.
#
# Run it as often as you like: it only does what is due (M12, docs/m12-cert-lifecycle.md).
#
#   * A certificate is reissued when it is missing, when less than a third of its
#     lifetime is left, when its key does not match, when it was issued for longer than
#     DAYS, or when it no longer chains to the CA. Everything else is left alone.
#   * The CA lives CA_DAYS and is replaced by the same one-third rule. A new CA reissues
#     every certificate, because the old ones would no longer chain to anything.
#   * certs/ca.crl, the revocation list the proxy checks, is re-signed when half of
#     CRL_DAYS has passed. scripts/revoke-cert.sh adds certificates to it.
#
# A running proxy notices renewed files within RELOAD_CHECK_SECS and switches to them
# without a restart, or at once on SIGHUP.
#
# These are the certificates for running the proxy natively: demos, benchmarks, CI.
# The Compose stack (`make up`) gets short-lived identities from SPIRE instead
# (deploy/spire/).
#
# The CA's key and its database live in CA_DIR (.local/ca), not in certs/: certs/ is
# what gets handed to clients and proxies, and whatever can read the CA key can mint
# itself any identity it likes.
#
# NOTHING here is committed. certs/ and .local/ are gitignored and this script is the
# only way to produce them -- committing a private key to a repository about key
# protection would be the single most embarrassing possible defect (plan.md 9).
set -euo pipefail
shopt -s nullglob

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

CERT_DIR="${CERT_DIR:-certs}"
CA_DIR="${CA_DIR:-.local/ca}"
DAYS="${DAYS:-365}"
CA_DAYS="${CA_DAYS:-3650}"
CRL_DAYS="${CRL_DAYS:-7}"
# Every certificate starts this many minutes in the past. A certificate that is not
# valid *yet* is refused exactly like an expired one, and the issuer's clock is not
# always the verifier's: Docker Desktop's VM can trail the host after a sleep.
BACKDATE_MINUTES="${BACKDATE_MINUTES:-5}"
TRUST_DOMAIN="${TRUST_DOMAIN:-spiffe://local/ns/default/sa}"

# Workload identities. The third is deliberately under-privileged: policy/authz.toml
# denies it demo-rsa-2048 so the demo can show a real authorization failure rather than
# describing one (plan.md M4 exit criterion). treasury relays transfer approvals (M10);
# ci requests release signatures and release-review relays their approvals (M11).
WORKLOADS="${WORKLOADS:-payments reporting batch treasury ci release-review}"

# Approvers, as named in policy/transfers.toml and policy/releases.toml. Their private
# keys go to APPROVER_KEY_DIR, deliberately not CERT_DIR: certs/approvers is mounted
# into the proxy container, and an approval key the proxy can read is not an
# independent approval. Only the public halves go to CERT_DIR/approvers, which is where
# the proxy looks.
APPROVERS="${APPROVERS:-alice bob carol}"
APPROVER_KEY_DIR="${APPROVER_KEY_DIR:-.local/approvers}"

FORCE="${FORCE:-0}"

PKI_TAG=gen-certs
. ./scripts/lib-pki.sh
pki_require_openssl

mkdir -p "${CERT_DIR}/approvers" "${CA_DIR}"
if [ -n "${APPROVERS}" ]; then
    mkdir -p "${APPROVER_KEY_DIR}"
    chmod 700 "${APPROVER_KEY_DIR}"
fi
chmod 700 "${CERT_DIR}" "${CA_DIR}"

pki_lock
# Staged inside CERT_DIR so every final rename stays on one filesystem, and is atomic.
STAGE="$(mktemp -d "${CERT_DIR}/.staging.XXXXXX")"
trap 'rm -rf "${STAGE}"; pki_unlock' EXIT

CHANGED=0
NEW_CA=0

# --- Older layouts kept the CA key in certs/ ------------------------------------
if [ -f "${CERT_DIR}/ca.key" ]; then
    if [ ! -f "${CA_DIR}/ca.key" ]; then
        pki_log "moving the CA key out of ${CERT_DIR}/ into ${CA_DIR}/ (the proxy container mounts ${CERT_DIR}/)"
        mv "${CERT_DIR}/ca.key" "${CA_DIR}/ca.key"
        if [ -f "${CERT_DIR}/ca.crt" ] && [ ! -f "${CA_DIR}/ca.crt" ]; then
            cp "${CERT_DIR}/ca.crt" "${CA_DIR}/ca.crt"
        fi
        rm -f "${CERT_DIR}/ca.srl"
    elif cmp -s "${CERT_DIR}/ca.key" "${CA_DIR}/ca.key"; then
        rm -f "${CERT_DIR}/ca.key" "${CERT_DIR}/ca.srl"
    else
        pki_log "WARNING: ${CERT_DIR}/ca.key is not the CA key in ${CA_DIR}/; it signs nothing anyone trusts, so delete it"
    fi
fi

# --- Certificate authority ----------------------------------------------------
CA_REASON=
if [ "${FORCE}" = 1 ]; then
    CA_REASON="FORCE=1"
elif [ ! -f "${CA_DIR}/ca.crt" ] || [ ! -f "${CA_DIR}/ca.key" ]; then
    CA_REASON="none exists"
elif ! pki_same_key "${CA_DIR}/ca.crt" "${CA_DIR}/ca.key"; then
    CA_REASON="its key does not match its certificate"
elif pki_due "${CA_DIR}/ca.crt"; then
    CA_REASON="less than a third of its lifetime is left"
fi

if [ -n "${CA_REASON}" ]; then
    # Keep the old CA and its database rather than deleting them: they are the record
    # of what was issued and revoked under it.
    if [ -f "${CA_DIR}/ca.crt" ] || [ -f "${CA_DIR}/index.txt" ]; then
        mkdir -p "${CA_DIR}/retired"
        RETIRED="$(mktemp -d "${CA_DIR}/retired/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
        for f in ca.crt ca.key ca.cnf index.txt index.txt.attr index.txt.old \
            index.txt.attr.old serial serial.old crlnumber crlnumber.old issued; do
            if [ -e "${CA_DIR}/${f}" ]; then mv "${CA_DIR}/${f}" "${RETIRED}/"; fi
        done
        chmod -R go-rwx "${RETIRED}"
        pki_log "retired the previous CA to ${RETIRED}/"
    fi
    pki_log "generating a CA (${CA_REASON}); every certificate is reissued under it"
    pki_init_db
    pki_write_conf
    printf '%s\n' \
        'basicConstraints=critical,CA:TRUE,pathlen:0' \
        'keyUsage=critical,keyCertSign,cRLSign' \
        'subjectKeyIdentifier=hash' >"${STAGE}/ca.ext"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
        -keyout "${STAGE}/ca.key" -out "${STAGE}/ca.csr" \
        -subj "/CN=gRPC-low-latency local CA/O=gRPC-low-latency" 2>/dev/null
    # Self-signed through `openssl ca` rather than `openssl req -x509`, because only the
    # former can backdate notBefore before OpenSSL 3.4 (CI and Debian ship 3.0).
    if ! openssl ca -batch -config "${CA_DIR}/ca.cnf" -selfsign -keyfile "${STAGE}/ca.key" \
        -notext -preserveDN -startdate "$(pki_minutes_ago "${BACKDATE_MINUTES}")" \
        -days "${CA_DAYS}" -extfile "${STAGE}/ca.ext" \
        -in "${STAGE}/ca.csr" -out "${STAGE}/ca.crt" >"${STAGE}/openssl.log" 2>&1; then
        cat "${STAGE}/openssl.log" >&2
        pki_die "could not create the CA"
    fi
    chmod 600 "${STAGE}/ca.key"
    mv -f "${STAGE}/ca.key" "${CA_DIR}/ca.key"
    mv -f "${STAGE}/ca.crt" "${CA_DIR}/ca.crt"
    NEW_CA=1
    CHANGED=1
else
    pki_init_db
    pki_write_conf
fi
chmod 600 "${CA_DIR}/ca.key"

# The trust bundle everyone verifies against: a copy of the signing CA's certificate.
if ! cmp -s "${CA_DIR}/ca.crt" "${CERT_DIR}/ca.crt"; then
    cp "${CA_DIR}/ca.crt" "${STAGE}/ca.crt"
    chmod 644 "${STAGE}/ca.crt"
    mv -f "${STAGE}/ca.crt" "${CERT_DIR}/ca.crt"
fi

# --- Leaf certificates ----------------------------------------------------------
CA_NOT_AFTER="$(pki_validity "${CA_DIR}/ca.crt")"
CA_NOT_AFTER="${CA_NOT_AFTER#* }"

# Why $1's certificate should be (re)issued, or nothing if it is fine as it is.
why_issue() {
    local crt="${CERT_DIR}/$1.crt" key="${CERT_DIR}/$1.key" validity
    if [ "${FORCE}" = 1 ]; then
        echo "FORCE=1"
    elif [ "${NEW_CA}" = 1 ]; then
        echo "new CA"
    elif [ ! -f "${crt}" ] || [ ! -f "${key}" ]; then
        echo "none exists"
    elif ! pki_same_key "${crt}" "${key}"; then
        echo "its key does not match its certificate"
    elif pki_due "${crt}"; then
        echo "less than a third of its lifetime is left"
    elif openssl x509 -in "${crt}" -noout -checkend $(((DAYS + 1) * 86400)) >/dev/null 2>&1; then
        echo "it was issued for longer than DAYS=${DAYS}"
    elif ! openssl verify -CAfile "${CA_DIR}/ca.crt" "${crt}" >/dev/null 2>&1; then
        echo "it does not chain to the current CA"
    else
        # A day of slack, so certificates the old script issued alongside their CA,
        # a second apart, are left alone.
        validity="$(pki_validity "${crt}")"
        if [ "${validity#* }" -gt $((CA_NOT_AFTER + 86400)) ]; then
            echo "it outlives the CA that signed it"
        fi
    fi
}

# A certificate never outlives the CA that signed it: past that date nothing can verify
# it, so a later expiry date would only mislead whoever reads it.
validity_args() {
    if [ $(($(date -u +%s) + DAYS * 86400)) -gt "${CA_NOT_AFTER}" ]; then
        echo "-enddate $(pki_asn1_time "${CA_NOT_AFTER}")"
    else
        echo "-days ${DAYS}"
    fi
}

# Issue NAME with SUBJECT and the extensions in EXTFILE.
issue() {
    local name="$1" subject="$2" ext="$3"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
        -keyout "${STAGE}/${name}.key" -out "${STAGE}/${name}.csr" -subj "${subject}" 2>/dev/null
    # shellcheck disable=SC2046 # two words, split on purpose
    if ! openssl ca -batch -config "${CA_DIR}/ca.cnf" -notext -preserveDN \
        -startdate "$(pki_minutes_ago "${BACKDATE_MINUTES}")" $(validity_args) \
        -extfile "${ext}" -in "${STAGE}/${name}.csr" -out "${STAGE}/${name}.crt" \
        >"${STAGE}/openssl.log" 2>&1; then
        cat "${STAGE}/openssl.log" >&2
        pki_die "could not sign the certificate for '${name}'"
    fi
    chmod 600 "${STAGE}/${name}.key"
    chmod 644 "${STAGE}/${name}.crt"
    # Key first, then certificate, each by rename. A reader can catch the new key
    # beside the old certificate for an instant; the proxy rejects that pair as a
    # mismatch and tries again, rather than ever loading half a file.
    mv -f "${STAGE}/${name}.key" "${CERT_DIR}/${name}.key"
    mv -f "${STAGE}/${name}.crt" "${CERT_DIR}/${name}.crt"
    CHANGED=1
}

# rustls validates against SANs and ignores CN entirely, so the SAN list is what
# actually decides whether a client can connect. "proxy" and "grpc-low-latency" cover
# the compose service names; localhost and 127.0.0.1 cover local runs.
REASON="$(why_issue server)"
if [ -n "${REASON}" ]; then
    pki_log "issuing the server certificate (${REASON})"
    printf '%s\n' \
        'basicConstraints=CA:FALSE' \
        'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' \
        'subjectAltName=DNS:localhost,DNS:grpc-low-latency,DNS:proxy,IP:127.0.0.1' \
        'subjectKeyIdentifier=hash' \
        'authorityKeyIdentifier=keyid' >"${STAGE}/server.ext"
    issue server "/CN=grpc-low-latency/O=gRPC-low-latency" "${STAGE}/server.ext"
fi

for WORKLOAD in ${WORKLOADS}; do
    REASON="$(why_issue "${WORKLOAD}")"
    [ -n "${REASON}" ] || continue
    pki_log "issuing the client certificate for '${WORKLOAD}' (${REASON})"
    printf '%s\n' \
        'basicConstraints=CA:FALSE' \
        'keyUsage=critical,digitalSignature' \
        'extendedKeyUsage=clientAuth' \
        "subjectAltName=URI:${TRUST_DOMAIN}/${WORKLOAD}" \
        'subjectKeyIdentifier=hash' \
        'authorityKeyIdentifier=keyid' >"${STAGE}/${WORKLOAD}.ext"
    issue "${WORKLOAD}" "/CN=${WORKLOAD}/O=gRPC-low-latency" "${STAGE}/${WORKLOAD}.ext"
done

# --- Certificate revocation list ------------------------------------------------
# The proxy refuses to start without one when revocation checking is on, so there is
# always one, even when nothing has been revoked.
CRL_REASON=
if [ "${NEW_CA}" = 1 ]; then
    CRL_REASON="new CA"
elif [ ! -f "${CERT_DIR}/ca.crl" ]; then
    CRL_REASON="none exists"
elif ! pki_crl_signed_by "${CERT_DIR}/ca.crl" "${CA_DIR}/ca.crt"; then
    CRL_REASON="it is not signed by the current CA"
elif pki_crl_due "${CERT_DIR}/ca.crl"; then
    CRL_REASON="half of its validity has passed"
fi
if [ -n "${CRL_REASON}" ]; then
    pki_log "signing the revocation list (${CRL_REASON})"
    pki_publish_crl "${STAGE}"
    CHANGED=1
fi

# --- Approvers (M10, M11) -----------------------------------------------------
# A plain P-256 key pair each, not a certificate: the proxy pins each approver's public
# key by name in its own configuration rather than trusting whatever the CA signs, so
# a CA compromise does not mint approvers -- and a new CA does not replace them either.
# In this demo the private keys sit on the same machine as everything else; for real,
# each would live on the approver's own device.
for APPROVER in ${APPROVERS}; do
    if [ "${FORCE}" = 1 ] || [ ! -f "${APPROVER_KEY_DIR}/${APPROVER}.key" ]; then
        pki_log "generating approver key for '${APPROVER}'"
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
            -out "${APPROVER_KEY_DIR}/${APPROVER}.key" 2>/dev/null
        CHANGED=1
    fi
    # Always re-derived, so the public half can never drift from the private one.
    openssl pkey -in "${APPROVER_KEY_DIR}/${APPROVER}.key" -pubout \
        -out "${CERT_DIR}/approvers/${APPROVER}.pub" 2>/dev/null
done

# Copies `openssl ca` keeps of every certificate it signs. The database keeps the
# record; the copies are only needed to revoke, which uses the file in certs/.
find "${CA_DIR}/issued" -name '*.pem' -mtime +30 -delete 2>/dev/null || true

keys=("${CERT_DIR}"/*.key)
if [ -n "${APPROVERS}" ]; then keys+=("${APPROVER_KEY_DIR}"/*.key); fi
if [ "${#keys[@]}" -gt 0 ]; then chmod 600 "${keys[@]}"; fi
public=("${CERT_DIR}"/*.crt "${CERT_DIR}"/ca.crl "${CERT_DIR}"/approvers/*.pub)
if [ "${#public[@]}" -gt 0 ]; then chmod 644 "${public[@]}"; fi

# --- Summary --------------------------------------------------------------------
expires() {
    openssl x509 -in "$1" -noout -enddate -dateopt iso_8601 2>/dev/null | sed 's/^notAfter=//'
}
[ "${CHANGED}" = 1 ] || pki_log "nothing was due"
pki_log "certificates in ${CERT_DIR}/ (each renewed once a third of its lifetime is left):"
printf '  %-15s %-46s expires %s\n' ca "trust bundle (key in ${CA_DIR}/)" "$(expires "${CERT_DIR}/ca.crt")"
printf '  %-15s %-46s expires %s\n' server "localhost, proxy, grpc-low-latency" "$(expires "${CERT_DIR}/server.crt")"
for WORKLOAD in ${WORKLOADS}; do
    printf '  %-15s %-46s expires %s\n' "${WORKLOAD}" "${TRUST_DOMAIN}/${WORKLOAD}" \
        "$(expires "${CERT_DIR}/${WORKLOAD}.crt")"
done
pki_log "revocation list: ${CERT_DIR}/ca.crl, $(pki_revoked_count) revoked (scripts/revoke-cert.sh adds to it)"
if [ -n "${APPROVERS}" ]; then
    pki_log "approvers (private keys in ${APPROVER_KEY_DIR}/, public keys in ${CERT_DIR}/approvers/):"
    for APPROVER in ${APPROVERS}; do
        printf '  %s\n' "${APPROVER}"
    done
fi
