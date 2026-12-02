# Shared by gen-certs.sh and revoke-cert.sh. Source, do not execute.
#
# The CA's private state -- its key, its signing certificate, and the database
# `openssl ca` keeps of everything it issued and revoked -- lives in CA_DIR. What the
# proxy and its clients need -- the trust bundle and the revocation list -- is published
# to CERT_DIR by renaming a finished file into place, so a reader never sees one half
# written.
#
# Expects CERT_DIR, CA_DIR and CRL_DAYS to be set by the caller.

pki_log() { printf '[%s] %s\n' "${PKI_TAG:-pki}" "$*"; }
pki_die() { printf '[%s] ERROR: %s\n' "${PKI_TAG:-pki}" "$*" >&2; exit 1; }

# Every option used here exists from OpenSSL 3.0 on. macOS ships LibreSSL as
# /usr/bin/openssl, which has none of them, and fails in ways that look unrelated.
pki_require_openssl() {
    local version
    version="$(openssl version 2>/dev/null || true)"
    case "${version}" in
        "OpenSSL 3."* | "OpenSSL 4."*) ;;
        *) pki_die "needs OpenSSL 3 or later, found '${version:-no openssl}'. On macOS: brew install openssl@3, and put $(brew --prefix 2>/dev/null || echo /opt/homebrew)/opt/openssl@3/bin first on PATH" ;;
    esac
}

# Seconds since the epoch for "YYYY-MM-DD HH:MM:SSZ", the form OpenSSL prints with
# -dateopt iso_8601. BSD date (macOS) and GNU date (Linux, CI) take different flags.
pki_epoch() {
    date -u -j -f '%Y-%m-%d %H:%M:%SZ' "$1" +%s 2>/dev/null || date -u -d "$1" +%s
}

# The YYMMDDHHMMSSZ form `openssl ca -startdate` and `-enddate` take, for epoch $1.
# BSD date reads -r as seconds; GNU date reads it as a file and fails over to -d.
pki_asn1_time() {
    date -u -r "$1" +%y%m%d%H%M%SZ 2>/dev/null || date -u -d "@$1" +%y%m%d%H%M%SZ
}

# "NOT_BEFORE NOT_AFTER" for the certificate in $1, in epoch seconds.
pki_validity() {
    local nb na
    nb="$(openssl x509 -in "$1" -noout -startdate -dateopt iso_8601 2>/dev/null)" || return 1
    na="$(openssl x509 -in "$1" -noout -enddate -dateopt iso_8601 2>/dev/null)" || return 1
    printf '%s %s\n' "$(pki_epoch "${nb#notBefore=}")" "$(pki_epoch "${na#notAfter=}")"
}

# True when the certificate in $1 is due for renewal: less than a third of its own
# lifetime is left. Measured against the certificate rather than the configured
# lifetime, so changing DAYS or CA_DAYS never renews something early by accident. A
# file that cannot be read is due.
#
# The proxy's alert fires at a fifth (deploy/prometheus/alerts.yml), so it means
# "renewal should have happened and did not", not "renewal is coming".
pki_due() {
    local v nb na now
    v="$(pki_validity "$1")" || return 0
    nb="${v% *}"
    na="${v#* }"
    now="$(date -u +%s)"
    [ $((na - now)) -lt $(((na - nb) / 3)) ]
}

# True if the private key in $2 belongs to the certificate in $1.
pki_same_key() {
    local a b
    a="$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null)" || return 1
    b="$(openssl pkey -in "$2" -pubout 2>/dev/null)" || return 1
    [ -n "${a}" ] && [ "${a}" = "${b}" ]
}

# UTC time $1 minutes ago, in the form `openssl ca -startdate` takes.
pki_minutes_ago() {
    pki_asn1_time $(($(date -u +%s) - $1 * 60))
}

# Serialise everything that touches the CA database. gen-certs.sh runs from make
# targets, demos and CI, and two runs signing at once would hand out the same serial or
# drop each other's database entries. mkdir is atomic everywhere; flock is not on macOS.
pki_lock() {
    local lock="${CA_DIR}/.lock"
    mkdir -p "${CA_DIR}"
    for _ in $(seq 1 120); do
        if mkdir "${lock}" 2>/dev/null; then
            PKI_LOCKED=1
            return 0
        fi
        # A lock this old belongs to a run that died without cleaning up.
        if [ -n "$(find "${lock}" -maxdepth 0 -mmin +10 2>/dev/null)" ]; then
            pki_log "removing a lock left behind by a run that did not finish"
            rmdir "${lock}" 2>/dev/null || true
            continue
        fi
        sleep 0.5
    done
    pki_die "${lock} is held by another run; remove it if no gen-certs.sh or revoke-cert.sh is running"
}

pki_unlock() {
    if [ "${PKI_LOCKED:-0}" = 1 ]; then
        rmdir "${CA_DIR}/.lock" 2>/dev/null || true
        PKI_LOCKED=0
    fi
}

# Create an empty CA database, if there is none. Serials start at a random 128-bit
# value, so certificates from a replaced CA can never collide with this one's.
pki_init_db() {
    mkdir -p "${CA_DIR}/issued"
    [ -f "${CA_DIR}/index.txt" ] || : >"${CA_DIR}/index.txt"
    [ -f "${CA_DIR}/serial" ] || openssl rand -hex 16 >"${CA_DIR}/serial"
    [ -f "${CA_DIR}/crlnumber" ] || echo 1000 >"${CA_DIR}/crlnumber"
}

# The `openssl ca` configuration. Rewritten on every run, so it can never drift from
# the settings above or point at a directory that has moved.
pki_write_conf() {
    local dir
    dir="$(cd "${CA_DIR}" && pwd)"
    cat >"${CA_DIR}/ca.cnf" <<CONF
# Written by scripts/lib-pki.sh on every run; edits here are overwritten.
[ ca ]
default_ca = local_ca

[ local_ca ]
dir              = ${dir}
certificate      = \$dir/ca.crt
private_key      = \$dir/ca.key
database         = \$dir/index.txt
new_certs_dir    = \$dir/issued
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
default_md       = sha256
default_crl_days = ${CRL_DAYS}
policy           = policy_named
# Renewal issues a certificate to a subject that still holds a valid one. The default
# (yes) refuses that.
unique_subject   = no
email_in_dn      = no
copy_extensions  = none
crl_extensions   = crl_ext

[ policy_named ]
commonName       = supplied
organizationName = optional

[ crl_ext ]
authorityKeyIdentifier = keyid
CONF
}

# Sign the CRL and publish it to CERT_DIR/ca.crl. $1 is a staging directory on the
# same filesystem as CERT_DIR, so the final rename is atomic.
pki_publish_crl() {
    if ! openssl ca -batch -config "${CA_DIR}/ca.cnf" -gencrl -crldays "${CRL_DAYS}" \
        -out "$1/ca.crl" >"$1/crl.log" 2>&1; then
        cat "$1/crl.log" >&2
        pki_die "could not sign the CRL"
    fi
    chmod 644 "$1/ca.crl"
    mv -f "$1/ca.crl" "${CERT_DIR}/ca.crl"
}

# True if the CRL in $1 carries a valid signature from the CA certificate in $2.
# Matched on the message, not the exit status: OpenSSL 3.0, which CI and Debian ship,
# exits 0 for a CRL whose signature does not verify, having printed "verify failure".
pki_crl_signed_by() {
    openssl crl -in "$1" -noout -CAfile "$2" 2>&1 | grep -qx 'verify OK'
}

# True when the CRL in $1 is due to be re-signed: half of its validity has passed, it
# has no nextUpdate, or it cannot be read.
pki_crl_due() {
    local last next now
    last="$(openssl crl -in "$1" -noout -lastupdate -dateopt iso_8601 2>/dev/null)" || return 0
    next="$(openssl crl -in "$1" -noout -nextupdate -dateopt iso_8601 2>/dev/null)" || return 0
    last="$(pki_epoch "${last#lastUpdate=}")" || return 0
    next="$(pki_epoch "${next#nextUpdate=}")" || return 0
    now="$(date -u +%s)"
    [ $((next - now)) -lt $(((next - last) / 2)) ]
}

# Number of certificates on the published CRL.
pki_revoked_count() {
    openssl crl -in "${CERT_DIR}/ca.crl" -noout -text 2>/dev/null | grep -c 'Serial Number' || true
}
