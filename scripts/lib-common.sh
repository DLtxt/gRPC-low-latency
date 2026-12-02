# Shared helpers for the benchmark scripts. Source, do not execute.

# Locate libsofthsm2 without assuming a platform. Homebrew keeps the .so name on
# macOS; Debian and Amazon Linux differ in directory and in lib vs lib64.
find_pkcs11_module() {
    if [ -n "${PKCS11_MODULE:-}" ]; then printf '%s' "${PKCS11_MODULE}"; return; fi
    for candidate in \
        /opt/homebrew/lib/softhsm/libsofthsm2.so \
        /usr/local/lib/softhsm/libsofthsm2.so \
        /usr/lib/softhsm/libsofthsm2.so \
        /usr/lib64/softhsm/libsofthsm2.so \
        /usr/lib/*/softhsm/libsofthsm2.so
    do
        [ -f "${candidate}" ] && { printf '%s' "${candidate}"; return; }
    done
    echo "ERROR: could not locate libsofthsm2.so; set PKCS11_MODULE" >&2
    return 1
}

# lsof is not installed on minimal cloud images, and neither is ss on some, so fall
# back to a bare TCP connect. The check is not optional: benchmarking a stale process
# that happens to hold the port silently produces numbers for the wrong binary.
port_in_use() {
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
    elif command -v ss >/dev/null 2>&1; then
        ss -ltnH "sport = :$1" 2>/dev/null | grep -q .
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && { exec 3<&- 3>&-; return 0; }
        return 1
    fi
}

# require_cert_valid_for CERT SECONDS: fail now unless CERT outlasts a run of SECONDS.
#
# A load generator reads its client certificate once. If it expires part-way through,
# nothing fails at first: open connections carry on until the proxy retires them
# (MAX_CONNECTION_AGE_SECS), and only the reconnects are refused -- which reads like the
# proxy failing under load. SPIRE's certificates (certs/spire) last an hour at most.
require_cert_valid_for() {
    local cert="$1" seconds="$2"
    if [ ! -f "${cert}" ]; then
        echo "ERROR: ${cert} not found; run scripts/gen-certs.sh, or set CERT_DIR" >&2
        return 1
    fi
    if ! openssl x509 -checkend "${seconds}" -noout -in "${cert}" >/dev/null 2>&1; then
        echo "ERROR: ${cert} expires before this run would end." >&2
        echo "       It is valid until $(openssl x509 -enddate -noout -in "${cert}" | cut -d= -f2);" >&2
        echo "       the run needs $(( (seconds + 59) / 60 )) more minutes. Renew it with scripts/gen-certs.sh," >&2
        echo "       or for a run longer than SPIRE's hour, use the certificates in certs/" >&2
        echo "       against a proxy that trusts them." >&2
        return 1
    fi
}
