#!/usr/bin/env bash
# M12 demo: certificates renewed, revoked and broken under a running proxy, and a
# workload cut off through the authorization policy, all without a restart.
#
# Starts its own proxy (mTLS on, revocation checked) on a spare port with a scratch CA
# made for the run, so the certificates in certs/ are never touched. Every step asserts
# its outcome, so this is also the CI check that reloading and revocation work end to
# end.
#
#   make cert-lifecycle-demo
#
# Needs the release binaries (cd proxy && cargo build --release --bins), a provisioned
# native token, OpenSSL 3, and the token's PINs: from the environment if USER_PIN is
# set, otherwise from .env.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. ./scripts/lib-common.sh

if [ -z "${USER_PIN:-}" ] && [ -f ./.env ]; then
    set -a; . ./.env; set +a
fi
export SOFTHSM2_CONF="${SOFTHSM2_CONF:-$PWD/.local/softhsm/softhsm2.conf}"
export PKCS11_MODULE="${PKCS11_MODULE:-$(find_pkcs11_module)}"

BIN="${BIN_DIR:-proxy/target/release}"
PORT="${DEMO_PORT:-50081}"
METRICS_PORT="${DEMO_METRICS_PORT:-9481}"
export PROXY_ADDR="https://localhost:${PORT}"

for binary in proxy transfer provision; do
    if [ ! -x "${BIN}/${binary}" ]; then
        echo "missing ${BIN}/${binary}: run (cd proxy && cargo build --release --bins)" >&2
        exit 1
    fi
done
for port in "${PORT}" "${METRICS_PORT}"; do
    if port_in_use "${port}"; then
        echo "port ${port} is in use; set DEMO_PORT / DEMO_METRICS_PORT" >&2
        exit 1
    fi
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gll-cert-demo.XXXXXX")"
LOG="${WORK}/proxy.log"
PROXY_PID=
stop() {
    if [ -n "${PROXY_PID}" ]; then
        kill "${PROXY_PID}" 2>/dev/null || true
        wait "${PROXY_PID}" 2>/dev/null || true
    fi
    rm -rf "${WORK}"
}
trap stop EXIT

# A CA of the demo's own. CERT_DIR is what the proxy and the CLI read; the CA's key and
# database stay beside it in CA_DIR, as .local/ca does for the real one.
export CERT_DIR="${WORK}/certs" CA_DIR="${WORK}/ca" APPROVER_KEY_DIR="${WORK}/approvers"
export WORKLOADS="payments batch"
./scripts/gen-certs.sh >/dev/null
"${BIN}/provision" >/dev/null
cp policy/authz.toml "${WORK}/authz.toml"

# RELOAD_CHECK_SECS=1 so the demo need not wait 30 seconds for the timer. NO_COLOR keeps
# the log greppable. exec, so $! is the proxy itself.
(exec env PROXY_TLS=on PROXY_MODE=pool HSM_WORKERS=2 NO_COLOR=1 RUST_LOG=info \
    LISTEN_ADDR="127.0.0.1:${PORT}" METRICS_ADDR="127.0.0.1:${METRICS_PORT}" \
    AUTHZ_POLICY="${WORK}/authz.toml" RELOAD_CHECK_SECS=1 \
    "${BIN}/proxy") >"${LOG}" 2>&1 &
PROXY_PID=$!

for _ in $(seq 1 30); do
    port_in_use "${PORT}" && break
    if ! kill -0 "${PROXY_PID}" 2>/dev/null; then
        echo "the proxy exited during startup:" >&2
        cat "${LOG}" >&2
        exit 1
    fi
    sleep 0.5
done

FAILED=0
DIGEST="$(printf 'cert lifecycle demo' | openssl dgst -sha256 -r | cut -d' ' -f1)"

step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
pass() { printf '    \033[32m✓\033[0m %s\n' "$*"; }
fail() {
    printf '    \033[31m✗ %s\033[0m\n' "$*"
    FAILED=$((FAILED + 1))
}

# sign_as STATUS PATTERN WORKLOAD [CERT_DIR]
# Ask for a signature with demo-ec-p256 as WORKLOAD, and check the exit status and output.
sign_as() {
    local want_status="$1" pattern="$2" workload="$3" dir="${4:-${CERT_DIR}}" status=0 out
    out="$(CERT_DIR="${dir}" "${BIN}/transfer" --as "${workload}" raw-sign \
        --key demo-ec-p256 --digest "${DIGEST}" 2>&1)" || status=$?
    printf '%s\n' "${out}" | sed 's/^/    /'
    if [ "${status}" = "${want_status}" ] && printf '%s' "${out}" | grep -qE "${pattern}"; then
        pass "${workload}: /${pattern}/"
    else
        fail "${workload}: expected exit ${want_status} and /${pattern}/, got exit ${status}"
    fi
}

# mark PATTERN, then do something, then wait_for PATTERN: wait for the proxy to log a
# new line matching PATTERN, one it had not logged at the mark.
seen() { grep -cE -- "$1" "${LOG}" || true; }
mark() { MARKED="$(seen "$1")"; }
wait_for() {
    local pattern="$1" before="${MARKED:-0}"
    for _ in $(seq 1 40); do
        if [ "$(seen "${pattern}")" -gt "${before}" ]; then
            grep -E -- "${pattern}" "${LOG}" | tail -1 | sed -E 's/^.*(INFO|WARN|ERROR) [^ ]+: /    log: /'
            pass "proxy: /${pattern}/"
            return 0
        fi
        sleep 0.25
    done
    fail "proxy never logged /${pattern}/"
}

served_serial() {
    openssl s_client -connect "127.0.0.1:${PORT}" -servername localhost \
        -CAfile "${CERT_DIR}/ca.crt" -cert "${CERT_DIR}/payments.crt" \
        -key "${CERT_DIR}/payments.key" </dev/null 2>/dev/null |
        openssl x509 -noout -serial 2>/dev/null | cut -d= -f2
}

metric() {
    curl -sf "http://127.0.0.1:${METRICS_PORT}/metrics" | grep -E "^$1" | head -1 | awk '{print $NF}'
}

RELOADED='reloaded the TLS material'

step "1. Both workloads connect with the certificates they were issued"
sign_as 0 "SIGNED" payments
sign_as 0 "SIGNED" batch

step "2. Renewal: new certificates for everyone, picked up without a restart"
before_serial="$(served_serial)"
mark "${RELOADED}"
# Lowering DAYS makes every certificate issued for longer than DAYS due for renewal,
# which is how a renewal looks without waiting months for one.
DAYS=30 ./scripts/gen-certs.sh | grep -E 'issuing' | sed 's/^/    /'
# SIGHUP checks at once; the timer (RELOAD_CHECK_SECS) would within a second anyway.
kill -HUP "${PROXY_PID}"
wait_for "${RELOADED}"
after_serial="$(served_serial)"
echo "    server certificate served: ${before_serial} -> ${after_serial}"
if [ -n "${after_serial}" ] && [ "${after_serial}" != "${before_serial}" ]; then
    pass "the new server certificate is served to new connections"
else
    fail "the served server certificate did not change"
fi
sign_as 0 "SIGNED" payments

step "3. Revocation: batch's key leaks, its certificate is revoked, the copy stops working"
mkdir -p "${WORK}/stolen"
cp "${CERT_DIR}/ca.crt" "${CERT_DIR}/batch.crt" "${CERT_DIR}/batch.key" "${WORK}/stolen/"
sign_as 0 "SIGNED" batch "${WORK}/stolen"
mark "${RELOADED}"
./scripts/revoke-cert.sh batch | sed 's/^/    /'
# No signal this time: the timer notices the new revocation list on its own.
wait_for "${RELOADED}"
sign_as 1 "CertificateRevoked|certificate revoked|transport error" batch "${WORK}/stolen"
MARKED=0 wait_for "refused a revoked client certificate.*sa/batch"
echo "    and the replacement batch was issued works, as does everyone else:"
sign_as 0 "SIGNED" batch
sign_as 0 "SIGNED" payments

step "4. A broken file never replaces working material"
cp "${CERT_DIR}/server.key" "${WORK}/server.key.good"
echo "not a key" >"${CERT_DIR}/server.key"
mark 'could not reload the TLS material'
kill -HUP "${PROXY_PID}"
wait_for 'could not reload the TLS material'
[ "$(metric 'hsm_config_reload_failing\{config="tls"\}')" = "1" ] &&
    pass "hsm_config_reload_failing{config=\"tls\"} is 1" ||
    fail "hsm_config_reload_failing{config=\"tls\"} is not 1"
sign_as 0 "SIGNED" payments
cp "${WORK}/server.key.good" "${CERT_DIR}/server.key"
mark 'back to what is being served'
kill -HUP "${PROXY_PID}"
wait_for 'back to what is being served'
[ "$(metric 'hsm_config_reload_failing\{config="tls"\}')" = "0" ] &&
    pass "hsm_config_reload_failing{config=\"tls\"} is back to 0" ||
    fail "hsm_config_reload_failing{config=\"tls\"} did not clear"

step "5. Cutting a workload off at once: remove it from the authorization policy"
# Revocation is checked at the handshake; the policy on every request, open
# connections included. The trade: it blocks the identity, not one certificate.
python3 - "${WORK}/authz.toml" <<'PY'
import os, re, sys
path = sys.argv[1]
blocks = re.split(r"(?m)^(?=\[\[workloads\]\])", open(path).read())
kept = [b for b in blocks if 'identity = "spiffe://local/ns/default/sa/batch"' not in b]
with open(path + ".new", "w") as out:
    out.write("".join(kept))
PY
if grep -q 'sa/batch' "${WORK}/authz.toml.new"; then
    fail "could not remove batch from the policy copy"
fi
mv "${WORK}/authz.toml.new" "${WORK}/authz.toml"
REMOVED='reloaded the authorization policy.*removed spiffe://local/ns/default/sa/batch'
mark "${REMOVED}"
kill -HUP "${PROXY_PID}"
wait_for "${REMOVED}"
sign_as 1 "PermissionDenied" batch
sign_as 0 "SIGNED" payments

step "5b. A policy that contradicts the transfer policy is refused, and the old one stays"
sed 's/operations = \["sign_transfer", /operations = ["sign", "sign_transfer", /' \
    policy/authz.toml >"${WORK}/authz.toml"
CONTRADICTS="could not reload the authorization policy.*granted 'sign' on transfer key"
mark "${CONTRADICTS}"
kill -HUP "${PROXY_PID}"
wait_for "${CONTRADICTS}"
sign_as 1 "PermissionDenied" batch
cp policy/authz.toml "${WORK}/authz.toml"
ADDED='reloaded the authorization policy.*added spiffe://local/ns/default/sa/batch'
mark "${ADDED}"
kill -HUP "${PROXY_PID}"
wait_for "${ADDED}"
sign_as 0 "SIGNED" batch

step "6. What the metrics endpoint reports"
curl -sf "http://127.0.0.1:${METRICS_PORT}/metrics" |
    grep -E '^hsm_(tls_|config_)' | grep -vE '\} 0$' | sed 's/^/    /'
revoked="$(metric 'hsm_tls_crl_revoked_certificates')"
[ "${revoked}" = "1" ] && pass "one certificate on the revocation list" ||
    fail "expected 1 revoked certificate, the proxy reports '${revoked}'"
refused="$(metric 'hsm_tls_client_certs_refused_total\{reason="revoked"\}')"
[ "${refused:-0}" -ge 1 ] 2>/dev/null && pass "the refused handshake was counted" ||
    fail "hsm_tls_client_certs_refused_total{reason=\"revoked\"} is '${refused}'"

echo
if kill -0 "${PROXY_PID}" 2>/dev/null; then
    pass "one proxy process served the whole demo (pid ${PROXY_PID})"
else
    fail "the proxy is no longer running"
fi
if [ "${FAILED}" -gt 0 ]; then
    printf '\n\033[31m%d step(s) did not behave as expected\033[0m\n' "${FAILED}"
    echo "proxy log:"
    sed 's/^/    /' "${LOG}"
    exit 1
fi
printf '\n\033[32mevery step behaved as expected\033[0m\n'
