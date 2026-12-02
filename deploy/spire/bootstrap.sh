#!/bin/sh
# Bootstrap SPIRE for the Compose stack (M12, docs/m12-cert-lifecycle.md).
#
# Runs on every `docker compose up`, once spire-server is healthy and before spire-agent
# starts. Gives the agent what it needs to join -- the server's trust bundle and a join
# token -- and registers every workload: which process gets which identity.
#
# Safe to run again: existing entries are brought up to date (SVID_TTL included), not
# duplicated. Each run does leave behind the alias entry of the join token it made; to
# start SPIRE over, with a new CA and nothing left behind: make clean.
set -eu

SOCKET=/run/spire/server/private/api.sock
OUT=/run/spire/bootstrap
NODE=spiffe://local/node/compose
SA=spiffe://local/ns/default/sa
SVID_TTL="${SVID_TTL:-3600}"

server() { spire-server "$@" -socketPath "${SOCKET}"; }

umask 077

# What the agent checks the server against the first time it connects.
server bundle show >"${OUT}/bundle.pem.tmp"
mv "${OUT}/bundle.pem.tmp" "${OUT}/bundle.pem"
chmod 644 "${OUT}/bundle.pem"

# A join token is single-use, so every run makes a new one; an agent that has already
# joined ignores it. -spiffeID gives whichever agent uses it the same alias, so the
# entries below stay valid whatever the token was.
TOKEN="$(server token generate -spiffeID "${NODE}" -ttl 600 | awk '/^Token:/ { print $2 }')"
if [ -z "${TOKEN}" ]; then
    echo "spire-bootstrap: the server issued no join token" >&2
    exit 1
fi
printf '%s\n' "${TOKEN}" >"${OUT}/join_token.tmp"
mv "${OUT}/join_token.tmp" "${OUT}/join_token"

# register SPIFFE_ID ARGS...: create the entry for SPIFFE_ID, or update the one there is.
register() {
    id="$1"
    shift
    entry="$(server entry show -spiffeID "${id}" | awk '/^Entry ID/ { print $NF; exit }')"
    if [ -n "${entry}" ]; then
        server entry update -entryID "${entry}" -parentID "${NODE}" -spiffeID "${id}" \
            -x509SVIDTTL "${SVID_TTL}" "$@" >/dev/null
        echo "spire-bootstrap: ${id} is registered (certificates last ${SVID_TTL}s)"
    else
        server entry create -parentID "${NODE}" -spiffeID "${id}" \
            -x509SVIDTTL "${SVID_TTL}" "$@" >/dev/null
        echo "spire-bootstrap: registered ${id} (certificates last ${SVID_TTL}s)"
    fi
}

# Who is who: the Unix user and group a process runs as. Only containers that mount the
# agent's socket can ask at all, and those are the svid-* services in docker-compose.yml,
# each run as the user and group below. Change one place, change both.

# The proxy's helper runs as the proxy's user, so the key it writes is the proxy's to
# read, and in a group of its own. The DNS names are what clients check the server
# certificate against.
register "${SA}/proxy" -selector unix:uid:10001 -selector unix:gid:20000 \
    -dns localhost -dns proxy -dns grpc-low-latency

# The client workloads' helpers run as whoever ran `make up`, so the files they write
# are that person's, in a group per workload.
for pair in payments:20001 reporting:20002 batch:20003 treasury:20004 ci:20005 \
    release-review:20006; do
    register "${SA}/${pair%%:*}" -selector "unix:gid:${pair##*:}"
done
