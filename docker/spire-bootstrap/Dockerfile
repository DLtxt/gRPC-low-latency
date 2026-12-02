# One-shot setup for SPIRE in the Compose stack (M12): a join token and trust bundle for
# the agent, and a registration entry per workload. See deploy/spire/bootstrap.sh.
#
# The official SPIRE images carry no shell, so the CLI is copied into one that has.
FROM ghcr.io/spiffe/spire-server:1.16.0 AS spire

FROM debian:bookworm-slim
COPY --from=spire /opt/spire/bin/spire-server /usr/local/bin/spire-server
COPY deploy/spire/bootstrap.sh /usr/local/bin/spire-bootstrap
ENTRYPOINT ["/usr/local/bin/spire-bootstrap"]
