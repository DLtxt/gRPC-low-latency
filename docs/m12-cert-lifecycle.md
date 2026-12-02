# M12 — certificates that expire, renew and can be revoked

Status: **built and demonstrated.** `make cert-lifecycle-demo` renews, revokes and breaks
certificates under one running proxy, cuts a workload off through the policy, and
asserts 26 outcomes; CI runs it on every pull request. The Compose stack gets its
certificates from SPIRE, which has been checked by hand as described below, not in CI.
This milestone was added after the original plan.

## Why

Before M12, `scripts/gen-certs.sh` made a CA and a certificate per workload, each valid
for a year, and after that only filled in missing files. Nothing renewed a certificate
before it expired, nothing could revoke one, and the proxy read its TLS files once, at
startup. So a stolen client key worked for up to a year, and the only remedy was a new
CA, new certificates for everyone, and a restart. The CA's private key also sat in
`certs/`, which was mounted into the proxy container: anything that compromised the
proxy could mint itself any identity.

M12 fixes each of these:

| | Native runs (`make certs`) | Compose stack (`make up`) |
|---|---|---|
| Issuer | a local CA; its key in `.local/ca/` | a SPIRE server; its CA replaced daily |
| Lifetime | a year (the CA: ten) | an hour (`SVID_TTL`) |
| Renewal | `scripts/gen-certs.sh`, once less than a third is left | the SPIRE agent, at half-life |
| Revocation | `scripts/revoke-cert.sh`, checked on every handshake | none; the certificate runs out within the hour |
| Cutting a workload off at once | remove it from `policy/authz.toml` | the same |
| The proxy sees changes | on `SIGHUP`, or within 30 s | within 30 s |

Native runs are the demos, the benchmarks and CI. They keep the local CA because it can
revoke, which SPIRE cannot, and because a benchmark that runs for hours should not
depend on an agent renewing its certificate mid-run.

## Reloading without a restart

The proxy reloads two things while it runs: its **TLS material** (certificate, key,
the CAs it trusts for clients, and the revocation list) and the **authorization
policy**. It checks for changes on `SIGHUP`, at once, and every `RELOAD_CHECK_SECS` (30;
0 for `SIGHUP` only). A check hashes the files and stops there if nothing changed.

Files are often replaced several at a time: `gen-certs.sh` writes a key and then its
certificate, and spiffe-helper writes a certificate, its key and the trust bundle. To
avoid loading a mix of old and new, a check that sees a change reads everything again
every 200 ms until two reads agree, for up to 2 seconds.

New material is checked before it is used. A key that does not belong to its
certificate is refused. With revocation on, every CA must come with a revocation list
that it signed. A policy has to parse, and has to pass the same check as at startup:
it must not grant blind `sign` on a transfer or release key. If anything fails, the
proxy keeps what it has:

```
WARN could not reload the TLS material, so the previous one is still in service:
     the private key in certs/server.key does not belong to the certificate in certs/server.crt
```

The failure is logged once, not every 30 seconds. `hsm_config_reload_failing{config}`
stays at 1 until the files load, or until they are back to what is in service. The
`ConfigReloadFailing` alert fires after a minute. A `SIGHUP` always retries, and logs
again.

What a reload changes:

- **TLS material** applies from the next handshake. Connections already open keep
  going with the certificate they were authenticated with, until
  `MAX_CONNECTION_AGE_SECS` (an hour; 30 minutes in the Compose stack) retires them.
  The client then reconnects, and the new handshake is checked against the new
  material. Each reload also starts a fresh session cache, so a session from before a
  revocation cannot be resumed after it.
- **The authorization policy** applies to the next request, including requests on
  connections that are already open. That is why taking an identity out of the policy
  is the way to cut it off at once.

The transfer and release policies, and the approvers' public keys, are not reloaded.
They change rarely, and a restart is the safer way to change them.

### A new accept loop

tonic's built-in TLS takes its configuration once, when the server is built, and has no
way to swap it. So the proxy now accepts connections itself. It takes each TCP
connection, sets `TCP_NODELAY`, and runs the TLS handshake with whatever configuration
is current, in a task of its own. It then hands the stream to tonic. Handshakes run
concurrently, so a slow client delays nobody else. Each one has a deadline,
`TLS_HANDSHAKE_TIMEOUT_MS` (5000), after which the connection is dropped. Handlers still
get the client's certificate through `request.peer_certs()`, as before.

## Renewal, native

`gen-certs.sh` is safe to run at any time: it does only what is due. Run it daily, from
cron or by hand. It reissues a certificate when the certificate:

- is missing;
- has less than a third of its lifetime left;
- does not match its key;
- was issued for longer than `DAYS`;
- no longer chains to the CA.

It never issues a certificate that would outlive the CA. Every certificate is backdated
by `BACKDATE_MINUTES` (5), because a certificate that is not valid *yet* is refused like
an expired one, and Docker Desktop's VM clock can trail the host's.

Files are written to a staging directory and renamed into place, the key first, so a
reader never sees a half-written file. A lock in `.local/ca/` stops two runs from
issuing at once.

The CA is replaced by the same one-third rule, after about six and a half years with the
default `CA_DAYS` (3650). The replacement happens in one step. The old CA is moved to
`.local/ca/retired/`, a new one is made, every certificate is reissued, and the
revocation list is re-signed. A proxy that reloads partway through that sees a trust
bundle and a revocation list from different CAs, refuses it, and keeps serving until
the run finishes. Clients that still hold certificates from the old CA are refused from
then on. The proxy can trust several CAs at once, each with its own revocation list,
which would allow a gentler rollover, but `gen-certs.sh` does not do one.

## Revocation, native

```bash
scripts/revoke-cert.sh batch                    # revoke certs/batch.crt and issue a new one
scripts/revoke-cert.sh --no-reissue batch       # revoke it and leave batch without one
scripts/revoke-cert.sh path/to/leaked.crt       # revoke a copy found somewhere else
scripts/revoke-cert.sh --reason superseded ci   # any RFC 5280 reason; default keyCompromise
```

The CA keeps an OpenSSL database in `.local/ca/`. Revoking adds the certificate to it and
publishes a new revocation list (CRL) to `certs/ca.crl`. `gen-certs.sh` also re-signs
the list whenever it runs and half of `CRL_DAYS` (7) has passed, even when nothing new
is on it. A running proxy loads the
list within 30 seconds, or at once on `SIGHUP`. From then on, the revoked certificate
cannot complete a handshake:

```
WARN refused a revoked client certificate identity=spiffe://local/ns/default/sa/batch
     serial=3F0C… reason="revoked"
```

Revocation is on unless `TLS_REVOCATION=off`, and it fails closed:

- **No list, no start.** With revocation on, a missing or unreadable list stops the
  proxy from starting, and a reload without one is refused. Otherwise a deleted file
  would quietly turn revocation off.
- **One list per CA, signed by that CA.** A list whose issuer has the right name but not
  the right key is refused. That is what a list left over from a replaced CA looks like,
  since the new CA has the same name. Served, it would get every client of the new CA
  refused.
- **A list past its `nextUpdate` is still used.** An out-of-date list still revokes
  everything on it. Refusing every client because a cron job missed a run would turn a
  maintenance lapse into an outage. Instead, `hsm_tls_crl_next_update_seconds` is
  exported, and the `RevocationListOverdue` alert fires.

A revoked certificate's open connections last until `MAX_CONNECTION_AGE_SECS` retires
them. To stop them sooner, take the identity out of the policy as well.

## SPIRE in the Compose stack

`make up` starts SPIRE beside the proxy:

| Service | Does |
|---|---|
| `spire-server` | Holds the CA (EC P-256, replaced daily) and the registrations. SQLite, in the `spire-server-data` volume. Reachable only inside the stack. |
| `spire-bootstrap` | Runs on every `up`, then exits. Gives the agent a join token and the trust bundle, and creates or updates the registrations (`deploy/spire/bootstrap.sh`). |
| `spire-agent` | Serves the Workload API on a socket in a shared volume. It decides who a caller is by the caller's Unix user and group. |
| `svid-proxy` | A spiffe-helper. It keeps the proxy's certificate, key and trust bundle on a memory-only volume that only the proxy's user can read. |
| `svid-<workload>` × 6 | A spiffe-helper per client workload. Each writes `<workload>.crt`, `.key` and `ca.crt` to `certs/spire/`. |

Which process gets which identity:

| Identity (`spiffe://local/ns/default/sa/…`) | Process | Selectors |
|---|---|---|
| `proxy` | `svid-proxy`, uid 10001, gid 20000 | `unix:uid:10001`, `unix:gid:20000` |
| `payments` | `svid-payments`, gid 20001 | `unix:gid:20001` |
| `reporting` | `svid-reporting`, gid 20002 | `unix:gid:20002` |
| `batch` | `svid-batch`, gid 20003 | `unix:gid:20003` |
| `treasury` | `svid-treasury`, gid 20004 | `unix:gid:20004` |
| `ci` | `svid-ci`, gid 20005 | `unix:gid:20005` |
| `release-review` | `svid-release-review`, gid 20006 | `unix:gid:20006` |

The helpers run in the agent's process namespace (`pid: "service:spire-agent"`). That way
the agent can find the process at the other end of the socket and read its user and
group. Only containers that mount the agent's socket volume can ask at all, so in this
stack `docker-compose.yml` is the access policy. Any container given that volume and run
as group 20003 *is* `batch`. Real deployments attest with something that cannot be
written into a Compose file, such as a Kubernetes service account or a cloud instance
identity. `deploy/spire/` uses join tokens and Unix selectors because the demo has to run
on one laptop.

The client helpers run as whoever ran `make up` (`HOST_UID`), so the files in
`certs/spire/` are yours. The host's CLIs use them with `CERT_DIR=certs/spire`:

```bash
CERT_DIR=certs/spire proxy/target/release/transfer --as payments raw-sign \
  --key demo-ec-p256 --digest "$(printf hi | openssl dgst -sha256 -hex | awk '{print $NF}')"
```

### Renewal

The agent renews a certificate at half its lifetime. The helper then writes the
certificate, its key and the bundle, each by an atomic rename, and the proxy loads them
at its next check. To watch it happen, `SVID_TTL=120 make up` registers every workload
for two-minute certificates, without a restart; `make up` again puts the hour back.

Measured on the scratch stack with two-minute certificates, over four minutes:

- The proxy reloaded its certificate five times, with no errors.
- The client certificates in `certs/spire/` were renewed five times.
- 88 signing calls from the host made across those renewals all succeeded.
- The new lifetime took effect at once: within seconds for the client certificates,
  and at the proxy's next check for its own.

SPIRE replaces its CA every 24 hours. The next CA appears in the trust bundle hours
before it signs anything, so by the time it does, the proxy and every client already
trust it.

### Revocation, or the lack of it

SPIRE publishes no revocation lists, so the proxy runs with `TLS_REVOCATION=off`, and
the startup warning says so. In their place:

1. **Take the identity out of `policy/authz.toml`.** This is immediate: the proxy
   reloads within 30 seconds, and every request after that is refused, including on
   open connections.
2. **Delete the registration** so that the certificate is not renewed:

   ```bash
   docker compose exec spire-server /opt/spire/bin/spire-server entry show \
     -socketPath /run/spire/server/private/api.sock -spiffeID spiffe://local/ns/default/sa/batch
   docker compose exec spire-server /opt/spire/bin/spire-server entry delete \
     -socketPath /run/spire/server/private/api.sock -entryID <Entry ID>
   ```

   The certificate already issued still works until it expires, within the hour. Its
   helper logs `no identity issued` and leaves the files where they are. Once the
   certificate expires, the proxy refuses it and logs `reason="expired"`. The next
   `make up` registers the workload again, because `bootstrap.sh` lists it, so to
   remove a workload for good, take it out of `bootstrap.sh` and `docker-compose.yml`.

## What to watch

| Metric | Labels | Meaning |
|---|---|---|
| `hsm_tls_cert_not_before_seconds`, `hsm_tls_cert_not_after_seconds` | `cert` = `server`, `client_ca` | Validity of the certificate in service, and of the client CA that expires last |
| `hsm_tls_crl_next_update_seconds` | | When the revocation list is due to be re-signed (revocation on only) |
| `hsm_tls_crl_revoked_certificates` | | Certificates on the list |
| `hsm_tls_handshakes_total` | `result` = `ok`, `failed`, `timeout` | Handshakes, by how they ended |
| `hsm_tls_client_certs_refused_total` | `reason` = `revoked`, `expired`, `not_yet_valid`, `untrusted`, `revocation_unknown`, `wrong_purpose`, `no_proof_of_key`, `invalid` | Client certificates refused, by why |
| `hsm_config_reloads_total` | `config` = `tls`, `authz`; `result` = `ok`, `error` | Reloads, by outcome |
| `hsm_config_reload_failing` | `config` | 1 while the files on disk do not load |
| `hsm_config_loaded_timestamp_seconds` | `config` | When the version in service was loaded |

The alert rules are in [`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml),
and their tests in `alerts.test.yml`. Prometheus lists them at
`http://localhost:9090/alerts`. The stack has no Alertmanager, so nothing is sent
anywhere.

- **`CertificateExpired`** fires once a certificate is past its `notAfter`.
- **`CertificateRenewalOverdue`** fires when less than a fifth of a certificate's
  lifetime is left. Expiry is judged by that fraction rather than by a fixed number of
  days, so the same rule fits year-long and hour-long certificates.
- **`CertificateNotYetValid`** fires when a certificate's start date is in the future,
  which usually means a clock is wrong.
- **`RevocationListOverdue`** fires when the revocation list is past its `nextUpdate`.
- **`ConfigReloadFailing`** fires when new files have failed to load for a minute.
- **`RevokedCertificatePresented`** fires when someone still holds a revoked key and is
  trying it.

The Grafana dashboard has four panels for these: lifetime left, time to expiry,
handshakes and refusals, and reloads.

## Settings

| Variable | Default | |
|---|---|---|
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | `$CERT_DIR/server.crt`, `.key` | The proxy's certificate and key |
| `TLS_CLIENT_CA_FILE` | `$CERT_DIR/ca.crt` | CAs trusted for client certificates; may hold several |
| `TLS_REVOCATION` | `on` | `off` stops checking revocation lists |
| `TLS_CRL_FILE` | `$CERT_DIR/ca.crl` | Revocation lists, one per CA, concatenated |
| `TLS_HANDSHAKE_TIMEOUT_MS` | `5000` | Deadline for a TLS handshake |
| `TLS_WAIT_FOR_FILES_SECS` | `0` | How long to wait at startup for the TLS files to appear; 120 in the Compose stack |
| `RELOAD_CHECK_SECS` | `30` | How often to look for changed files; `0` for `SIGHUP` only |
| `MAX_CONNECTION_AGE_SECS` | `3600` | When to retire a connection; `0` never; 1800 in the Compose stack |
| `MAX_CONNECTION_AGE_GRACE_SECS` | `30` | How long a retired connection has to finish its requests |
| `DAYS`, `CA_DAYS`, `CRL_DAYS` | `365`, `3650`, `7` | `gen-certs.sh`: lifetimes of certificates, the CA, and the revocation list |
| `FORCE` | `0` | `gen-certs.sh`: `1` reissues everything with the same CA |
| `SVID_TTL` | `3600` | Compose: lifetime of SPIRE's certificates, in seconds |

## What this does not cover

- **No OCSP and no CRL distribution.** The proxy reads its revocation list from a file.
  A second proxy elsewhere would need the file copied to it.
- **SPIRE-issued certificates cannot be revoked.** In the Compose stack, a stolen key is
  good until its certificate expires, at most an hour, unless the identity is taken out
  of the policy. Taking it out cuts off the workload too, not just the stolen copy.
- **The local CA's key is a file.** In a project built around a token, the CA key could
  live on the token. It does not, so whoever can read `.local/ca/` can issue
  certificates.
- **Clients read their certificate once.** The CLIs read theirs on every run, so they
  are fine. A long-running client using `certs/spire/` has to re-read the files.
  `scripts/soak.sh` and `bench-overload.sh` therefore check, before they start, that
  the client certificate outlasts the run.
- **The Compose stack's identities are only as good as the Compose file**, as described
  above. The join token sits in a volume until the agent uses it, and it is good for
  ten minutes.
- **The SPIRE side is not in CI.** CI checks that the server config is valid. It does
  not start the stack or watch a renewal.

## What it costs

Measured on an M2 laptop, not the pinned reference hosts, so these are A/B differences
rather than headline figures. Both proxies ran with mTLS on, against the same SoftHSM
token and certificates, alternating runs between the binary from before M12 and the
one after.

- **Requests on open connections: nothing measurable.** `bench-sweep.sh` used 8
  connections at concurrency 1, 4, 16 and 64. At every level, the new proxy's throughput
  and p99 fell within the old one's run-to-run spread. At concurrency 1, both served
  5,600–5,900 requests a second, with a p99 of 0.23–0.28 ms. With the connection age
  limit, the reload timer and revocation all turned off, the new accept loop matched or
  beat the old proxy, so the loop itself costs nothing. A first round showed the new
  proxy 6–10% slower at concurrency 1, but three further rounds did not reproduce it.
- **New connections: a few percent slower with revocation on.** Full mTLS handshakes
  per second, from one `openssl s_time` client, were 3–7% lower than before, over four
  runs each of TLS 1.2 and 1.3. With `TLS_REVOCATION=off`, they were back to the old
  rate. The difference is that rustls checks the revocation list's signature on every
  handshake: one more ECDSA verification, a few tens of microseconds. A client keeps a
  connection for up to an hour, so it pays this once per connection per hour.
- **In the background:** reading the four TLS files and the policy every 30 seconds,
  and a new session cache after each reload, so the next connection from each client
  needs a full handshake.

## Trying it

```bash
make cert-lifecycle-demo
```

It starts a proxy with a CA of its own, on spare ports, and leaves `certs/` alone. Then,
without restarting the proxy, it:

1. Signs as `payments` and as `batch`.
2. Renews every certificate and shows that the proxy serves the new one.
3. Revokes `batch`, keeping a stolen copy. The copy is refused while the replacement
   and `payments` carry on.
4. Breaks the server key. The proxy keeps serving and reports the failure, then
   recovers when the key is put back.
5. Takes `batch` out of the policy, which refuses it at once. Then it tries a policy
   that would grant blind `sign` on a transfer key; that policy is refused, and the
   one in service stays.
6. Checks the metrics.

Each step asserts its outcome.

For SPIRE, run `make up`, then use the CLIs with `CERT_DIR=certs/spire`, and watch
`certs/spire/` and the dashboard's certificate panels. `SVID_TTL=120 make up` makes the
renewals visible within minutes.

## Where the code is

| Path | |
|---|---|
| `proxy/src/tls/` | Settings (`mod.rs`), loading and checking material (`material.rs`), the accept loop (`server.rs`), refusal reasons and metrics (`verifier.rs`) |
| `proxy/src/reload.rs` | `SIGHUP` and the timer, settling, policy reload |
| `proxy/tests/tls_lifecycle.rs` | Renewal, revocation, failing closed and the handshake deadline, against the real scripts |
| `scripts/gen-certs.sh`, `revoke-cert.sh`, `lib-pki.sh` | The local CA |
| `scripts/cert-lifecycle-demo.sh` | The demo, and the CI check |
| `deploy/spire/`, `docker/spire-bootstrap/` | SPIRE for the Compose stack |
| `deploy/prometheus/alerts.yml` | Alert rules, with tests in `alerts.test.yml` |
