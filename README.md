# gRPC-low-latency

A gRPC cryptographic proxy in front of a PKCS#11 token, built to answer one question:

> **How much throughput can you serve while keeping p99 latency under 2 milliseconds?**

Answer, measured on pinned cloud hardware: **20,000 requests/second at p99 = 1.15 ms**,
with mutual TLS, per-key authorization, and load shedding in the path.

![demo](docs/demo.gif)

---

## SoftHSM2

This project runs against **SoftHSM2, a software token**. Key material sits in files on
disk protected by nothing more than filesystem permissions. There is no tamper-resistant
hardware, no secure element, and no attestation.

Everything here is about the *service architecture* around a PKCS#11 token — pooling,
caching, authorization, backpressure. None of it is about hardware key protection, and
none of the numbers below would transfer to a real HSM, whose per-operation cost and
concurrency behaviour are entirely different.

Do not reuse the demo PINs, certificates, or policy anywhere that matters.

---

## Quickstart

```bash
git clone https://github.com/DLtxt/gRPC-low-latency.git
cd gRPC-low-latency
make up          # generates PINs and certs, provisions the token, starts everything
                 # (detached -- it prints the URLs and returns your prompt)
```

That brings up the proxy, Prometheus, and a provisioned Grafana dashboard with live data
— no manual configuration, and the first build takes a few minutes. Then send it a
request:

```bash
grpcurl -cacert certs/spire/ca.crt -cert certs/spire/payments.crt -key certs/spire/payments.key \
  -d '{"keyLabel":"demo-ec-p256","mechanism":"SIGNATURE_MECHANISM_ECDSA_SHA256",
       "input":{"message":"aGVsbG8="}}' \
  localhost:50051 hsm.v1.HsmService/Sign
```

The stack's certificates come from SPIRE and last an hour; while it runs, `certs/spire`
always holds current ones. Run natively, the proxy and the demos use the longer-lived
certificates `make certs` puts in `certs/` instead.

| Command | What it does |
|---|---|
| `make up` | Full stack: proxy, Prometheus, Grafana (detached) |
| `make logs` | Follow the proxy's logs |
| `make bench` | Concurrency sweep; reports max QPS under the p99 budget |
| `make baseline` | Go direct-PKCS#11 baseline, three modes |
| `make ceiling` | The token's own limit, with no gRPC in the path |
| `make table` | Current best figures as markdown |
| `make records` | What the last run beat or regressed against |
| `make transfer-demo` | A key that signs only transfers it has checked, end to end (M10) |
| `make release-demo` | A key that signs only software releases it has checked, end to end (M11) |
| `make cert-lifecycle-demo` | Certificates renewed, revoked and broken under a running proxy, with no restart (M12) |
| `make clean` | Tear down, including the token volume and SPIRE's CA |

---

## Architecture

```mermaid
flowchart LR
    C["Client<br/>(mTLS cert)"] -->|gRPC| A

    subgraph proxy["Proxy process"]
        direction TB
        A["TLS termination<br/>client cert required"] --> B["Admission control"]
        B --> D{"Cached<br/>public key?"}
        D -->|"hit — Verify, GetPublicKey"| E["In-process verify<br/><i>ring</i>, 63 µs"]
        D -->|"miss, or Sign/Encrypt/Decrypt"| F["Bounded queue<br/>shed when full"]
        F --> W1["worker 0<br/>owns session"]
        F --> W2["worker 1<br/>owns session"]
        F --> W3["worker N<br/>owns session"]
    end

    W1 --> H[("PKCS#11 token<br/>libsofthsm2.so<br/><i>in-process</i>")]
    W2 --> H
    W3 --> H

    B -.->|"breaker open"| X["UNAVAILABLE"]
    B -.->|"over rate limit"| X
    B -.->|"policy denies"| X
    F -.->|"queue full"| X
```

Admission control runs three checks in deliberate order — circuit breaker (one atomic
load), then authorization, then rate limit — so the cheapest rejection happens first and
we pay least for requests we are about to refuse.

### The worker pool

N dedicated OS threads, each owning **one PKCS#11 session for its entire life**, fed by a
single bounded channel.

`tokio::task::spawn_blocking` is deliberately not used: its pool grows on demand, threads
are not pinned, and — decisive here — its queue depth is invisible, which is the one
number this design must expose.

Each worker caches its own object handles. Handles are scoped to the session that found
them and cannot be shared, so per-worker caching is the only correct form. Without it
every request pays a `C_FindObjects`, measured at ~57 µs — roughly the cost of the ECDSA
signature itself.

### Why the token is not a separate container

PKCS#11 is an **in-process C API**. There is no network protocol and SoftHSM2 ships no
daemon, so the proxy cannot "connect to an HSM container" — it must `dlopen`
`libsofthsm2.so` into its own address space.

The resolution: an init container creates the token on a shared volume and exits; the
proxy image installs the same library and mounts the same volume. Only one process ever
writes the token directory, because concurrent writers corrupt it.

> Considered and rejected: `pkcs11-proxy` exposes PKCS#11 over TCP and would allow a
> genuinely network-separated token. It is effectively unmaintained and adds an
> unencrypted-by-default hop.

### Why `Sign` is never cached

Signing requires the private key, and the private key never leaves the token. Every
`Sign`, `Encrypt`, and `Decrypt` reaches the HSM, on every request, without exception.

Only **public** artifacts are cached — public keys and their DER encodings. That is what
makes `Verify` fast: once the public key is cached, verification happens entirely
in-process and the token is not in the path at all. No signature, plaintext, decrypt
result, or PIN is ever stored.

---

## Results

Generated from `results/` by `scripts/render-results.py` — no figure below is hand-typed.
Full record with conditions and ranking rules in [`best_results.md`](best_results.md).

### Throughput inside the 2 ms budget

| Workload | QPS within budget | p99 | Errors | Host | Setup |
|---|---|---|---|---|---|
| Sign `demo-ec-p256` (pool) | 20,000 | 1.15 ms | 22 (0.018%) | `c7g.2xlarge` ×2 | two-host, open loop |
| Verify `demo-ec-p256` (pool) | 21,000 | 1.32 ms | 71 (0.042%) | `c7g.2xlarge` ×2 | two-host, open loop |
| Sign `demo-ec-p256` (single session) | 5,675 | 1.76 ms | 0 | `c7i.2xlarge` | single-host, 8 workers |
| Sign `demo-rsa-2048` (pool) | 1,083 | 1.99 ms | 0 | `c7g.2xlarge` | single-host, 8 workers |
| Sign `demo-rsa-2048` (single session) | 761 | 1.60 ms | 0 | `c7i.2xlarge` | single-host, 8 workers |

Every row is a single run satisfying **both** constraints at once — the stated throughput
*with* that p99. Not a peak quoted beside a tail measured elsewhere.

### Three workloads, reported separately

| Workload | HSM in path? | What it demonstrates |
|---|---|---|
| `sign-rsa` (RSA-2048) | every request | Worker pool scaling — the token is genuinely the bottleneck |
| `sign-ecdsa` (P-256) | every request | Proxy overhead — the token is *not* the bottleneck |
| `verify` (cached key) | no, once warm | Cache effectiveness — the HSM leaves the path |

These are reported separately because they measure different things. ECDSA signing on
this token costs ~53 µs, so the proxy rather than the HSM sets the pace, and the figure
worth quoting is the throughput it sustains. RSA-2048 costs ~725 µs, where the token
dominates and pooling produces the gain. Verification with a warm cache touches the token
not at all.

### Load shedding under overload

| Offered | × capacity | Shed | Accepted throughput | p99 |
|---|---|---|---|---|
| 25,000 | 1.1× | 9% | ~22,700 QPS | 2.13 ms |
| 30,000 | 1.4× | 27% | ~21,900 QPS | 3.38 ms |
| 40,000 | 1.8× | 46% | ~21,700 QPS | 6.80 ms |
| 50,000 | 2.3× | 57% | ~21,500 QPS | 17.04 ms |

Accepted throughput holds at 21,000–22,000 QPS across a 2.3× range of offered load. The
service refuses excess rather than collapsing.

Latency does degrade under sustained overload. Rejection
is cheap but not free — at 2.8× the server handles ~46,000 admission decisions per second
to serve ~27,500 requests. The claim this project makes is that throughput and error rate
stay bounded, not that latency stays flat.

### Adding threads to one session does not help

The Go baseline (`baseline/`) makes the architectural point in a language the proxy is
not written in, which removes the objection that the comparison is really "bad Rust
versus good Rust":

| Mode | Workers | ops/sec | p99 |
|---|---|---|---|
| `serial` | 1 | 3,315 | 1,208 µs |
| `naive-concurrent` (shared session) | 8 | 3,560 | **7,405 µs** |
| `pooled` (session per worker) | 8 | **7,642** | 6,624 µs |

Eight goroutines sharing one mutexed session gained 7% throughput and made p99 **six
times worse**. That is the problem the worker pool exists to solve.

---

## Methodology

Benchmark numbers are worthless without the conditions that produced them, so:

- **Published figures come from pinned cloud instances** — `c7g.2xlarge` (Graviton3) and
  `c7i.2xlarge` (Sapphire Rapids). Results from anywhere else are written to
  `results/local/` and labelled `local`; they never become published figures.
- **Every result file records its own host**: CPU model, core count, kernel, toolchain
  versions, git commit, and whether the tree was dirty.
- **Capacity and overload figures use two hosts**, proxy and load generator on separate
  machines. Sharing a host measures the two competing for CPU: it understated capacity by
  ~45%, and mean HSM service time rose 259 → 500 µs purely from starvation.
- **Open loop for anything involving shedding.** Closed-loop load refills as fast as the
  server rejects, so measured capacity becomes an artifact of how quickly it says no.
- **Median of three runs**, min–max spread reported. p99 sits close enough to 2 ms that
  single runs land on either side by chance.
- **Error counts printed beside every row.** Shed requests return in microseconds, so a
  run that rejects most of its load reports a *higher* QPS than one that serves it.

The laptop used for development drifted ~25% within a single session on unchanged code,
which is why none of its numbers are published. Details in
[`results/REFERENCE.md`](results/REFERENCE.md) and
[`docs/running-reference-benchmarks.md`](docs/running-reference-benchmarks.md).

---

## Security

**Authentication** is mutual TLS. The server requires a client certificate signed by the
configured CA, so an unauthenticated caller is refused during the handshake and never
reaches a handler. Identity is the certificate's SPIFFE URI SAN; Common Name is accepted
only as a warned fallback, because CN carries no structure and two issuers can mint the
same one.

**Authorization** is default-deny over `(identity, key_label, operation)`, from
[`policy/authz.toml`](policy/authz.toml). There are no wildcards on purpose: a wildcard
silently widens as new keys are added, which is exactly when it should stay narrow.

```toml
[[workloads]]
identity = "spiffe://local/ns/default/sa/reporting"
grants = [
    { key_label = "demo-ec-p256", operations = ["verify", "get_public_key"] },
]
```

The demo ships six identities. One is deliberately under-privileged, so a real denial
can be demonstrated rather than described, one relays transfer approvals, and two sign
software releases: a build system that requests them, and a review console that relays
their approvals.

### Certificates that expire, renew and can be revoked

A stolen client key is good for as long as its certificate is, so M12 makes certificates
short-lived or revocable, and lets the proxy change them without a restart:

- **Native runs** use a local CA (`make certs`). Certificates last a year and are
  renewed once less than a third of that is left. `scripts/revoke-cert.sh` puts one on
  the CA's revocation list, and the proxy refuses it from then on. With revocation on,
  a missing or wrong list stops the proxy from starting rather than checking nothing.
- **The Compose stack** gets its certificates from SPIRE. They last an hour and are
  renewed at half-life, so a stolen one is good for an hour at most. SPIRE has no
  revocation lists. To cut a workload off at once, take it out of the policy.
- **The proxy reloads** its certificate, trust bundle, revocation list and authorization
  policy on `SIGHUP`, and checks for changes every 30 seconds. A file that does not load
  is refused, the previous version stays in service, and a metric and an alert say so.
  Connections are retired after an hour, so none outlives its certificate by long.

[`docs/m12-cert-lifecycle.md`](docs/m12-cert-lifecycle.md) has the design, the settings,
and what it does not cover.

### Signing what the proxy has read

`Sign` signs opaque bytes. Authorization decides *who* may use a key, but not *what*
gets signed. So for keys whose signatures carry meaning — moving money, releasing
software, issuing certificates — a compromised caller with a valid grant can get
anything signed. The fix has the same shape for all of them. The caller describes the
request in fields. The proxy checks the fields against policy, builds the exact bytes
itself, and holds risky requests for people to approve.

M10 builds this for one kind of request, a transfer of value, prompted by the October
2026 Binance incident. By the public accounts, an exchange's signer signed what an
attacker sent it. A **transfer key** cannot be used with `Sign` at all. `SignTransfer`
takes the fields of a transfer — chain, asset, destination, amount, nonce — and the
proxy checks them against [`policy/transfers.toml`](policy/transfers.toml), then builds
the exact bytes it signs:

- **Refused:** destinations off the allowlist, amounts over the per-transfer cap, and
  bursts over the per-minute rate.
- **Held for *m*-of-*n* approval:** amounts over the threshold, and anything past the
  rolling hourly budget. Approvers sign the full transfer with their own keys, which the
  proxy never holds, and their client decodes the bytes itself rather than trusting the
  proxy's summary.
- **Enforced at the token too:** the key is marked transfer-only, non-modifiable and
  non-copyable, and the workers refuse to blind-sign with it whatever the policy says.

The proxy is still only a signer: it holds no balances and talks to no blockchain.
`make transfer-demo` runs it end to end and asserts every refusal.
[`docs/m10-transfer-keys.md`](docs/m10-transfer-keys.md) has the design, the cost (about
2–3% of throughput, plus about as much again for the audit trail), and what it does not
cover. Above all, a compromised proxy host can still sign alone; only MPC or multisig
removes that.

M11 applies the same pattern to software releases, to show it is not about money. A
**release key** signs only through `SignRelease`, which takes an artifact, a version, a
channel, and the SHA-256 of the file, checked against
[`policy/releases.toml`](policy/releases.toml):

- **Refused:** artifacts and channels the key is not configured for, a second file under
  a version already signed or held, and builds past the hourly cap.
- **Held for *m*-of-*n* approval:** every stable release. Each approver's tool hashes
  their own copy of the build and refuses to sign if it differs.
- **Signed for anyone to check:** the channel is part of the signed statement, so a beta
  build cannot pass as stable, and a user can verify a download with nothing but the
  public key.

The marker, the approvals and the rolling windows are the same code as for transfer
keys. `make release-demo` runs it end to end;
[`docs/m11-release-keys.md`](docs/m11-release-keys.md) has the design and what it does
not cover, starting with a poisoned build that the approvers also receive.

### Threat model

**In scope.** A caller reaching the gRPC endpoint who should not use a given key; a
caller with no valid certificate; a caller with a stolen certificate and key, which has
been revoked or is about to expire; a caller consuming more than their share of
capacity; a misbehaving client trying to exhaust the service; a compromised caller with
a valid grant trying to get a transfer or release key to sign anything but what its
policy allows.

**Out of scope.** Anything with code execution on the proxy host — the token is in the
proxy's address space, so that is game over by construction. Physical access. Compromise
of the CA. Side-channel attacks against SoftHSM2. Key material protection generally,
because SoftHSM2 is a software token.

**What the proxy actually buys you**: a single audited chokepoint where every key
operation is authenticated, authorized, rate-limited, and observable, instead of N
services each holding PKCS#11 credentials.

### Running the stack

- **The proxy runs unprivileged**, as `uid 10001`, with `softhsm` as its primary group.
  The init container creates the token as root and hands the directory over; the proxy
  never needs root, and the token lives in its address space.
- **Published ports bind to loopback.** The metrics endpoint is unauthenticated by design
  — so that scraping works while the service sheds load — and the demo Grafana is
  configured for anonymous access so `docker compose up` needs no clicks. Both are safe
  only because they are not reachable from the network. `BIND_ADDR=0.0.0.0` will publish
  them; put authentication in front of Grafana first.
- **PINs and certificates are generated locally** by `make env` and `make certs`, are
  gitignored, and have never been committed. The demo PINs are random per install.
- **The proxy reads only the keys it needs.** Its certificate and key are on a
  memory-only volume that only its user can read, and of `certs/` it sees only the
  approvers' public keys. The local CA's key is in `.local/ca`, outside `certs/`.
- **Private keys are generated non-extractable** on the token (`CKA_SENSITIVE=true`,
  `CKA_EXTRACTABLE=false`), which `token-check` verifies rather than assumes.

---

## Layout

```
proxy/          Rust: gRPC server, worker pool, cache, authz, resilience, telemetry
baseline/       Go: direct-PKCS#11 baseline, deliberately naive
proto/          hsm.v1 service definition
scripts/        benchmark harness, cert issue and revocation, host stamping, result rendering
deploy/         Prometheus config and alerts, provisioned Grafana dashboard, SPIRE config
policy/         authorization, transfer and release policies
results/        benchmark output (reference/ tracked, local/ ignored)
docs/           per-milestone findings, including what did not work
```

## Documentation

| Document | Contents |
|---|---|
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Repository conventions and the traps they prevent |
| [`best_results.md`](best_results.md) | Peak figures with conditions and ranking rules |
| [`docs/reference-runs.md`](docs/reference-runs.md) | ARM vs x86 comparison |
| [`docs/m0-findings.md`](docs/m0-findings.md) … [`m8`](docs/m8-findings.md) | Per-milestone results, including measurement mistakes |
| [`docs/m10-transfer-keys.md`](docs/m10-transfer-keys.md) | Signing what the proxy has read: transfer keys, quorum approvals, and their limits |
| [`docs/m11-release-keys.md`](docs/m11-release-keys.md) | The same pattern for software releases, and what it shares with transfer keys |
| [`docs/m12-cert-lifecycle.md`](docs/m12-cert-lifecycle.md) | Certificates that renew, revoke and reload without a restart; SPIRE in the Compose stack |

The `docs/` findings carry the measurements behind each milestone: token ceilings, the
cost of each cryptographic primitive, how the worker pool scales with core count, and the
conditions every figure was taken under.

## License

MIT
