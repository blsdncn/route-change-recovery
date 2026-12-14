# Cloudflare quiche workload adapter (HTTP/3)

The Linux worker implements [`docs/adapter_contract.md`](../../docs/adapter_contract.md).
Give each session its own process and worker log. A plan contains all N sessions,
materialized draws, fixture paths/hashes, an attempt clock origin, and deadlines.
There is no new campaign runner here. The legacy pilot and Phase 1 spike are
unchanged; their clients, output and workload behavior are not interchangeable.

## Runner handoff

```text
/quiche/trp-quiche-adapter --plan /run/plan.json --session-id s0 \
    --peer 10.0.0.8:443 --bind-address 10.0.0.1 --server-name trp.test \
    --tls-ca /run/ca.pem --events /run/s0.jsonl
```

Supply a server certificate valid for the DNS SAN (e.g. `trp.test`); the pilot's
IP-only identity is not a drop-in fixture. The worker verifies TLS and hostname,
sets the literal UDP destination separately (no DNS lookups), negotiates `h3`,
and uses QUIC v1 with CUBIC. It neither migrates endpoints nor resumes or
replaces the physical connection. A forwarding-path change with the same tuple
requires no endpoint migration. The client advertises a 100 MiB connection and
local bidi stream receive window and a 30 s idle limit. Keep the server idle
limit compatible with the chosen gaps. Configure the pinned server for HTTP/3,
CUBIC, a static object root and normal bidi stream credit (100 in qualification
fixtures). Use the ordinary limit, not credit one as a serializer. Freeze and
record server flags, especially retry, pacing, GSO, idle and window settings.

The UDP/H3 loop follows the pinned upstream `apps/src/client.rs`: receive UDP,
feed quiche, process HTTP and drain quiche sends. It additionally combines
transport, application and pacing wakeups; `on_timeout()` is only for a due
QUIC deadline. Read/write budgets yield to HTTP and timers without losing
edge-triggered work. The client holds one prepared datagram when pacing or UDP
backpressure prevents immediate send, retries it on writability, and honors
`SendInfo.at` in userspace (not kernel `SO_TXTIME`). H3 dispatch is timestamped
at entry to `send_request` if admitted, not at transmit. No wait/retry is used
for exhausted stream credit: the row records the credit and rejected dispatch,
and the worker exits 2. Credit observed at dispatch is not a throughput metric.

Bulk is one sufficiently large finite response per persistent connection.
Sparse is one in-flight request per connection; matching plan draws match think
times, not realized arrivals. For each request, only nonempty `recv_body` reads
contribute progress; the worker hashes those bytes and validates status, content
encoding, size and digest at H3 `Finished`. A timeout/failure preserves partial
progress and terminal/unissued rows. For valid body goodput, reconcile one
application series per request/flow, never add the corresponding lifecycle
snapshots or encrypted QUIC payload. Use the contract's active `session`
snapshot as per-session readiness, not process start or log arrival times.
Clock-space verification and population/transition gating belong in the runner.

## Native build and conformance

From the repository root, using the existing P1 scratch toolchain and target:

```bash
R="$HOME/trp-p1-work-spike"
export RUSTUP_HOME="$R/rustup" CARGO_HOME="$R/cargo" CARGO_TARGET_DIR="$R/target"
export PATH="$R/cmake/cmake/data/bin:$R/cargo/bin:$PATH"
export LIBCLANG_PATH=/usr/lib/x86_64-linux-gnu
export BINDGEN_EXTRA_CLANG_ARGS="-isystem $(gcc -print-file-name=include)"
cargo build --release --locked --offline -j 2 --manifest-path clients/quiche-adapter/Cargo.toml
cargo test --release --locked --offline -j 2 --manifest-path clients/quiche-adapter/Cargo.toml
python3 -m tests.loopback_quiche --client "$R/target/release/trp-quiche-adapter" \
    --server "$R/target/release/quiche-server" --scratch "$R"
```

Use the Phase 1 `quiche-server` build at quiche `0.29.3`, commit
`55886df3be579579207104c8e645825b6347a209`. To reproduce on a clean Linux host,
use Rust 1.91.1, CMake, clang/libclang, GCC, and OpenSSL (fixture generation).
Check out that commit, place `quiche-upstream.Cargo.lock` at the checkout root
as `Cargo.lock`, and build `cargo build --release --locked -p quiche_apps --bin
quiche-server` there. Remove `--offline` on a cold Cargo cache. The GCC include
fallback above is for the P1 environment, not needed with full clang headers.

The harness uses only loopback userspace UDP. It retains generated certs and
objects, plans, logs, stderr and server logs under a new directory inside
`--scratch`, never in Git. `--sparse-only` isolates the highest-risk checks.
Successful tests cover distinct overlapping sessions, ALPN/content/clock
conformance, reproducible draws, readiness/reuse, 256 sequential zero-think
dispatches with credit 100 (min 51 in the primary check), rejection at credit 1,
and bulk progress reconciliation. A loopback UDP relay meters then drops server
datagrams to verify partial timeout/censor evidence and incremental progress;
it is a test fixture, not a model of a forwarding transition. Other negative
cases reject wrong TLS/status/digest, refuse an existing log, and record setup
expiry and disconnect without replacement.

## Image plan (not built here)

When Docker is available and authorized, use the **repository root** as context:

```bash
docker build -t pilot-quiche-adapter:local -f docker/Dockerfile.quiche-adapter .
```

The new Dockerfile pins public Linux/amd64 Rust and Debian base manifests by
digest. It builds the stock server and this worker from the same pinned quiche
revision and retains both dependency locks. The output includes
`/quiche/quiche-server` and `/quiche/trp-quiche-adapter`; `Dockerfile.quiche`
remains the legacy pilot image. Builder OS packages are drawn from the Debian
repositories (not snapshot-pinned); record resolved build/image provenance and
freeze the built runtime image digest for collection. Validate the build and
executables on a qualified host before using it.

## What remains to qualify

Positive stream credit beyond initial 100 is demonstrated on loopback, not
guaranteed on delayed/lossy paths. The client will reject rather than silently
insert a credit RTT, but qualify the frozen server/think settings on both paths
and at transitions. Loopback disables **server** kernel pacing/GSO for portability.
It does not qualify userspace pacing/UDP backpressure under load, progress
bucket fidelity and instrumentation overhead, stock server file buffering/RSS
at campaign object sizes, container clock mapping, population headroom, or
cross-stack equivalence. The MECH-FU-1 image enables bounded per-connection
recovery qlog for both the worker and the patched stock server when `QLOGDIR`
is set by the addendum driver. See the [pre-registration](../../docs/results/mech_followup_prereg.md).
Gate B's pinned image and commands do not enable this evidence.
