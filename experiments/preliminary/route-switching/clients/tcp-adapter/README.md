# TCP+TLS workload adapter (HTTP/2)

One Linux worker process per session, implementing
[`docs/adapter_contract.md`](../../docs/adapter_contract.md). This adapter does
not replace the historical pilot's `curl` and `tcp_sparse_client.py`, or launch
an experiment. The campaign runner starts N workers concurrently with a common
immutable plan and independent JSONL sinks.

## Runner handoff

```bash
trp-tcp-adapter --plan /run/trp/plan.json --session-id s0 \
    --peer 10.0.0.8:443 --bind-address 10.0.0.1 --server-name trp.test \
    --tls-ca /run/trp/ca.pem --events /run/trp/s0.jsonl
```

Use a certificate with the DNS SAN `trp.test`, not the pilot's IP-only cert.
The literal destination and optional bind are separate from the verified DNS
name (also used in SNI and `:authority`, with the port as applicable). Only the
provided CA is trusted. The worker opens a fresh TLS context and exactly one
socket, requires negotiated `h2`, and uses neither early data, session resumption,
redirects, proxies, server push, nor retries. Its connection ID is allocated
once for that socket attempt and attested at establishment by the TCP 4-tuple.
A GOAWAY, EOF, or TLS error with work remaining stops the session, even between
requests; unissued requests are not fabricated dispatches. If a replacement
were requested in code, the single-attempt guard would report
`forbidden_reconnect` and refuse to open it. A SETTINGS concurrency limit
preventing admission yields a terminal-only error and exit 2 rather than a
credit wait. HTTP/2 stream IDs are diagnostic only; no H3 credit is reported.

The worker stamps successful HTTP/2 admission at entry to `send_headers`, not
TLS write completion or TCP transmission. Delivery means a nonempty
`DataReceived.data` as the worker consumes the decoded HTTP/2 event, excluding
frame padding, TCP/TLS overhead, and retransmissions. It does not decompress
bodies. It checks exact status, identity coding, length and SHA-256 at
`StreamEnded`; reset or cancellation preserves the hash of bytes observed so
far. Once a request deadline/hard stop wins, the worker closes the socket
without draining it. Sparse request 0 publishes readiness after validation and
includes `extensions.next_eligible_start_offset_ns`. Bulk publishes readiness
at the first body bytes with acceptable status and coding. Use the readiness
milestone and progress rows, not log receipt times or connection setup, for
cohort gating. Do not sum lifecycle snapshots into goodput.

The client uses `TCP_NODELAY` and advertises 8 MiB application receive windows
per stream and connection. These settings avoid a small H2 receive window
capping throughput on paths with a larger bandwidth-delay product; they do not
set TCP socket buffers or guarantee receiver headroom. Where available, the
establishment row records `client_tcp_cc` from `TCP_CONGESTION`; it is **not**
evidence of the data sender's congestion control. Verify CUBIC on the nginx
sender's established socket (e.g. `ss -tin` inside the endpoint) and retain
kernel, TCP buffers and other transport settings in runner provenance.

## User-space conformance

From the repository root on Linux, install dependencies into a private venv
outside the repository. The worker uses Python 3.7+ with OpenSSL/ALPN and
hyper-h2; Ubuntu Noble provides the endpoint runtime. The tests additionally
use the `openssl` CLI to generate local test certs.

```bash
R="$HOME/trp-p1-work-spike"
python3 -m venv "$R/tcp-h2-venv"
"$R/tcp-h2-venv/bin/python" -m pip install 'h2==4.1.0' 'hpack==4.0.0' 'hyperframe==6.0.1'
PYTHONDONTWRITEBYTECODE=1 "$R/tcp-h2-venv/bin/python" -m tests.loopback_tcp --scratch "$R"
```

The harness uses a controllable H2/TLS fixture server, not nginx, on
`127.0.0.1` only. It runs the shared v1 checker and retains generated object
files, certs, plans, event streams, stderr and independent server observations
under a new directory in `--scratch`. It checks overlapping populations,
reproducible draws, stable sockets, admission timing, incremental progress and
byte reconciliation; negative cases exercise verification, body errors,
partial responses, reset, peer loss during activity and think time, failed
admission, censoring, and incomplete logs. `--sparse-only` skips bulk and the
extended failure suite. The paced fixture's delivery gaps are illustrative;
no application-goodput bin width or campaign load is qualified by this test.

## Image and nginx plan (not built here)

When Docker is available and authorized, build with the repository root as
context. This is separate from `Dockerfile.tcp-tls` to preserve the old pilot.

```bash
docker build -t pilot-tcp-tls-adapter:local -f docker/Dockerfile.tcp-tls-adapter .
```

The image pins the Linux/amd64 Ubuntu Noble manifest by digest, and includes
`/usr/local/bin/trp-tcp-adapter`, nginx, and `/etc/trp/tcp-nginx.conf`.
Distro packages are not snapshot-pinned; record resolved packages and freeze
the built runtime image digest before collection. The runner supplies the same
immutable static root as H3, with the same origin-form paths, bytes and SHA-256
and no stack-specific content generation. For the loopback reference these
are `small.bin` (1 KiB), `tiny.bin` (14 bytes), and `bulk.bin` (16 MiB). Runtime
object sizes, counts and thinks still need qualification. Do not bake fixtures,
certificates, or keys into the image.

Supply `/run/trp/{cert.pem,key.pem,www/}` in the server endpoint; nginx
workers run as container `root` (matching the QUIC servers) so `/run/trp` can
keep `0750 root:root` permissions without widening the host run directory. The supplied nginx config binds the
experiment server address `10.0.0.8:443`, enables TLS/H2, disables gzip,
TLS resumption and early data, and sets idle/request limits above loopback
needs. Adjust the bind, paths and limits in a per-run copy if needed. On an
authorized endpoint verify with `nginx -t -c /etc/trp/tcp-nginx.conf`, then
run `nginx -c /etc/trp/tcp-nginx.conf` in the foreground. Check server limits
against frozen think gaps and request counts and measure file I/O, worker
supply, CPU and socket headroom for the cohort. Association with H3 fixture
bytes does not establish HTTP/transport overhead or pacing equivalence.

Still open: image build and nginx endpoint conformance, shaped-path and
transition rehearsals, cross-container clock mapping/uncertainty, progress
cadence and logging overhead at analysis-bin resolution, and replay through
runner readiness, control pseudo-event and sparse-exposure logic.
