# First preliminary study: route switching with per-path bottlenecks

This folder holds the per-run measurements from the first preliminary study in Section 3 (Table 1) of the paper.

## What was run

We compared three transport implementations: Linux TCP with TLS (`tcp`), Cloudflare `quiche`, and Meta `mvfst`. All three used CUBIC congestion control. Each path in the emulated Open vSwitch network had its own bottleneck rate limiter and queue (120-packet limit).

Each of 20 sequential randomized blocks contained 60 runs: 3 senders, 2 workloads, and 10 route conditions, for 1,200 runs in total.

Workloads:

- `downloads`: two concurrent 12 MB transfers over persistent connections, switched about 3 s after transfer start.
- `small-requests`: 87 steady-state small requests (plus 3 warmup requests) spread across 3 sessions over a 10 s run, switched about 3 s after session readiness.

Route conditions:

- Static controls (`switched=no`): `20` (source path: 20 ms RTT, 20 Mbit/s), `20-alt` (alternate 20 ms, 20 Mbit/s path), `60` (60 ms RTT, 20 Mbit/s), and `10mbps` (20 ms RTT, 10 Mbit/s).
- Switched paths (`switched=yes`): `20-20` (20 to 20 ms at 20 Mbit/s), `20-60` (20 to 60 ms at 20 Mbit/s), and `20-10mbps` (20 to 10 Mbit/s at 20 ms). Each switched path ran twice per block: once without an intentional forwarding pause (`interruption_ms=0`) and once with a 120 ms forwarding interruption (`interruption_ms=120`).

## File format and units

`runs.csv` has one row per run (1,200 rows) and contains no cross-run statistics.

| Column | Units | Meaning |
|---|---|---|
| `run_id` | text | Unique identifier within this study |
| `block` | integer | Randomized block index, 1 to 20 |
| `sender` | text | `tcp`, `quiche`, or `mvfst` |
| `workload` | text | `downloads` or `small-requests` |
| `route` | text | Path or transition label (`20`, `20-alt`, `60`, `10mbps`, `20-20`, `20-60`, `20-10mbps`) |
| `switched` | yes/no | Whether forwarding rules changed during the run |
| `interruption_ms` | ms | Configured forwarding pause at the switch (`0` or `120`) |
| `switch_s` | s | Switch time (or matched control pseudo-event) from run start |
| `makespan_s` | s | Completion time of both 12 MB downloads (`downloads` only) |
| `max_delivery_gap_s` | s | Longest gap between application data deliveries after the switch (`downloads` only) |
| `stall_s` | s | Total zero-goodput stall duration after the switch (`downloads` only) |
| `exposed_requests` | count | Steady requests active at the switch or started within the following 1 s (`small-requests` only) |
| `window_mean_latency_ms` | ms | Mean latency of exposed steady requests (`small-requests` only) |
| `whole_run_mean_latency_ms` | ms | Mean latency of all steady requests in the run (`small-requests` only) |
| `steady_requests` | count | Completed steady requests in the run (`small-requests` only; always 87) |
| `timeouts_or_errors` | count | Failed or timed-out steady requests (`small-requests` only; always 0) |

## Rejected runs

Zero runs were rejected, excluded, or retried. All 1,200 planned runs completed cleanly, with zero request timeouts or errors and at least 9 exposed requests in every `small-requests` run.

## What this study cannot show

- Separate bottleneck queues confounded the `downloads` runs. At the switch, the original path held a standing queue (roughly 50 to 68 ms of queuing delay) while the alternate path was empty. Moving downloads between two nominally equal 20 ms paths therefore moved traffic from a congested queue to an empty one, and moving to the 60 ms path started from an effective RTT of 65 to 83 ms rather than 20 ms. The `small-requests` runs had empty queues and were not affected by this queue-relief artifact.
- Neither client IP addresses nor ports changed during rerouting, so this study does not test TCP reconnection or QUIC connection migration.
- Results describe the three pinned implementations and settings tested here, not TCP and QUIC in general.
