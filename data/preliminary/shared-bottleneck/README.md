# Second preliminary study: shared bottleneck without forwarding interruption

This folder holds the per-run measurements from the second preliminary study in Section 3 (Table 1) of the paper.

## What was run

We removed the intentional forwarding interruption and placed the 20 Mbit/s bottleneck (with a 50 kB queue) on a link shared by both paths for all delay-change conditions. We kept separate per-path bottlenecks only for the 40 to 20 Mbit/s capacity-reduction check.

We tested the same three CUBIC implementations as in the first study: Linux TCP with TLS (`tcp`), Cloudflare `quiche`, and Meta `mvfst`. Each of 16 randomized blocks contained 39 runs (3 senders across 8 download conditions and 5 web-page conditions), for 624 accepted runs in total.

Workloads:

- `downloads`: two concurrent backlogged flows. The switch occurred at a random time in `[6, 9]` s, and the run continued for 12 s after the scheduled switch.
- `web-pages`: a synthetic multi-wave web page load (HTML followed by two dependency waves of CSS, scripts, and images) over a persistent connection.

Route conditions:

- Shared-bottleneck controls (`switched=no`, `topology=shared-bottleneck`, 20 Mbit/s): `20` (20 ms RTT) and `150` (150 ms RTT).
- Shared-bottleneck transitions (`switched=yes`, `topology=shared-bottleneck`, 20 Mbit/s): `20-20` (20 to 20 ms), `20-150` (20 to 150 ms), and `150-20` (150 to 20 ms).
- Per-path-bottleneck capacity check (`downloads` only, `topology=per-path-bottleneck`, 20 ms RTT): static controls `20mbps` and `40mbps`, and transition `40-20mbps` (40 to 20 Mbit/s).

## File format and units

`runs.csv` has one row per accepted run (624 rows) and contains no cross-run statistics.

| Column | Units | Meaning |
|---|---|---|
| `run_id` | text | Unique identifier within this study |
| `block` | integer | Randomized block index, 1 to 16 |
| `sender` | text | `tcp`, `quiche`, or `mvfst` |
| `workload` | text | `downloads` or `web-pages` |
| `topology` | text | `shared-bottleneck` or `per-path-bottleneck` |
| `route` | text | Path or transition label (`20`, `150`, `20-20`, `20-150`, `150-20`, `20mbps`, `40mbps`, `40-20mbps`) |
| `switched` | yes/no | Whether forwarding rules changed during the run |
| `goodput_0_3s_mbps` | Mbit/s | Mean application goodput over `[0, 3)` s after the switch (`downloads` switched runs) |
| `goodput_0_8s_mbps` | Mbit/s | Steady-state application goodput over `[0, 8)` s after the control pseudo-event (`downloads` static runs) |
| `cohort_max_gap_ms` | ms | Longest delivery gap across both flows after the switch (`downloads`; empty for `40mbps` source-only control) |
| `page_load_ms` | ms | Target page load time from start to final object completion (`web-pages` only) |
| `switch_into_page_ms` | ms | Elapsed time from target page start to route switch (`web-pages` switched runs) |

Application goodput uses decimal Mbit/s (`10^6` bits per second) computed from unique application payload bytes delivered.

### Congestion window summary (`cwnd_summary.json`)

The paper also quotes `mvfst`'s mean congestion window at the route switch during web page loads (92 kB for `20-150` versus 364 kB for the `150` control). The original summary export for this study saved congestion-window measurements only as 16-run condition averages rather than per-run rows, while the raw recordings remain archived separately. `cwnd_summary.json` records those 39 condition means (in bytes for QUIC and segments for TCP) with provenance, so `runs.csv` stays strictly per-run.

## Rejected runs

Of 635 total attempts, 11 were rejected and automatically retried because the host timer watchdog recorded an oversleep above 5.0 ms (`timing_stall`). Every retried run succeeded on the next attempt, leaving 624 valid runs and 0 terminal exclusions.

Retries by sender and workload:

- `tcp`: 8 retries (5 `downloads`, 3 `web-pages`)
- `quiche`: 1 retry (1 `downloads`, 0 `web-pages`)
- `mvfst`: 2 retries (1 `downloads`, 1 `web-pages`)

## What this study cannot show

- Runs ran inside a virtual machine on a laptop without dedicated CPU core fencing, so comparisons rely on same-block pairing against static controls rather than isolated single-run timing.
- Neither client IP addresses nor ports changed during rerouting, so this study does not test TCP reconnection or QUIC connection migration.
- Synthetic web page loads model object dependency waves over the transport, not browser layout or script execution.
- Results describe the three pinned CUBIC implementations and settings tested here, not TCP and QUIC in general.
