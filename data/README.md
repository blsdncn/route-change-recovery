# Measurements

Everything here comes from single downloads. We store no medians, differences or rankings, because `make reproduce` calculates them from these files.

```text
migration/               the main study
followups/<study>/       the eight follow-up studies
  downloads.csv            one row for each download we kept
  attempts.csv             every attempt, with the reason for each rejection
  windows/<run_id>.csv     the sender's congestion window over time
  events/<run_id>.json     losses, resets, path validation and other events
preliminary/             the two early studies, with their own README files
manifest.json            size and SHA-256 of every file, and where each study came from
recordings.json          where to download each study's raw recordings
```

[docs/methodology.md](../docs/methodology.md) explains the studies, senders, routes and address changes. Keep studies apart when you compare downloads: round 2 of one study has nothing to do with round 2 of another.

## Names

A download is named `r<round>-<sender>-<route>-<change>`. For example, `r3-quic-go-20-150-port` is round 3, quic-go, a switch from 20 to 150 ms, with a new client port.

## Two clocks

- **Seconds since the start of the run** in `downloads.csv`. The download is requested at 0.5 s.
- **Milliseconds since the scheduled switch** in `windows/` and `events/`. Negative times are before the switch. Downloads on one path have a scheduled time too, so that they can be lined up with the others, but nothing switches.

## downloads.csv

| Column | Meaning |
|---|---|
| `run_id` | Name of the download |
| `order` | Position in the order we ran the study |
| `round` | 1 to 5 |
| `sender` | A sender from `experiments/senders.yaml` |
| `controller` | The server's congestion controller: `cubic`, `newreno`, `c4` or `bbr` |
| `build` | The server's container image. Images we built appear as the ID they had on our machine |
| `route` | Round-trip time in ms, or the times before and after the switch, such as `20-150` |
| `change` | What changed for the client at the switch: `none`, `port` or `ip-port` |
| `in_paper` | `no` for ngtcp2, which the paper leaves out. `yes` for everything else |
| `switch_s` | Scheduled switch, in seconds |
| `finish_s` | End of the download, in seconds. QUIC values are accurate to 10 ms, even though they show more digits |
| `attempt_id` | The attempt we kept |

## attempts.csv

| Column | Meaning |
|---|---|
| `run_id` | Name of the download |
| `attempt` | 1 for the first try |
| `accepted` | `yes` or `no` |
| `failure`, `reason` | Why we rejected it. `timing_stall` means the virtual machine paused for longer than our limit |
| `attempt_id` | Identifier in the recordings |
| `recording` | Folder inside the study's raw recordings, with the names we used while collecting the data |

## windows/

| Column | Meaning |
|---|---|
| `ms_since_switch` | Time since the scheduled switch |
| `cwnd_bytes` | Congestion window of the server |
| `srtt_ms` | The server's smoothed round-trip time, or empty if its log does not have one |

Each file starts one second before the switch. It keeps the last sample in every 10 ms, and leaves out samples where nothing changed. A value holds until the next row. The ngtcp2 downloads have no window files, because that server's log does not say when it started, so its values cannot be placed in time.

## events/

Each file lists what happened in one download, in order. Every event has `ms_since_switch`, the `source` it was read from, and, where we know it, `uncertainty_ms`.

| Event | What it marks |
|---|---|
| `switch_earliest`, `switch_latest` | The route switched between these two times |
| `last_packet_from_old_address`, `first_packet_from_new_address` | Client packets that reached the server |
| `last_data_to_old_address`, `first_data_to_new_address` | File data that the server sent |
| `path_challenge_sent` | QUIC: the server starts to check the new address |
| `path_confirmed` | QUIC: the client's answer arrives. TCP: the new connection opens |
| `window_reset` | quic-go and picoquic: the sender went back to its starting window |
| `window_cut` | The window fell by 5% or more, with its size before and after |
| `packets_lost` | The sender declared packets lost, until `until_ms` |
| `packet_size_changed` | The sender changed the size of its full packets |
| `oversized_probe_dropped` | neqo: the kernel refused a batch with a probe that was too large |
| `client_detects_break`, `client_resumes` | TCP: the client notices the broken connection, then reads the first resumed byte |
| `tls_ready`, `resume_request_received` | TCP: the new connection is encrypted, then the request for the rest of the file arrives |
| `client_speed_recovered` | The client first receives at 90% of the speed of the same sender without a switch |
| `server_speed_recovered` | The client first acknowledges data at 90% of this download's own speed before the switch |
| `finish` | The client has the whole file |

`sent_to` says where lost packets had gone: `old_address`, `new_address`, or `never_left_the_server`. Events that apply to a download but could not be measured are listed under `not_measured`, with the reason.
