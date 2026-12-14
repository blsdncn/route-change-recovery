# From raw recordings to measurements

Everything in `data/` was made from packet captures and logs that we recorded during the downloads. This guide rebuilds it from them. `make reproduce` does not need any of this.

## What you need

```bash
sudo apt install python3-venv make tshark zstd
```

Pick one study. You do not need them all. The smallest one that shows an address change is `picoquic-c4`.

| Study | Download | Unpacked |
|---|---:|---:|
| `migration` | 17.8 GB | 21.1 GB |
| `quicgo-reset` | 3.2 GB | 3.6 GB |
| `neqo-probing` | 1.9 GB | 2.2 GB |
| `picoquic-controllers` | 1.4 GB | 1.6 GB |
| `picoquic-builds` | 1.5 GB | 1.7 GB |
| `additional-conditions` | 2.1 GB | 2.4 GB |
| `picoquic-c4` | 1.4 GB | 1.5 GB |
| `equal-delay` | 5.1 GB | 6.0 GB |
| `equal-delay-cubic` | 2.0 GB | 2.2 GB |

You need room for both while it unpacks. The archive is deleted afterwards.

## Rebuild one study

```bash
make download STUDY=picoquic-c4
make extract STUDY=picoquic-c4
```

- `make download` fetches the archive, checks its SHA-256 and unpacks it into `runs/downloads/`. If it is interrupted, run it again and it continues.
- The archives are in [a Google Drive folder](https://drive.google.com/drive/folders/19v9odmo0pUTPgnPlC1Vn2E76pTViGCcq), which limits how often a large file can be downloaded in one day. If that happens, the command says what to do.
- `make extract` writes `runs/extracted/picoquic-c4/` and compares the result with `data/`. It never changes `data/`.

The last lines should say that every file matches:

```text
downloads  30 of 30 match the published data
attempts   30 of 30 match the published data
windows    30 of 30 match the published data
events     30 of 30 match the published data
```

Extraction has two steps. The first reads the captures and logs and is slow, at about 30 seconds for a download that changes address. It works on several downloads at once: `picoquic-c4` took a minute and a half on a server with 4 CPUs. Its results stay in `decoded/`, so a second run takes only a moment.

To use another disk, add `RUNS=/path/to/disk` to both commands. To read recordings from a folder of your own, use `make extract INPUT=/path/to/folder`.

## What is in an archive

```text
<original study name>/results/study/<original run name>/attempts/<attempt id>/
  summary.json           the decision about this attempt
  pilot_request.json     everything the testbed was asked to do
  control.json           what the testbed did, and when
  tc_samples.jsonl       queue counters, sampled during the download
  events/                the TCP client's record of the download
  forwarding/            the forwarding rules in the switches
  instruments/           packet captures, QUIC logs, TLS session keys and timing records
```

The folder names are the ones we used while collecting the data. The `recording` column of each `attempts.csv` gives the folder of every attempt, including the rejected ones. `analysis/measurements/originals.py` translates the old names.

| Old name | Public name |
|---|---|
| `s20`, `s36`, `s150` | `20`, `36`, `150` |
| `n0` | `20-20` |
| `du16`, `ud16` | `20-36`, `36-20` |
| `du130`, `ud130` | `20-150`, `150-20` |
| `eq150` | `150-150` |
| `none`, `port`, `addr_port` | `none`, `port`, `ip-port` |

**The session keys are published on purpose.** They decrypt only our own test downloads of a generated file, and the events could not be measured without them. The servers' private keys are not included.

## From a capture to a number in the paper

| Measurement | Read from |
|---|---|
| Finish time | The TCP client's log, or the moment the QUIC client process exits |
| Congestion window and RTT | The QUIC server's log, or the kernel's values for TCP |
| When the route switched | Packets captured at the two switches |
| Address change, path validation, data sent to the old address | Packets captured at the server, decrypted with the session keys |
| Losses and window cuts | The server's log, joined to the capture by packet number |
| Refused probes in neqo | The server's text log |
