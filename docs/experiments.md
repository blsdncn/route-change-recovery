# Collect new measurements

This guide takes a fresh virtual machine to a new set of measurements, compared with ours. `make reproduce` needs none of it.

**Use a virtual machine you can throw away.** The experiments run as root, start privileged containers, and create network links, queues and Open vSwitch bridges. They clean up after every download, but do not run them on a machine you care about.

## 1. Create a virtual machine

Use any tool you like, such as GNOME Boxes, virt-manager or VirtualBox, with Ubuntu's server or desktop image. The machine needs:

| | Minimum | What we tested |
|---|---|---|
| System | x86-64 Ubuntu 26.04 LTS | The same |
| CPUs | 2 | 4 |
| Memory | 4 GB | 8 GB |
| Free disk | 15 GiB for setup, plus the runs | 32 GB disk |
| Network | Internet access during setup | The same |

On a laptop, plug it in and turn power saving off. The testbed needs steady timing, and a slow machine means more warnings and retries.

ARM machines, including recent Macs, cannot run the experiments, because the QUIC images exist only for x86-64.

## 2. Set it up

Inside the virtual machine:

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/blsdncn/route-change-recovery.git
cd route-change-recovery
./setup.sh
```

If you already cloned the repository in this virtual machine, go to its folder and start with `./setup.sh`.

Setup takes about 10 minutes. It installs Docker, TShark and a few tools. It downloads five images by digest, builds three more from pinned sources, and checks all eight. `./setup.sh --help` lists every change it makes to the system. It is safe to run again, and it continues where it stopped if a download fails.

Log out and back in, because setup adds you to the `docker` group. Then check the machine:

```bash
cd route-change-recovery
make doctor
```

## 3. Run the demonstration

```bash
make demo
```

The demo runs three quic-go downloads in this order. Allow about five minutes, including analysis, plus retries. On a VM with four CPUs and 8 GB of memory, one run with a retry took 5 minutes 35 seconds.

| Download | What happens |
|---|---|
| `r1-quic-go-20-150-port` | Moves from 20 to 150 ms and changes the client's port as seen by the server |
| `r1-quic-go-20-150-none` | Moves from 20 to 150 ms and keeps the same port |
| `r1-quic-go-150-none` | Stays on the 150 ms path |

In the paper, the download that moved and kept the same port took about 7 seconds longer than the other two. Look for a similar gap. This is a demonstration with one download per condition, not a study.

The switch is scheduled for 7.693 seconds after the start. It takes time to install the new rules. For the download with a new port, `switch_earliest` and `switch_latest` in `measurements/events/` bound the change at the client's switch, in milliseconds relative to the scheduled time.

Everything goes into a new folder:

```text
runs/demo-<time>/
  report.md          what ran, what was rejected, and any warnings
  config.yaml        the study, policy, senders and routes
  plan.json          every planned download, in order
  environment.json   commit, kernel, CPU, Docker version and image IDs
  warnings.json      downloads kept with a warning
  raw/               packet captures and logs of every attempt
  decoded/           intermediate files
  measurements/      the same files as data/
  figures/           plots, and comparison.md with our results beside yours
```

Start with `figures/comparison.md`, then `figures/finish-times.png`. `report.md` explains any warning. If your machine has no desktop, copy the figures to your own computer, for example with `scp -r <user>@<machine>:route-change-recovery/runs/demo-<time>/figures .`

## 4. Run a study

```bash
make run STUDY=quicgo-reset ROUNDS=1
```

| Option | Meaning | Default |
|---|---|---|
| `STUDY` | One of the studies below | Required |
| `SENDER` | Only these senders, separated by commas | All, without ngtcp2 |
| `ROUNDS` | Only the first rounds | All five |
| `POLICY` | What to do about timing stalls: `default` or `paper` | `default` |
| `RUNS` | Where to write, for example on another disk | `runs` |

| Study | Downloads in 1 round | In 5 rounds | Time for 5 rounds | Disk needed |
|---|---:|---:|---:|---:|
| `migration` | 72 | 360 | 8.1 hours | 47 GB |
| `quicgo-reset` | 8 | 40 | 55 minutes | 10 GB |
| `neqo-probing` | 8 | 40 | 55 minutes | 10 GB |
| `picoquic-controllers` | 6 | 30 | 41 minutes | 8 GB |
| `picoquic-builds` | 6 | 30 | 41 minutes | 9 GB |
| `additional-conditions` | 9 | 45 | 1 hour | 11 GB |
| `picoquic-c4` | 6 | 30 | 41 minutes | 8 GB |
| `equal-delay` | 25 | 125 | 2.8 hours | 20 GB |
| `equal-delay-cubic` | 8 | 40 | 55 minutes | 10 GB |

The disk column estimates what you need to start. It includes 3.8 GB for temporary files and free space. Allow extra space for analysis and retries. We keep each attempt and check the space again before the next one. Times include analysis and leave out retries.

To see a plan without running it, and without root:

```bash
.venv/bin/python -m experiments.runner --study quicgo-reset --plan
```

Downloads run in the order of the published study, at the same switch times.

## 5. Compare with our results

`make run` does this at the end. To do it again:

```bash
make analyze RUN=runs/<folder>
```

It prints your medians and differences beside ours and plots both. Another machine gives other times, so compare the direction and the rough size. The paper uses five rounds, and the output says so when you have fewer.

New runs never change `data/`.

## Two policies for timing stalls

A virtual machine can pause for a few milliseconds when its host is busy. A watchdog measures that during each download.

| | `default` | `paper` |
|---|---|---|
| A pause of more than 5 ms | Keeps the download and adds a warning | Rejects it and tries again, up to 5 times |
| Packets in the server's capture out of order by more than 1 ms | The same, up to 10 ms. The analysis sorts them and reports a larger uncertainty | Rejects it and tries again, up to 2 times |
| Other failures, such as a broken capture | Rejects it and tries again, up to 2 times | The same |

Both policies allow a pause of up to 20 ms in the first 100 ms after a capture is scheduled to start. That window must end more than 500 ms before the switch. The paper policy allows up to five retries in total, including at most two for other failures.

A download is always rejected if its route or address change went wrong, its file is corrupt, or a capture is broken. If the network cannot be cleaned up afterwards, the whole run stops.

`POLICY=paper` applies the paper's rules. It does not reproduce our hardware. We ran the virtual machine on reserved CPU cores, and [environment/study-host](../environment/study-host) records how. `report.md` says how many of your downloads the paper's rules would have excluded.

## Add your own experiment

A study is one file in `experiments/studies/`. To combine existing senders and routes, add a file such as `my-study.yaml`:

```yaml
rounds: 3
runs:
  - {route: 150, change: none, sender: [quic-go, picoquic-cubic]}
  - {route: 20-150, change: [none, port], sender: [quic-go, picoquic-cubic]}
```

Lists stand for every combination, so this is 6 downloads in each round. Their order is shuffled within the round, with a fixed seed. Run it with `make run STUDY=my-study`.

- **Routes** are in `experiments/routes.yaml`. A new one can combine 20, 36 and 150 ms paths.
- **Senders** are in `experiments/senders.yaml`. Each names an image and the command that starts it. A new image also needs an entry in `environment/images.lock.json`.
- **Changes** are `none`, `port` and `ip-port`.

## How a download runs

```text
make run
└── experiments/runner/        on the machine, as root
    ├── planning.py            study + senders + routes = list of downloads
    ├── execution.py           one download at a time, with retries
    │   └── testbed/host.py    starts the testbed container, and cleans up after it
    │       └── testbed/       network, route switch and captures, inside Containernet
    ├── validation.py          keep, warn, retry or reject
    └── storage.py             the run folder and the report
then analysis/measurements/    recordings to measurements
and  analysis/analyze.py       your run beside ours
```

`make test-live` runs one round of the demonstration as a test of the whole chain.
