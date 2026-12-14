# How TCP and QUIC Recover After a Route Change

This is the artifact for [our paper](paper/route-change-recovery.pdf) of the same name, by Blaise Duncan and Vishv Joshi. It has our measurements, the code that turns them into the paper's figures and tables, and the testbed that collected them.

We downloaded a 40 MB file while the network moved it to another path, with and without a change of the client's address. We compared Linux TCP with three QUIC implementations: quic-go, neqo and picoquic.

## Start here

**To check the paper, you only need this step.** It runs on an ordinary computer, without a virtual machine. Running the experiments again is optional, and comes [later](#three-ways-to-use-this-repository).

Rebuild all eight figures and Tables 3 to 5. Check 212 values against the paper, including the counts in Table 1. This needs Python 3.10 or newer and takes about a minute, most of it installing matplotlib.

```bash
sudo apt update && sudo apt install -y git make python3-venv   # Ubuntu or Debian
git clone https://github.com/blsdncn/route-change-recovery.git
cd route-change-recovery
make reproduce
```

The last lines should be:

```text
Figure 2              31 of  31 match
Table 1                8 of   8 match
Numbers in the text  135 of 135 match
Table 3               16 of  16 match
Table 4                9 of   9 match
Table 5               13 of  13 match

Details, and what is not checked: build/report.md
212 of 212 values match the paper
```

The figures are in `build/figures/`, the tables in `build/tables/`, and `build/report.md` lists every value beside the one in the paper.

## Three ways to use this repository

| What you want | Commands | What you need |
|---|---|---|
| **Reproduce** the paper from our measurements | `make reproduce` | Python |
| **Reconstruct** the measurements from our packet captures and logs | `make download`, `make extract` | TShark and disk space. See [raw-data.md](docs/raw-data.md) |
| **Repeat** the experiments | `./setup.sh`, `make demo`, `make run` | An x86-64 Ubuntu 26.04 virtual machine. See [experiments.md](docs/experiments.md) |

All three use the same analysis code and the same file formats. `make help` lists every command.

Run the experiments only inside a virtual machine you can throw away. They need root and they change its network.

## From the paper to the code

| Paper | Result | Command | Code | Data |
|---|---|---|---|---|
| Section 3, Table 1 | Two early studies | `make table-1` | `analysis/preliminary/` | `data/preliminary/` |
| Section 4, Figure 1 | Testbed | `make figure-1` | `experiments/testbed/` | |
| Section 5, Figures 2 and 3 | Cost of a route change | `make figure-2 figure-3` | `analysis/figures/main_study.py` | `data/migration/` |
| Section 6, Figure 4 | A new port helps quic-go | `make figure-4` | `analysis/figures/windows.py` | `data/migration/`, `quicgo-reset/` |
| Section 7, Figures 5 and 6 | Path MTU discovery in neqo | `make figure-5 figure-6` | `analysis/figures/neqo.py`, `windows.py` | `neqo-probing/` |
| Section 8, Figure 7, Table 3 | Controllers and builds of picoquic | `make figure-7 table-3` | `analysis/figures/windows.py`, `analysis/tables/picoquic.py` | `picoquic-*/`, `additional-conditions/` |
| Section 8 | picoquic's CUBIC code, replayed | `make cubic-check` | `analysis/cubic_check/` | Beside the code |
| Section 9, Figure 8, Tables 4 and 5 | When a reset helps | `make figure-8 table-4 table-5` | `analysis/figures/followups.py`, `analysis/tables/` | All studies |

Follow-up studies are in `data/followups/`. [docs/results.md](docs/results.md) explains each result, what you should see and how to try it live.

## Layout

```text
paper/         the paper
data/          our measurements, one folder per study
analysis/      figures, tables and comparisons, and the code that reads raw recordings
experiments/   the studies, the senders and the testbed
environment/   container images, patches and checks
docs/          methods, results, and guides for each task
tests/         offline tests (make test)
build/         what make reproduce writes. Safe to delete
runs/          new experiments and downloaded recordings. Never deleted by make
```

## More

- [docs/methodology.md](docs/methodology.md): the testbed, the conditions, what we excluded and the limits of the study
- [docs/results.md](docs/results.md): every result, with its command and explanation
- [docs/experiments.md](docs/experiments.md): set up a virtual machine and collect new measurements
- [docs/raw-data.md](docs/raw-data.md): download our recordings and rebuild the measurements
- [docs/troubleshooting.md](docs/troubleshooting.md): common problems
- [data/README.md](data/README.md): the columns of every data file

Our code and the measurements in `data/` are under the [MIT license](LICENSE). The raw recordings are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists the software that the experiments download.
