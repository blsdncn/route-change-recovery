"""Rebuild the loss response of Section 8 with picoquic's CUBIC code and our logged windows.

port_losses.csv has one row per download that changed port between two 150 ms paths:
- previous_before_bytes: the window just before the previous loss
- before_bytes, after_bytes: the window around the loss at the old port, from the server log
- large_packets_acked: 1,440-byte packets acknowledged between the first packet from the new
  port and the loss response
In updated round 5 the last sample before the previous loss is approximate. The result does not
depend on the small difference.
"""

import csv
from pathlib import Path
import shutil
import subprocess

from analysis.comparisons.statistics import median, rounded

HERE = Path(__file__).resolve().parent
REPOSITORY = "https://github.com/private-octopus/picoquic.git"
# The updated revision is the one we built. The original is the closest match we could find to
# the published image.
REVISIONS = {
    "original": "c2daecaeee77fd910e3dfdbccef6c9c8d250a257",
    "updated": "3fc2837696fbd7f618fe7b835aee961dd28290c9",
}
LARGE, SMALL = 1440, 1252  # picoquic's two datagram sizes in these downloads, in bytes


class CannotRun(Exception):
    """A missing tool or network connection, with what to do about it."""


def read_losses():
    with open(HERE / "port_losses.csv", newline="", encoding="utf-8") as f:
        rows = [{k: v if k == "build" else int(v) for k, v in row.items()} for row in csv.DictReader(f)]
    expected = [(build, number) for build in REVISIONS for number in range(1, 6)]
    if [(row["build"], row["round"]) for row in rows] != expected:
        raise ValueError("port_losses.csv must have rounds 1 to 5 for both builds")
    return rows


def _run(command, problem, **kwargs):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, **kwargs)
    if result.returncode:
        raise CannotRun("%s\n%s" % (problem, result.stderr.strip()))
    return result.stdout


def build(work):
    """Fetch both picoquic revisions and compile the replay against each."""
    compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not compiler:
        raise CannotRun("No C compiler found. On Ubuntu, run: sudo apt install gcc libc6-dev")
    if not shutil.which("git"):
        raise CannotRun("git is needed to fetch the picoquic source.")
    programs = {}
    for name, revision in REVISIONS.items():
        source = work / ("picoquic-" + revision[:12])
        if not (source / "picoquic" / "cubic.c").exists():
            print("Fetching picoquic %s (%s build)" % (revision[:12], name))
            shutil.rmtree(source, ignore_errors=True)
            source.mkdir(parents=True)
            git = ["git", "-C", source]
            _run(git + ["init", "--quiet"], "Could not create %s" % source)
            _run(git + ["fetch", "--quiet", "--depth", "1", REPOSITORY, revision],
                 "Could not fetch picoquic from GitHub. Check the network connection and try again.")
            _run(git + ["checkout", "--quiet", revision, "--", "picoquic", "LICENSE"], "Could not unpack picoquic")
        programs[name] = work / ("replay-" + name)
        code = source / "picoquic"
        _run([compiler, "-O2", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-I", code,
              HERE / "replay.c", code / "cc_common.c", code / "quicctx.c", "-lm", "-o", programs[name]],
             "Could not compile picoquic %s. We tested this check with GCC on Linux." % revision[:12])
    return programs


def replay(programs, losses, constant=None):
    """Window after each loss. `constant` fixes the packet size in bytes instead of rebuilding it.

    The original build had adopted the small packet size before the loss response. The updated
    build had not if large packets were acknowledged first.
    """
    cases = []
    for row in losses:
        size = constant or (LARGE if row["build"] == "updated" and row["large_packets_acked"] else SMALL)
        previous_packets = row["previous_before_bytes"] / (constant or LARGE)
        cases.append((row, size, previous_packets))
    text = "".join("%s-%d %d %d %.17g %d\n" % (
        row["build"], row["round"], row["before_bytes"], size, packets, bool(constant)) for row, size, packets in cases)
    outputs = {name: _run([program], "The replay stopped", input=text) for name, program in programs.items()}
    if len(set(outputs.values())) != 1:
        raise ValueError("The two picoquic revisions disagree on the same input")
    lines = [line.split(",") for line in outputs["updated"].splitlines()]
    if len(lines) != len(cases) or any(reductions != "1" for _, reductions, _ in lines):
        raise ValueError("Expected exactly one window reduction per download")
    return [{"build": row["build"], "round": row["round"], "packet_size": size, "logged": row["after_bytes"],
             "window": int(line[2]), "deeper": row["before_bytes"] / size < packets}
            for (row, size, packets), line in zip(cases, lines)]


def gap(results):
    """Difference between the two builds' median windows, in bytes."""
    original, updated = (median([r["window"] for r in results if r["build"] == name]) for name in REVISIONS)
    return original - updated


def compare(programs):
    """Return the lines of the report and whether every number matches the paper."""
    losses = read_losses()
    recorded = replay(programs, losses)
    constant = {size: replay(programs, losses, size) for size in (LARGE, SMALL)}
    lines = ["| Build | Round | Packet size | Logged window | Rebuilt window | With constant packet size |",
             "|---|---:|---:|---:|---:|---:|"]
    for row, same in zip(recorded, constant[LARGE]):
        lines.append("| %s | %d | %d | %d | %d | %d |" % (
            row["build"], row["round"], row["packet_size"], row["logged"], row["window"], same["window"]))
    exact = sum(row["window"] == row["logged"] for row in recorded)
    deeper = sum(row["deeper"] and row["packet_size"] == LARGE for row in recorded if row["build"] == "updated")
    kilobytes = lambda value: "%s kB" % rounded(value / 1000, "1")
    checks = [("Logged windows rebuilt exactly", "10 of 10", "%d of %d" % (exact, len(recorded))),
              ("Updated build rounds with the larger packet size and the deeper cut", "4 of 5", "%d of 5" % deeper),
              ("Gap between the builds' median windows, as recorded", "95 kB", kilobytes(gap(recorded)))]
    checks += [("The same gap with every packet at %s bytes" % format(size, ","), "3 kB", kilobytes(gap(results)))
               for size, results in constant.items()]
    lines += ["", "| Claim in Section 8 | Paper | Rebuilt | Match |", "|---|---|---|---|"]
    lines += ["| %s | %s | %s | %s |" % (claim, paper, value, "yes" if paper == value else "NO") for claim, paper, value in checks]
    return lines, all(paper == value for _, paper, value in checks)
