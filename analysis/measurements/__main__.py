"""Rebuild the measurements of one of our studies from its raw recordings.

    python -m analysis.measurements --study quicgo-reset

reads <runs>/downloads/quicgo-reset/, writes <runs>/extracted/quicgo-reset/ and compares the
result with the published files in data/. --input points at a raw folder somewhere else.
"""

import argparse
import csv
from pathlib import Path
import shutil
import sys

from . import build, downloads, originals, windows

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"


def same_files(new, published, pattern):
    """Return (equal, published, names that differ or exist on one side only)."""
    old_names = {p.name for p in published.glob(pattern)}
    new_names = {p.name for p in new.glob(pattern)}
    different = sorted(name for name in old_names | new_names if name not in old_names or name not in new_names or
                       (new / name).read_bytes() != (published / name).read_bytes())
    return len(old_names - set(different)), len(old_names), different


def same_rows(new, published):
    """Compare two CSV files row by row, by their first two columns."""
    def rows(path):
        with open(path, newline="") as f:
            return {tuple(row[:2]): row for row in csv.reader(f)}
    ours, theirs = rows(new), rows(published)
    different = sorted("/".join(k) for k in ours.keys() | theirs.keys() if ours.get(k) != theirs.get(k))
    return len([k for k in theirs if ours.get(k) == theirs[k]]) - 1, len(theirs) - 1, different


def compare(output, published, log=print):
    """Print how much of a rebuilt study equals the published files. Returns True if all of it does."""
    if not (published / "downloads.csv").is_file():
        log("Nothing published to compare with in %s" % published)
        return True
    results = [("downloads", *same_rows(output / "downloads.csv", published / "downloads.csv")),
               ("attempts", *same_rows(output / "attempts.csv", published / "attempts.csv")),
               ("windows", *same_files(output / "windows", published / "windows", "*.csv")),
               ("events", *same_files(output / "events", published / "events", "*.json"))]
    for name, equal, total, different in results:
        log("%-10s %d of %d match the published data%s" % (
            name, equal, total, "" if not different else ". Different: " + ", ".join(different[:5]) +
            (" and %d more" % (len(different) - 5) if len(different) > 5 else "")))
    return not any(different for *_, different in results)


def is_run_folder(path):
    """True when `path` is a new run folder produced by experiments.runner."""
    return (path / "plan.json").is_file() and (path / "raw").is_dir()


def _inside(child, parent):
    child, parent = child.resolve(), parent.resolve()
    return child == parent or parent in child.parents


def main(argv=None):
    names = [path.rsplit("/", 1)[-1] for path, _ in originals.STUDIES.values()]
    parser = argparse.ArgumentParser(prog="python -m analysis.measurements", description=__doc__.splitlines()[0])
    parser.add_argument("--study", default="", help="one of: " + ", ".join(names))
    parser.add_argument("--input", default="", help="raw folder, unpacked archive, or new run folder")
    parser.add_argument("--runs", default="runs", help="folder for downloads and results. Default: runs")
    parser.add_argument("--output", default="", help="where to write. Default: <runs>/extracted/<study> or <input>/measurements")
    parser.add_argument("--jobs", type=int, default=None, help="attempts decoded at once. Default: half the CPUs, up to 8")
    args = parser.parse_args(argv)
    if not args.study and not args.input:
        parser.exit(2, "Which study? For example: make extract STUDY=picoquic-c4\n"
                       "Studies: %s\nOr give a folder of your own with INPUT=\n" % ", ".join(names))
    if shutil.which("tshark") is None:
        parser.exit(1, "tshark is missing. Install it with: sudo apt install tshark\n")
    published = None
    try:
        given = Path(args.input).expanduser() if args.input else None
        if not args.study and given is not None and is_run_folder(given):
            output = Path(args.output).expanduser() if args.output else given / "measurements"
            decoded_dir = output / "decoded" if args.output else given / "decoded"
            raw = given / "raw"
            if _inside(output, raw) or _inside(decoded_dir, raw):
                parser.exit(1, "The output folder must not be inside the recordings\n")
            output.mkdir(parents=True, exist_ok=True)
            summary = build.build(downloads.run_folder(given), output, args.jobs, windows.PUBLISHED_START_MS,
                                  decoded_dir=decoded_dir)
        else:
            label = (originals.label_of(args.study) if args.study
                     else originals.label_from_folder(given))
            path = originals.STUDIES[label][0]
            study = path.rsplit("/", 1)[-1]
            source = given if given is not None else Path(args.runs).expanduser() / "downloads" / study
            if not source.is_dir():
                parser.exit(1, "No recordings in %s. Run: make download STUDY=%s\n" % (source, study))
            output = Path(args.output or Path(args.runs) / "extracted" / study).expanduser()
            results = originals.find_results(source, label)
            if _inside(output, results):
                parser.exit(1, "The output folder must not be inside the recordings\n")
            output.mkdir(parents=True, exist_ok=True)
            summary = build.build(originals.runs(results, label), output, args.jobs, windows.PUBLISHED_START_MS)
            published = DATA / path
    except (OSError, ValueError) as exc:
        parser.exit(1, "%s\n" % exc)
    print("Wrote %d downloads to %s" % (summary["downloads"], output))
    for reason in sorted(set(summary["without_window"].values())):
        runs = [run for run, why in summary["without_window"].items() if why == reason]
        print("%d without a window trace: %s (%s)" % (len(runs), reason, ", ".join(runs[:3]) + (", ..." if runs[3:] else "")))
    return 0 if published is None or compare(output, published) else 1


if __name__ == "__main__":
    sys.exit(main())
