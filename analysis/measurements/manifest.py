"""Write data/manifest.json: the size and SHA-256 of every file in data/, and where each study came from.

    python -m analysis.measurements.manifest
"""

import csv
import hashlib
import json
from pathlib import Path

from .originals import STUDIES

DATA = Path(__file__).resolve().parents[2] / "data"


def manifest(data):
    studies = []
    for label, (path, folder) in STUDIES.items():
        with open(data / path / "downloads.csv", newline="") as f:
            count = sum(1 for _ in csv.DictReader(f))
        with open(data / path / "attempts.csv", newline="") as f:
            attempts = sum(1 for _ in csv.DictReader(f))
        studies.append(dict(study=path.rsplit("/", 1)[-1], path=path, original_label=label, raw_folder=folder,
                            downloads=count, attempts=attempts))
    preliminary = data / "preliminary"
    if preliminary.is_dir():
        for path in sorted(p for p in preliminary.iterdir() if (p / "runs.csv").is_file()):
            with open(path / "runs.csv", newline="") as f:
                runs = sum(1 for _ in csv.DictReader(f))
            studies.append(dict(study=path.name, path="preliminary/" + path.name, runs=runs))
    files = {}
    for path in sorted(p for p in data.rglob("*") if p.is_file() and p != data / "manifest.json"):
        content = path.read_bytes()
        files[path.relative_to(data).as_posix()] = dict(bytes=len(content), sha256=hashlib.sha256(content).hexdigest())
    return dict(studies=studies, files=files)


def main(data=DATA):
    """One line per study and per file, so a change shows up as one line."""
    content = manifest(data)
    studies = ",\n".join("  " + json.dumps(s) for s in content["studies"])
    files = ",\n".join("  %s: %s" % (json.dumps(name), json.dumps(v)) for name, v in content["files"].items())
    (data / "manifest.json").write_text('{"studies": [\n%s\n ],\n "files": {\n%s\n }\n}\n' % (studies, files))
    print("data/manifest.json: %d files, %.1f MB" % (
        len(content["files"]), sum(v["bytes"] for v in content["files"].values()) / 1e6))


if __name__ == "__main__":
    main()
