"""Step 2: one row per accepted download and one row per attempt."""

import csv
from dataclasses import dataclass, field
import json
from pathlib import Path
import re

from .decode import NS, read_decoded

DOWNLOADS = ("run_id", "order", "round", "sender", "controller", "build", "route", "change", "in_paper",
             "switch_s", "finish_s", "attempt_id")
ATTEMPTS = ("run_id", "attempt", "accepted", "failure", "reason", "attempt_id", "recording")


@dataclass
class Attempt:
    """One try at a download. `folder` holds its recordings, `recording` is the name to publish."""
    attempt_id: str
    accepted: bool
    folder: Path
    recording: str
    failure: str = ""
    reason: str = ""


@dataclass
class Run:
    """One planned download with its public names, and every attempt at it in the order they ran."""
    run_id: str
    order: int
    round: int
    sender: str
    controller: str
    route: str
    change: str
    in_paper: bool = True
    attempts: list = field(default_factory=list)

    @property
    def accepted(self):
        return next((a for a in self.attempts if a.accepted), None)


def seconds(ns):
    """Exact decimal seconds with nine digits."""
    sign, ns = "-" if ns < 0 else "", abs(ns)
    return "%s%d.%09d" % (sign, ns // NS, ns % NS)


def yes(value):
    return "yes" if value else "no"


def download_row(run, decoded):
    """Check one decoded attempt against its public names and return its row."""
    attempt = read_decoded(decoded, "attempt.json")
    if not attempt["verified"] or attempt["finish_ns"] is None:
        raise ValueError("%s: the accepted attempt has no verified finish" % run.run_id)
    if attempt["controller"] not in (None, run.controller):
        raise ValueError("%s: the records say the controller was %s, not %s"
                         % (run.run_id, attempt["controller"], run.controller))
    return [run.run_id, run.order, run.round, run.sender, run.controller, attempt["image"], run.route, run.change,
            yes(run.in_paper), seconds(attempt["switch_ns"]), seconds(attempt["finish_ns"]), attempt["attempt_id"]]


def attempt_rows(run):
    return [[run.run_id, i, yes(a.accepted), a.failure, a.reason, a.attempt_id, a.recording]
            for i, a in enumerate(run.attempts, 1)]


def write(path, header, rows):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def extract(runs, decoded, output):
    """Write downloads.csv and attempts.csv. `decoded` maps a run to its decoded folder."""
    runs = sorted(runs, key=lambda run: run.order)
    write(output / "attempts.csv", ATTEMPTS, [row for run in runs for row in attempt_rows(run)])
    write(output / "downloads.csv", DOWNLOADS, [download_row(run, decoded(run)) for run in runs if run.accepted])


def run_folder(folder):
    """Read a new run folder (plan.json and raw/<run_id>/attempt-<n>/) into Run objects.

    Allows downloads that were rejected or never ran, and marks every download in_paper=False.
    """
    folder = Path(folder)
    plan = json.loads((folder / "plan.json").read_text())
    raw = folder / "raw"
    if not isinstance(plan.get("downloads"), list) or not raw.is_dir():
        raise ValueError("%s: expected plan.json with downloads and a raw/ folder" % folder)
    found = []
    for item in plan["downloads"]:
        run_id = item["run_id"]
        run_dir = raw / run_id
        numbered = []
        if run_dir.is_dir():
            for child in run_dir.iterdir():
                match = re.fullmatch(r"attempt-(\d+)", child.name)
                if match and child.is_dir():
                    numbered.append((int(match[1]), child))
        attempts = []
        for _, attempt_dir in sorted(numbered):
            summary_path = attempt_dir / "summary.json"
            if not summary_path.is_file():
                raise ValueError("%s: missing summary.json" % attempt_dir)
            summary = json.loads(summary_path.read_text())
            state = summary.get("state", "")
            accepted = state == "completed_valid"
            if accepted:
                request = json.loads((attempt_dir / "pilot_request.json").read_text())
                if request["identity"]["attempt_id"] != summary["attempt_id"]:
                    raise ValueError("%s: request and summary name different attempts" % attempt_dir)
                if "formal_run_id" not in request and "run_id" in request["identity"] and request["identity"]["run_id"] != run_id:
                    raise ValueError("%s: request names another run" % attempt_dir)
            unfinished = state == "completed_with_outcomes"
            failure = "" if accepted else (summary.get("infrastructure_failure_class") or ("did_not_finish" if unfinished else ""))
            reason = "" if accepted else (summary.get("state_reason") or ("did not finish within 30 s of the switch" if unfinished else ""))
            recording = "raw/%s/%s" % (run_id, attempt_dir.name)
            attempts.append(Attempt(summary["attempt_id"], accepted, attempt_dir, recording, failure, reason))
        if sum(a.accepted for a in attempts) > 1:
            raise ValueError("%s: expected at most one accepted attempt" % run_id)
        found.append(Run(run_id, int(item["order"]), int(item["round"]), item["sender"], item["controller"],
                         str(item["route"]), item["change"], False, attempts))
    if len({run.run_id for run in found}) != len(found):
        raise ValueError("%s: two runs share a run_id" % folder)
    return found
