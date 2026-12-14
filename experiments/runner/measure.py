"""Turn a finished run into measurements and plots, by calling the analysis commands.

The first command must accept a run folder (plan.json and raw/<run_id>/attempt-<n>/) as its input,
and write measurements/downloads.csv, attempts.csv, windows/ and events/ into that folder, in the
format of data/. The recordings are safe by now, so a failure here only prints how to try again.
"""

import os
from pathlib import Path
import shlex
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]


def commands(folder, runs):
    python = [sys.executable, "-B", "-m"]
    return (("measurements", python + ["analysis.measurements", "--study", "", "--input", str(folder),
                                       "--runs", str(runs)]),
            ("plots", python + ["analysis.analyze", str(folder)]))


def measure(folder, runs, owner=None, call=subprocess.run):
    """Run both commands as the user who called sudo. Returns whether both worked."""
    options = {}
    if owner and os.geteuid() == 0:
        uid, gid = owner
        options = dict(user=uid, group=gid, extra_groups=[], env=dict(os.environ, HOME="/tmp"))
    for name, command in commands(folder, runs):
        try:
            code = call(command, cwd=REPO, **options).returncode
        except OSError as error:
            code = error
        if code:
            print(f"The recordings in {folder} are complete, but making the {name} failed ({code}).\n"
                  f"Try again with: {shlex.join(command)}", file=sys.stderr, flush=True)
            return False
    return True
