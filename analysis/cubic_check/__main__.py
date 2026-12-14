"""Run the Section 8 reconstruction: python -m analysis.cubic_check"""

from pathlib import Path
import sys

from .replay import CannotRun, build, compare

ROOT = Path(__file__).resolve().parents[2]
MEANING = """\
This check feeds the congestion windows we logged into picoquic's own CUBIC code and asks whether
one loss response explains the windows that followed. It does, for all ten downloads. In this
calculation the packet size used to count the window decides how deep the cut is, and holding it
constant removes almost all of the gap between the builds. The check does not replay a download,
predict finish times or prove what a transfer with another packet size would do. The packet sizes
come from our traces and the source code, because the server log does not record them at every step.
The original image has no published source revision, so we use the closest one we found."""


def main():
    work = ROOT / "build" / "cubic-check"
    work.mkdir(parents=True, exist_ok=True)
    try:
        lines, matches = compare(build(work))
    except CannotRun as problem:
        print("cubic-check could not run. %s" % problem, file=sys.stderr)
        return 2
    report = "\n".join(["# CUBIC loss response, Section 8", "", MEANING, "", *lines, ""])
    (work / "report.md").write_text(report, encoding="utf-8")
    print(report)
    print("All numbers match the paper." if matches else "Some numbers do not match the paper.")
    return 0 if matches else 1


if __name__ == "__main__":
    sys.exit(main())
