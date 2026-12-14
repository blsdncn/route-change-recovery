"""Rebuild the paper's figures, tables and key numbers from data/, and check them against the paper.

    python -m analysis.reproduce                   everything
    python -m analysis.reproduce --only figures    or tables, figure-3, table-4
"""

import argparse
from pathlib import Path
import sys
from typing import NamedTuple

from analysis import preliminary
from analysis.comparisons.key_numbers import TIME_METHODS, WINDOW_METHODS, Data, check
from analysis.comparisons.sources import (
    CHANGES, FIGURE_2_LABELS, KEY_NUMBERS, MAIN, MAIN_SENDERS, NOT_CHECKED, TABLE_3, TABLE_4, Condition, plotted)
from analysis.comparisons.statistics import ComparisonError
from analysis.figures import followups, main_study, neqo, testbed, windows
from analysis.tables import equal_delay, keep_reset, picoquic

ROOT = Path(__file__).resolve().parents[1]

# Figure number -> (function, title, what the checks cannot see)
FIGURES = {
    1: (testbed.figure_1, "Testbed", "It shows settings. Nothing is measured."),
    2: (main_study.figure_2, "All routes, main study", "Dots without a label, and which dots are filled."),
    3: (main_study.figure_3, "20 to 150 ms, main study", "The faint single runs and the notes."),
    4: (windows.figure_4, "quic-go windows", "The shape of each line between the numbers the text gives."),
    5: (neqo.figure_5, "neqo with and without path MTU discovery", "The single rounds. The text gives their medians and signs."),
    6: (windows.figure_6, "neqo windows", "The shape of each line between the numbers the text gives."),
    7: (windows.figure_7, "picoquic windows with CUBIC", "The shape of each line between the numbers the text gives."),
    8: (followups.figure_8, "Every variant", "The faint single runs, and neqo without discovery on the 20 ms path."),
}
TABLES = {3: picoquic, 4: keep_reset, 5: equal_delay}
DESCRIPTIVE_TABLES = {1: "the three studies, so only its counts and names are checked",
                      2: "the implementations and holds no measurements"}


class Check(NamedTuple):
    output: str
    claim: str
    printed: str
    computed: str
    exact: str
    matches: bool


def figure_2_labels(data):
    """Compare every label in Figure 2, including labels that should not be there."""
    for name, sender in MAIN_SENDERS:
        for (_, route), labels in ((key, value) for key, value in FIGURE_2_LABELS.items() if key[0] == sender):
            for (change_name, change), printed in zip(CHANGES, labels):
                computed = main_study.excess_label(data, Condition(MAIN, sender, route, change))
                if printed or computed:
                    yield Check("Figure 2", "%s, %s ms, %s" % (name, route.replace("-", " to "), change_name),
                                printed or "no label", computed or "no label", "", printed == computed)


def table_checks(number, data, out):
    for cell, printed, computed in TABLES[number].build(data, out):
        yield Check("Table %d" % number, cell, printed, computed, "", printed == computed)


def key_number_checks(numbers, data):
    previous = None
    for number in numbers:
        claim = number.claim
        if claim.startswith("The same"):
            claim = previous + claim[len("The same"):]
        else:
            previous = claim
        matches, computed, exact = check(number, data)
        where = ("Sections " if "," in number.sections else "Section ") + number.sections.replace("Abstract, ", "")
        where = "Abstract, " + where if "Abstract" in number.sections else where
        yield Check(where, claim, number.printed, computed, exact, matches)


def early_study_checks(root):
    """Table 1 and Section 3, from the two early studies."""
    folder = root / "preliminary"
    for c in preliminary.checks(folder / "route-switching", folder / "shared-bottleneck"):
        yield Check(c["section"], c["claim"], c["expected"], c["actual"], "", c["ok"])


def numbers_about(figure):
    """Key numbers that describe what a figure plots."""
    shown = plotted(figure)
    methods = WINDOW_METHODS if figure in (4, 6, 7) else TIME_METHODS

    def conditions(value):
        return {value} if isinstance(value, Condition) else set().union(*map(conditions, value))

    return [n for n in KEY_NUMBERS if n.how in methods and conditions(n.conditions) <= shown]


def markdown(checks):
    lines = ["| Where | What | Paper | From data | Before rounding | Match |", "|---|---|---:|---:|---:|---|"]
    return lines + ["| %s | %s | %s | %s | %s | %s |" % (*c[:5], "yes" if c.matches else "**NO**") for c in checks]


def figure_notes(figures):
    """What was and was not checked for each figure."""
    lines = ["| Figure | Checked against the paper | Not checked |", "|---|---|---|"]
    for figure in figures:
        parts = ["%d printed labels" % sum(bool(x) for v in FIGURE_2_LABELS.values() for x in v)] if figure == 2 else []
        numbers = numbers_about(figure)
        if numbers:
            parts.append("%d numbers in the text about the same data" % len(numbers))
        if figure == 8:
            shown = plotted(8)
            cells = sum(cell.condition in shown for t in (TABLE_3, TABLE_4) for _, row in t["rows"] for cell in row)
            parts.append("%d cells of Tables 3 and 4" % cells)
        lines.append("| %d. %s | %s | %s |" % (figure, FIGURES[figure][1], " and ".join(parts) or "Nothing", FIGURES[figure][2]))
    return lines


def parse_target(text):
    """Return the figure numbers, the table numbers and whether this is the full run."""
    if text is None:
        return list(FIGURES), [*DESCRIPTIVE_TABLES, *TABLES], True
    if text == "figures":
        return list(FIGURES), [], False
    if text == "tables":
        return [], [*DESCRIPTIVE_TABLES, *TABLES], False
    kind, _, number = text.partition("-")
    if number.isdigit() and kind == "figure" and int(number) in FIGURES:
        return [int(number)], [], False
    if number.isdigit() and kind == "table" and int(number) in {**TABLES, **DESCRIPTIVE_TABLES}:
        return [], [int(number)], False
    raise SystemExit("Unknown target %r. Use figures, tables, figure-1 to figure-8 or table-1 to table-5." % text)


def reproduce(data, build, figures, tables, full):
    """Build the outputs. Returns every check, in the order of the paper's figures, tables and text."""
    checks = []
    for figure in figures:
        FIGURES[figure][0](data, build / "figures")
        if figure == 2:
            checks += figure_2_labels(data)
    if full or 1 in tables:
        checks += [c for c in early_study_checks(data.root) if full or c.output == "Table 1"]
    for table in tables:
        if table in TABLES:
            checks += table_checks(table, data, build / "tables")
    if full:
        numbers = KEY_NUMBERS
    else:
        numbers = [n for n in KEY_NUMBERS if any(n in numbers_about(figure) for figure in figures)]
    return checks + list(key_number_checks(numbers, data))


def write_report(path, checks, figures, tables, full, total):
    lines = ["# Paper results rebuilt from data/", "", total, "",
             "Values are rounded once, from exact times. Median differences are medians of the five differences",
             "within each round, so they can differ from the gap between two medians. Window files keep one sample",
             "per 10 ms, so a time to reach 375 kB is a range, and it matches when the range includes the paper's value."]
    if figures:
        lines += ["", "## Figures", "", "A picture cannot be compared number by number. These are the checks behind each one.", "",
                  *figure_notes(figures)]
    if tables:
        lines += ["", "## Tables", "", "Tables 1 and 2 describe the studies and implementations, so they are not rebuilt. The run counts, senders",
                  "and routes in Table 1 are checked. Each rebuilt table in build/tables/ lists the source of every cell."]
    if checks:
        lines += ["", "## Every value", "", *markdown(checks)]
    if full:
        lines += ["", "## Values this command does not check", "", "| Section | What | Where it comes from |", "|---|---|---|"]
        lines += ["| %s | %s | %s |" % row for row in NOT_CHECKED]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(arguments=None, root=ROOT):
    parser = argparse.ArgumentParser(prog="python -m analysis.reproduce", description="Rebuild the paper's results from data/.")
    parser.add_argument("--only", metavar="TARGET", help="figures, tables, or one output such as figure-3 or table-4")
    target = parser.parse_args(arguments).only
    figures, tables, full = parse_target(target)
    build = root / "build"
    report = build / ("report.md" if full else "report-%s.md" % target)
    report.unlink(missing_ok=True)  # A failed run must not leave an old report behind.
    try:
        checks = reproduce(Data(root / "data"), build, figures, tables, full)
    except (ComparisonError, OSError) as problem:
        print("The data cannot give the paper's results. %s" % problem, file=sys.stderr)
        return 1

    for figure in figures:
        print("Figure %d  build/figures/figure-%d.pdf and .png" % (figure, figure))
    for table in tables:
        print("Table %d   build/tables/table-%d.md and .csv" % (table, table) if table in TABLES else
              "Table %d   not rebuilt. It describes %s." % (table, DESCRIPTIVE_TABLES[table]))
    print()
    groups = {}
    for c in checks:
        groups.setdefault(c.output if c.output.startswith(("Figure", "Table")) else "Numbers in the text", []).append(c)
    for name, group in groups.items():
        print("%-20s %3d of %3d match" % (name, sum(c.matches for c in group), len(group)))
    wrong = [c for c in checks if not c.matches]
    if wrong:
        print("\nThese do not match the paper:")
        for c in wrong:
            print("  %s: %s. Paper %s, data %s%s" % (c.output, c.claim, c.printed, c.computed, " (%s)" % c.exact if c.exact else ""))
    total = "%d of %d values match the paper" % (len(checks) - len(wrong), len(checks))
    if not checks:
        total = "Nothing here has a value to compare with the paper"
    write_report(report, checks, figures, tables, full, total + ".")
    print("\nDetails, and what is not checked: build/%s" % report.name)
    print(total)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
