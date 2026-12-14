"""Compute a table's cells from its sources, and write it as Markdown and CSV."""

import csv

from analysis.comparisons import statistics as st


def value(cell, data):
    """A cell as printed. A baseline makes it a paired median with a sign."""
    if cell is None:
        return "-"
    if cell.baseline is None:
        return st.seconds(st.median(data.times(cell.condition)))
    text = st.seconds(st.median(data.paired(cell.condition, cell.baseline)))
    return text if text.startswith("-") else "+" + text


def write(table, name, data, out, notes):
    """Write one table. Returns (row and column label, printed in the paper, computed) for each cell."""
    out.mkdir(parents=True, exist_ok=True)
    columns, rows, checked = table["columns"], [], []
    for label, cells in table["rows"]:
        values = [value(cell, data) for cell in cells]
        rows.append((label, *values))
        checked += [("%s, %s" % (label, column), cell.printed, computed)
                    for column, cell, computed in zip(columns[1:], cells, values) if cell]
    with open(out / (name + ".csv"), "w", newline="", encoding="utf-8") as f:
        csv.writer(f, lineterminator="\n").writerows([columns, *rows])

    lines = ["# " + table["title"], "", "| " + " | ".join(columns) + " |", "|---" + "|---:" * (len(columns) - 1) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    lines += ["", notes, "", "| Cell | Study | Sender | Route | Change |", "|---|---|---|---|---|"]
    for label, cells in table["rows"]:
        for column, cell in zip(columns[1:], cells):
            if cell:
                lines.append("| %s, %s | %s |" % (label, column, " | ".join(cell.condition)))
    (out / (name + ".md")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return checked
