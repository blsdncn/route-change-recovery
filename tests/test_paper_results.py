"""The paper's figures, tables and numbers, and what happens when the data changes."""

import contextlib
import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from analysis import reproduce
from analysis.comparisons.key_numbers import METHODS, Data
from analysis.comparisons.sources import EQUAL_CUBIC, KEY_NUMBERS, Condition, plotted
from analysis.cubic_check.replay import read_losses
from analysis.figures import main_study

ROOT = Path(__file__).resolve().parents[1]


def run(root, *arguments):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = reproduce.main(list(arguments), root)
    return status, out.getvalue(), err.getvalue()


class Results(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def copy_data(self):
        shutil.copytree(ROOT / "data", self.root / "data")

    def change(self, path, old, new):
        path = self.root / "data" / path
        text = path.read_text()
        self.assertEqual(text.count(old), 1)
        path.write_text(text.replace(old, new))

    def test_everything_matches_the_paper(self):
        self.copy_data()
        status, out, err = run(self.root)
        self.assertEqual((status, err), (0, ""), out)
        count, total = out.splitlines()[-1].split(" values")[0].split(" of ")
        self.assertEqual(count, total)
        self.assertGreater(int(total), 210)
        for number in range(1, 9):
            for kind in ("pdf", "png"):
                self.assertTrue((self.root / "build/figures" / ("figure-%d.%s" % (number, kind))).stat().st_size > 1000)
        self.assertIn("| NewReno (quic-go) | 29.06 | 19.11 | 19.64 |", (self.root / "build/tables/table-4.md").read_text())
        self.assertIn('\n"quic-go, Keep",+1.87,-\n', (self.root / "build/tables/table-5.csv").read_text())

    def test_a_changed_time_fails_with_its_name(self):
        self.copy_data()
        # The middle new-port run of quic-go in the main study, made 0.1 s slower.
        row = next(r for r in Data(ROOT / "data").study("migration").downloads if r["run_id"] == "r2-quic-go-20-150-port")
        self.change("migration/downloads.csv", row["finish_s"], "%.9f" % (float(row["finish_s"]) + .1))
        status, out, _ = run(self.root)
        self.assertEqual(status, 1)
        self.assertIn("do not match the paper", out)
        self.assertIn("saved by a new port. Paper 7.54 s, data 7.52 s", out)

    def test_a_changed_event_fails_with_its_name(self):
        self.copy_data()
        run_id = "r2-quic-go-keep-20-150-port"
        cut = next(r for r in Data(ROOT / "data").events(Condition("quicgo-reset", "quic-go-keep", "20-150", "port"))
                   if r.run_id == run_id).first("window_cut")
        self.change("followups/quicgo-reset/events/%s.json" % run_id, '"after_bytes": %d' % cut["after_bytes"],
                    '"after_bytes": %d' % cut["before_bytes"])
        status, out, _ = run(self.root)
        self.assertEqual(status, 1)
        self.assertIn("before using the new one. Paper 10 of 10, data 9 of 10", out)

    def test_the_cubic_check_uses_the_published_windows(self):
        data, losses = Data(ROOT / "data"), read_losses()
        for build, sender in (("original", "picoquic-cubic"), ("updated", "picoquic-updated-cubic")):
            cuts = [run.first("window_cut") for run in data.events(Condition(EQUAL_CUBIC, sender, "150-150", "port"))]
            self.assertEqual([(cut["before_bytes"], cut["after_bytes"]) for cut in cuts],
                             [(row["before_bytes"], row["after_bytes"]) for row in losses if row["build"] == build])

    def test_a_missing_round_is_refused(self):
        self.copy_data()
        path = self.root / "data/followups/picoquic-builds/downloads.csv"
        path.write_text("".join(line for line in path.read_text().splitlines(True) if not line.startswith("r3-picoquic-cubic-20-150-ip-port")))
        status, _, err = run(self.root, "--only", "table-4")
        self.assertEqual(status, 1)
        self.assertIn("picoquic-builds: picoquic-cubic 20-150 ip-port has rounds 1, 2, 4, 5", err)
        self.assertFalse((self.root / "build/report-table-4.md").exists())

    def test_one_table_builds_nothing_else(self):
        (self.root / "data").symlink_to(ROOT / "data")
        status, out, _ = run(self.root, "--only", "table-3")
        self.assertEqual((status, out.splitlines()[-1]), (0, "16 of 16 values match the paper"))
        self.assertEqual(sorted(p.name for p in (self.root / "build").rglob("*.*")), ["report-table-3.md", "table-3.csv", "table-3.md"])

    def test_unknown_target(self):
        with self.assertRaisesRegex(SystemExit, "Unknown target 'figure-9'"):
            run(self.root, "--only", "figure-9")

    def test_figure_2_has_its_headings_and_axis_labels(self):
        with mock.patch.object(main_study, "save") as save:
            main_study.figure_2(Data(ROOT / "data"), self.root)
        fig = save.call_args.args[0]
        self.assertEqual([ax.get_title() for ax in fig.axes[:5]],
                         ["20 → 20 ms", "20 → 36 ms", "36 → 20 ms", "20 → 150 ms", "150 → 20 ms"])
        self.assertTrue(all(ax.xaxis.get_tick_params()["labelbottom"] for ax in fig.axes[-5:]))

    def test_every_source_exists(self):
        data = Data(ROOT / "data")
        for figure in range(2, 9):
            self.assertTrue(plotted(figure))
            for condition in plotted(figure):
                self.assertEqual(len(data.times(condition).rounds), 5)
        self.assertLessEqual({number.how for number in KEY_NUMBERS}, set(METHODS))


if __name__ == "__main__":
    unittest.main()
