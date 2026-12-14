"""Comparing a new run with the published results. The fixture is a made-up demo run with one round."""

from pathlib import Path
import shutil
import tempfile
import unittest

from analysis.analyze import analyze
from analysis.cubic_check import replay

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "paper-demo-run"


class Analyze(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.run_folder = Path(folder.name) / "run"
        shutil.copytree(FIXTURE, self.run_folder)

    def test_partial_run(self):
        text = analyze(self.run_folder)
        self.assertIn("| quic-go, 20 to 150 ms, new port | 1 | 19.25 | 19.25 | 19.10 | 19.06 to 19.11 | migration |", text)
        self.assertIn("new port against route only | 1 | -7.65 | 0 of 1 | -7.54 | 0 of 5 |", text)
        self.assertIn("Too few rounds", text)
        self.assertIn("would have excluded 1 of these downloads: r1-quic-go-20-150-none", text)
        names = {p.name for p in (self.run_folder / "figures").iterdir()}
        self.assertLessEqual({"finish-times.png", "windows-quic-go.pdf", "comparison.md"}, names)

    def test_run_without_warnings_or_windows(self):
        (self.run_folder / "warnings.json").unlink()
        shutil.rmtree(self.run_folder / "measurements/windows")
        text = analyze(self.run_folder)
        self.assertIn("no warnings.json", text)
        self.assertIn("No window traces", text)

    def test_full_study_uses_its_own_published_study(self):
        shutil.rmtree(self.run_folder / "measurements")
        shutil.copytree(ROOT / "data/followups/quicgo-reset", self.run_folder / "measurements")
        (self.run_folder / "config.yaml").write_text("study: quicgo-reset\n")
        text = analyze(self.run_folder)
        self.assertIn("new port against quic-go-reset | 5 | +9.99 | 5 of 5 | +9.99 | 5 of 5 |", text)
        self.assertNotIn("Too few rounds", text)

    def test_wrong_folder(self):
        with self.assertRaisesRegex(SystemExit, "downloads.csv"):
            analyze(self.run_folder / "measurements")


class CubicInputs(unittest.TestCase):
    def test_losses_cover_both_builds(self):
        self.assertEqual(len(replay.read_losses()), 10)

    def test_no_compiler_gives_advice(self):
        original = replay.shutil.which
        replay.shutil.which = lambda name: None
        self.addCleanup(setattr, replay.shutil, "which", original)
        with self.assertRaisesRegex(replay.CannotRun, "No C compiler"):
            replay.build(Path("unused"))


if __name__ == "__main__":
    unittest.main()
