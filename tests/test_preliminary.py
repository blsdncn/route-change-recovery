"""Offline tests for preliminary study data, analysis, and archived code."""

from __future__ import annotations

import ast
import contextlib
import csv
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import analysis.preliminary as preliminary
from analysis.preliminary import route_switching, shared_bottleneck

REPO_ROOT = Path(__file__).resolve().parents[1]
PRELIM_DATA = REPO_ROOT / "data" / "preliminary"
PRELIM_ANALYSIS = REPO_ROOT / "analysis" / "preliminary"
PRELIM_EXPERIMENTS = REPO_ROOT / "experiments" / "preliminary"

REQUIRED_CHECK_KEYS = {"section", "claim", "expected", "actual", "ok"}


class TestPreliminaryData(unittest.TestCase):
    def test_route_switching_csv_structure(self) -> None:
        rows = route_switching.load_runs()
        self.assertEqual(len(rows), 1200)
        self.assertEqual(len({r["run_id"] for r in rows}), 1200)
        self.assertEqual({int(r["block"]) for r in rows}, set(range(1, 21)))
        self.assertEqual({r["sender"] for r in rows}, {"tcp", "quiche", "mvfst"})
        self.assertEqual({r["workload"] for r in rows}, {"downloads", "small-requests"})

        downloads = [r for r in rows if r["workload"] == "downloads"]
        requests = [r for r in rows if r["workload"] == "small-requests"]
        self.assertEqual(len(downloads), 600)
        self.assertEqual(len(requests), 600)

        for r in downloads:
            self.assertGreater(float(r["makespan_s"]), 0.0)
            self.assertGreater(float(r["max_delivery_gap_s"]), 0.0)
            self.assertGreaterEqual(float(r["stall_s"]), 0.0)
            self.assertEqual(r["window_mean_latency_ms"], "")
            self.assertEqual(r["exposed_requests"], "")

        for r in requests:
            self.assertEqual(r["makespan_s"], "")
            self.assertGreaterEqual(int(r["exposed_requests"]), 9)
            self.assertEqual(int(r["steady_requests"]), 87)
            self.assertEqual(int(r["timeouts_or_errors"]), 0)
            self.assertGreater(float(r["window_mean_latency_ms"]), 0.0)
            self.assertGreater(float(r["whole_run_mean_latency_ms"]), 0.0)

    def test_shared_bottleneck_csv_and_cwnd_structure(self) -> None:
        rows = shared_bottleneck.load_runs()
        self.assertEqual(len(rows), 624)
        self.assertEqual(len({r["run_id"] for r in rows}), 624)
        self.assertEqual({int(r["block"]) for r in rows}, set(range(1, 17)))
        self.assertEqual({r["sender"] for r in rows}, {"tcp", "quiche", "mvfst"})
        self.assertEqual({r["workload"] for r in rows}, {"downloads", "web-pages"})

        downloads = [r for r in rows if r["workload"] == "downloads"]
        pages = [r for r in rows if r["workload"] == "web-pages"]
        self.assertEqual(len(downloads), 384)
        self.assertEqual(len(pages), 240)

        for r in downloads:
            self.assertEqual(r["page_load_ms"], "")
            if r["switched"] == "yes":
                self.assertGreater(float(r["goodput_0_3s_mbps"]), 0.0)
                self.assertEqual(r["goodput_0_8s_mbps"], "")
                self.assertGreater(float(r["cohort_max_gap_ms"]), 0.0)
            else:
                self.assertEqual(r["goodput_0_3s_mbps"], "")
                self.assertGreater(float(r["goodput_0_8s_mbps"]), 0.0)

        for r in pages:
            self.assertEqual(r["goodput_0_3s_mbps"], "")
            self.assertEqual(r["goodput_0_8s_mbps"], "")
            self.assertGreater(float(r["page_load_ms"]), 0.0)
            if r["switched"] == "yes":
                self.assertGreater(float(r["switch_into_page_ms"]), 0.0)
            else:
                self.assertEqual(r["switch_into_page_ms"], "")

        cwnd = shared_bottleneck.load_cwnd_summary()
        self.assertEqual(len(cwnd["cells"]), 39)
        for cell in cwnd["cells"]:
            self.assertEqual(cell["runs"], 16)
            self.assertGreater(float(cell["mean_cwnd_at_switch"]), 0.0)


class TestPreliminaryAnalysis(unittest.TestCase):
    def test_checks_contract_and_all_pass(self) -> None:
        results = preliminary.checks()
        self.assertEqual(len(results), 18)
        for item in results:
            self.assertEqual(set(item.keys()), REQUIRED_CHECK_KEYS)
            self.assertTrue(item["ok"], f"Check failed: {item}")

    def test_cli_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "analysis.preliminary"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("18/18 passed", proc.stdout)

    def test_route_switching_mismatch_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            src_csv = PRELIM_DATA / "route-switching" / "runs.csv"
            with src_csv.open(newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                fieldnames = reader.fieldnames
                rows = list(reader)
            # Perturb interrupted equal-delay small-request latency so the check fails.
            for row in rows:
                if (
                    row["workload"] == "small-requests"
                    and row["route"] == "20-20"
                    and row["interruption_ms"] == "120"
                ):
                    row["window_mean_latency_ms"] = "200.000000"
            with (tmp_dir / "runs.csv").open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)

            results = route_switching.checks(tmp_dir)
            failed = [r for r in results if not r["ok"]]
            self.assertTrue(failed)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = route_switching.main(tmp_dir)
            self.assertEqual(rc, 1)
            self.assertIn("[FAIL]", buf.getvalue())

    def test_shared_bottleneck_mismatch_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy2(PRELIM_DATA / "shared-bottleneck" / "runs.csv", tmp_dir / "runs.csv")
            cwnd = shared_bottleneck.load_cwnd_summary()
            for cell in cwnd["cells"]:
                if (
                    cell["sender"] == "mvfst"
                    and cell["workload"] == "web-pages"
                    and cell["route"] == "20-150"
                ):
                    cell["mean_cwnd_at_switch"] = 150000.0
            with (tmp_dir / "cwnd_summary.json").open("w", encoding="utf-8") as fh:
                json.dump(cwnd, fh)

            results = shared_bottleneck.checks(tmp_dir)
            failed = [r for r in results if not r["ok"]]
            self.assertEqual(len(failed), 1)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = shared_bottleneck.main(tmp_dir)
            self.assertEqual(rc, 1)
            self.assertIn("[FAIL]", buf.getvalue())


class TestPreliminaryArchive(unittest.TestCase):
    def test_archived_python_files_parse_and_do_not_import_new_runner(self) -> None:
        for study in ("route-switching", "shared-bottleneck"):
            study_dir = PRELIM_EXPERIMENTS / study
            self.assertTrue(study_dir.is_dir())
            py_files = sorted(study_dir.rglob("*.py"))
            self.assertGreater(len(py_files), 10)
            for path in py_files:
                source = path.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertFalse(
                                alias.name.startswith("experiments."),
                                f"{path} imports new runner module {alias.name}",
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertFalse(
                            node.module.startswith("experiments."),
                            f"{path} imports new runner module {node.module}",
                        )


if __name__ == "__main__":
    unittest.main()
