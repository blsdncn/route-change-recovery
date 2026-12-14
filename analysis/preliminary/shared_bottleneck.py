"""Reproduce Section 3 and Table 1 claims for the second preliminary study."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from statistics import mean
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = REPO_ROOT / "data" / "preliminary" / "shared-bottleneck"

SENDERS = ("tcp", "quiche", "mvfst")


def load_runs(data_dir: Path | str | None = None) -> list[dict[str, str]]:
    """Load per-run rows from shared-bottleneck/runs.csv."""
    root = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    with (root / "runs.csv").open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def load_cwnd_summary(data_dir: Path | str | None = None) -> dict[str, object]:
    """Load the preserved condition-mean congestion window summary."""
    root = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    with (root / "cwnd_summary.json").open(encoding="utf-8") as fh:
        return json.load(fh)


def _by_block(
    rows: list[dict[str, str]],
    workload: str,
    sender: str,
    route: str,
    switched: str,
    column: str,
) -> dict[int, float]:
    out: dict[int, float] = {}
    for row in rows:
        if (
            row["workload"] == workload
            and row["sender"] == sender
            and row["route"] == route
            and row["switched"] == switched
        ):
            out[int(row["block"])] = float(row[column])
    return out


def _paired_mean_diff(
    treatment: dict[int, float], control: dict[int, float]
) -> float:
    blocks = sorted(set(treatment) & set(control))
    if not blocks or len(blocks) != len(treatment) or len(blocks) != len(control):
        raise ValueError("incomplete block pairing in shared-bottleneck data")
    return mean(treatment[b] - control[b] for b in blocks)


def checks(data_dir: Path | str | None = None) -> list[dict[str, object]]:
    """Recompute every paper number for the second preliminary study."""
    rows = load_runs(data_dir)
    senders = sorted({r["sender"] for r in rows})
    workloads = sorted({r["workload"] for r in rows})
    switched_routes = sorted({r["route"] for r in rows if r["switched"] == "yes"})

    # Downloads 20-20 vs static 20 (0-3 s goodput minus static 0-8 s baseline)
    gp_20_20: dict[str, float] = {}
    gp_20_150: dict[str, float] = {}
    for sender in SENDERS:
        s20 = _by_block(rows, "downloads", sender, "20", "no", "goodput_0_8s_mbps")
        s150 = _by_block(rows, "downloads", sender, "150", "no", "goodput_0_8s_mbps")
        u20 = _by_block(rows, "downloads", sender, "20-20", "yes", "goodput_0_3s_mbps")
        u150 = _by_block(rows, "downloads", sender, "20-150", "yes", "goodput_0_3s_mbps")
        gp_20_20[sender] = _paired_mean_diff(u20, s20)
        gp_20_150[sender] = _paired_mean_diff(u150, s150)

    max_abs_20_20 = max(abs(v) for v in gp_20_20.values())
    gp_20_150_reductions = {k: -v for k, v in gp_20_150.items()}
    min_red = min(gp_20_150_reductions.values())
    max_red = max(gp_20_150_reductions.values())

    # Web page loads 20-150 vs static 150 (in seconds)
    plt_diffs_s: dict[str, float] = {}
    for sender in SENDERS:
        s150 = _by_block(rows, "web-pages", sender, "150", "no", "page_load_ms")
        u150 = _by_block(rows, "web-pages", sender, "20-150", "yes", "page_load_ms")
        plt_diffs_s[sender] = _paired_mean_diff(u150, s150) / 1000.0

    # mvfst congestion window at switch for web-pages 20-150 vs 150 control
    cwnd_doc = load_cwnd_summary(data_dir)
    cwnd_index = {
        (c["sender"], c["workload"], c["route"], c["switched"]): c
        for c in cwnd_doc["cells"]
    }
    mvfst_du_cell = cwnd_index[("mvfst", "web-pages", "20-150", "yes")]
    mvfst_ctrl_cell = cwnd_index[("mvfst", "web-pages", "150", "no")]
    mvfst_du_kb = float(mvfst_du_cell["mean_cwnd_at_switch"]) / 1000.0
    mvfst_ctrl_kb = float(mvfst_ctrl_cell["mean_cwnd_at_switch"]) / 1000.0

    return [
        {
            "section": "Table 1",
            "claim": "Second study total runs",
            "expected": "624",
            "actual": f"{len(rows):,}",
            "ok": len(rows) == 624,
        },
        {
            "section": "Table 1",
            "claim": "Second study senders",
            "expected": "mvfst, quiche, tcp",
            "actual": ", ".join(senders),
            "ok": set(senders) == set(SENDERS),
        },
        {
            "section": "Table 1",
            "claim": "Second study route changes",
            "expected": "150-20, 20-150, 20-20, 40-20mbps",
            "actual": ", ".join(switched_routes),
            "ok": set(switched_routes) == {"20-20", "20-150", "150-20", "40-20mbps"},
        },
        {
            "section": "Table 1",
            "claim": "Second study workloads",
            "expected": "downloads, web-pages",
            "actual": ", ".join(workloads),
            "ok": set(workloads) == {"downloads", "web-pages"},
        },
        {
            "section": "Section 3",
            "claim": "Second study 20 to 20 ms download 0-3 s goodput change",
            "expected": "< 0.1 Mbit/s",
            "actual": (
                f"max |diff| {max_abs_20_20:.3f} Mbit/s "
                f"(mvfst {gp_20_20['mvfst']:+.3f}, "
                f"tcp {gp_20_20['tcp']:+.3f}, "
                f"quiche {gp_20_20['quiche']:+.3f})"
            ),
            "ok": max_abs_20_20 < 0.1,
        },
        {
            "section": "Section 3",
            "claim": "Second study 20 to 150 ms download 0-3 s goodput reduction vs 150 ms control",
            "expected": "10 to 13 Mbit/s",
            "actual": (
                f"{min_red:.2f} to {max_red:.2f} Mbit/s "
                f"(quiche {gp_20_150['quiche']:+.2f}, "
                f"tcp {gp_20_150['tcp']:+.2f}, "
                f"mvfst {gp_20_150['mvfst']:+.2f})"
            ),
            "ok": round(min_red) == 10 and round(max_red) == 13,
        },
        {
            "section": "Section 3",
            "claim": "Second study 20 to 150 ms web page loads faster than 150 ms control for TCP+TLS and quiche",
            "expected": "< 0 s for tcp and quiche",
            "actual": f"tcp {plt_diffs_s['tcp']:+.3f} s, quiche {plt_diffs_s['quiche']:+.3f} s",
            "ok": plt_diffs_s["tcp"] < 0 and plt_diffs_s["quiche"] < 0,
        },
        {
            "section": "Section 3",
            "claim": "Second study 20 to 150 ms web page loads slower than 150 ms control for mvfst",
            "expected": "1.1 s",
            "actual": f"{plt_diffs_s['mvfst']:+.3f} s (rounds to {plt_diffs_s['mvfst']:.1f} s)",
            "ok": round(plt_diffs_s["mvfst"], 1) == 1.1,
        },
        {
            "section": "Section 3",
            "claim": "Second study mvfst web page congestion window at switch vs 150 ms control",
            "expected": "92 kB vs 364 kB",
            "actual": (
                f"{mvfst_du_kb:.1f} kB vs {mvfst_ctrl_kb:.1f} kB "
                f"(from cwnd_summary.json, n={mvfst_du_cell['runs']} and {mvfst_ctrl_cell['runs']})"
            ),
            "ok": round(mvfst_du_kb) == 92 and round(mvfst_ctrl_kb) == 364,
        },
    ]


def main(data_dir: Path | str | None = None) -> int:
    results = checks(data_dir)
    ok = True
    for item in results:
        status = "PASS" if item["ok"] else "FAIL"
        ok = ok and bool(item["ok"])
        print(
            f"[{status}] {item['section']} | {item['claim']}: "
            f"paper={item['expected']} | computed={item['actual']}"
        )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
